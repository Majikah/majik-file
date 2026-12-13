import { SHA256 } from "@stablelib/sha256";
import { createDecompressStream } from "@structured-world/structured-zstd";
import {
  MJKS_MAGIC,
  MJKS_MAGIC_LEN,
  MJKS_OVERHEAD,
  MAX_FILE_SIZE_BYTES,
  COMPRESSION_SUITE,
} from "../../core/crypto/constants.js";
import { secureFill } from "../../core/crypto/zeroize.js";
import { decryptLegacyAesGcmBlob } from "../../core/crypto/legacy-gcm-stream.js";
import {
  hasCompressionAlg,
  hasCompressionFlag,
  resolveAesKeyFromPayload,
} from "../../core/mjkb-codec.js";
import { MajikFileError } from "../../core/error.js";
import { shouldCompressMime } from "../../core/utils.js";
import type { DecompressStream } from "@structured-world/structured-zstd";
import { decryptReaderToWriter } from "../../core/streaming.js";
import type {
  MajikFileEncryptionIdentity,
  MajikFileIdentity,
  MajikFileRecipient,
  DecodedMjkb,
} from "../../core/types.js";
import {
  inspectMjkbWithProtocol,
  parseMjkbWithProtocol,
} from "../protocol-dispatcher.js";
import { MjkbV4ZstdFrameTracker } from "../v4/zstd-frame-tracker.js";
import { MJKB_V4_DEFAULT_MAX_ZSTD_WINDOW_BYTES } from "../v4/stream.js";
import { encryptMjkbV4SharedContainer } from "../v4/container.js";
import { MajikSignatureRecordV1 } from "@majikah/majik-signature";
import type { MjkbInspectionResult } from "../protocol-dispatcher.js";

const MJKB_PREFIX_BYTES = 4 + 1 + 12 + 4;
const MJKB_MAX_JSON_PAYLOAD_BYTES = 1024 * 1024;
const V3_MANIFEST_TRAILER_BYTES = 4 + 56 + 16;
const DEFAULT_MAX_SIGNATURE_BYTES = 1024 * 1024;

export interface MajikFileV4MigrationSink {
  /**
   * Append bytes to unpublished/temporary destination storage.
   * The sink must consume or copy the supplied bytes before resolving.
   */
  write(bytes: Uint8Array): void | Promise<void>;
  /** Atomically publish only after migration has fully authenticated and completed. */
  commit(): void | Promise<void>;
  /** Discard all staged output. Must be safe to call after a failed write/commit. */
  abort(reason: unknown): void | Promise<void>;
}

export interface MajikFileMigrationProvenance {
  readonly sourceVersion: 1 | 2 | 3;
  readonly targetVersion: 4;
  readonly sourceArtifactSha256: string;
  readonly sourceContainerSha256: string;
  readonly sourcePlaintextSha256: string;
  readonly targetContainerSha256: string;
  readonly sourceDecryption: "authenticated";
  readonly sourceMetadataIntegrity: "bound-to-source-aead" | "not-bound-to-source-aead";
  readonly sourceSignature: {
    readonly attached: boolean;
    readonly rawBytes: Uint8Array | null;
    readonly parsed: MajikSignatureRecordV1 | null;
    readonly verification: "not-verified";
    readonly scope: "source-container-only";
  };
}

export interface MajikFileV3StreamingMigrationOptions {
  readonly sourceIdentity: Pick<MajikFileIdentity, "fingerprint" | "mlKemSecretKey">;
  readonly targetIdentity: MajikFileEncryptionIdentity;
  readonly recipients?: readonly MajikFileRecipient[];
  readonly originalName?: string | null;
  readonly mimeType?: string | null;
  readonly compressionApplied?: boolean;
  readonly compressionLevel?: number;
  readonly maxBytes?: bigint | number;
  readonly maxTransformedBytes?: bigint | number;
  readonly maxZstdWindowBytes?: bigint | number;
  readonly maxSignatureBytes?: number;
  readonly signal?: AbortSignal;
}

export interface PreparedMjkbBlob {
  readonly body: Blob;
  readonly inspection: MjkbInspectionResult;
  readonly decoded: DecodedMjkb;
  readonly ciphertextOffset: number;
  readonly signatureAttached: boolean;
  readonly signatureRawBytes: Uint8Array | null;
  readonly signature: MajikSignatureRecordV1 | null;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
}

async function sha256Blob(blob: Blob): Promise<string> {
  const hasher = new SHA256();
  const reader = blob.stream().getReader();
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) break;
      if (!(next.value instanceof Uint8Array)) {
        throw MajikFileError.invalidInput("Blob stream produced a non-Uint8Array chunk");
      }
      hasher.update(next.value);
    }
    return toHex(hasher.digest());
  } finally {
    reader.releaseLock();
  }
}

function readU32be(bytes: Uint8Array, offset: number): number {
  if (offset < 0 || offset + 4 > bytes.byteLength) {
    throw MajikFileError.formatError("Truncated unsigned 32-bit integer");
  }
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, false);
}

function readU64be(bytes: Uint8Array, offset: number): bigint {
  if (offset < 0 || offset + 8 > bytes.byteLength) {
    throw MajikFileError.formatError("Truncated unsigned 64-bit integer");
  }
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 8).getBigUint64(0, false);
}

function validateSignatureLimit(maxSignatureBytes: number): void {
  if (!Number.isSafeInteger(maxSignatureBytes) || maxSignatureBytes < 0) {
    throw MajikFileError.invalidInput("maxSignatureBytes must be a non-negative safe integer");
  }
}

function parseSignature(rawBytes: Uint8Array | null): MajikSignatureRecordV1 | null {
  if (!rawBytes) return null;
  try {
    return MajikSignatureRecordV1.fromJSON(
      JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(rawBytes)),
    );
  } catch {
    return null;
  }
}

/**
 * Reads only the bounded MJKB header/JSON payload and optional MJKS footer
 * from a Blob. The encrypted body is not loaded into memory.
 */
export async function prepareMjkbBlob(
  source: Blob,
  maxSignatureBytes = DEFAULT_MAX_SIGNATURE_BYTES,
): Promise<PreparedMjkbBlob> {
  if (!source || typeof source.slice !== "function" || !Number.isSafeInteger(source.size)) {
    throw MajikFileError.invalidInput("A replayable Blob source is required");
  }
  validateSignatureLimit(maxSignatureBytes);
  if (source.size < MJKB_PREFIX_BYTES + 1) {
    throw MajikFileError.formatError("MJKB Blob is too short to contain a header and payload");
  }

  let bodySize = source.size;
  let signatureAttached = false;
  let signatureRawBytes: Uint8Array | null = null;

  if (source.size >= MJKS_MAGIC_LEN) {
    const footer = new Uint8Array(await source.slice(source.size - MJKS_MAGIC_LEN).arrayBuffer());
    if (
      footer[0] === MJKS_MAGIC[0] &&
      footer[1] === MJKS_MAGIC[1] &&
      footer[2] === MJKS_MAGIC[2] &&
      footer[3] === MJKS_MAGIC[3]
    ) {
      if (source.size < MJKS_OVERHEAD + MJKB_PREFIX_BYTES + 1) {
        throw MajikFileError.formatError("Malformed MJKS trailer: truncated length field");
      }
      const lengthBytes = new Uint8Array(
        await source.slice(source.size - MJKS_OVERHEAD, source.size - MJKS_MAGIC_LEN).arrayBuffer(),
      );
      const signatureLength = readU32be(lengthBytes, 0);
      if (
        signatureLength <= 0 ||
        signatureLength > maxSignatureBytes ||
        signatureLength + MJKS_OVERHEAD + MJKB_PREFIX_BYTES + 1 > source.size
      ) {
        throw MajikFileError.formatError("Malformed MJKS trailer: invalid or excessive signature length");
      }
      bodySize = source.size - MJKS_OVERHEAD - signatureLength;
      signatureRawBytes = new Uint8Array(
        await source.slice(bodySize, source.size - MJKS_OVERHEAD).arrayBuffer(),
      );
      signatureAttached = true;
    }
  }

  const body = source.slice(0, bodySize);
  if (body.size < MJKB_PREFIX_BYTES + 1) {
    throw MajikFileError.formatError("MJKB container body is too short");
  }

  const fixedHeader = new Uint8Array(
    await body.slice(0, MJKB_PREFIX_BYTES).arrayBuffer(),
  );
  if (
    fixedHeader[0] !== 0x4d ||
    fixedHeader[1] !== 0x4a ||
    fixedHeader[2] !== 0x4b ||
    fixedHeader[3] !== 0x42
  ) {
    throw MajikFileError.formatError('Malformed .mjkb: missing "MJKB" magic bytes');
  }

  const declaredVersion = fixedHeader[4];
  if (declaredVersion === 4) {
    throw MajikFileError.invalidInput(
      "MJKB V4 is already current; migration accepts predecessor versions V1–V3 only",
    );
  }
  if (declaredVersion !== 1 && declaredVersion !== 2 && declaredVersion !== 3) {
    throw MajikFileError.unsupportedVersion(declaredVersion, 3);
  }

  const payloadLength = readU32be(fixedHeader, 17);
  if (
    payloadLength <= 0 ||
    payloadLength > MJKB_MAX_JSON_PAYLOAD_BYTES ||
    BigInt(MJKB_PREFIX_BYTES) + BigInt(payloadLength) + 1n > BigInt(body.size)
  ) {
    throw MajikFileError.formatError("Invalid MJKB JSON payload length");
  }

  const probeLength = MJKB_PREFIX_BYTES + payloadLength + 1;
  const probe = new Uint8Array(await body.slice(0, probeLength).arrayBuffer());
  const inspection = inspectMjkbWithProtocol(probe);
  const decoded = parseMjkbWithProtocol(probe).decoded;

  return Object.freeze({
    body,
    inspection,
    decoded,
    ciphertextOffset: MJKB_PREFIX_BYTES + payloadLength,
    signatureAttached,
    signatureRawBytes,
    signature: parseSignature(signatureRawBytes),
  });
}

/** True only for known, recoverable allocation failures; generic RangeErrors are not retried. */
export function isRecoverableMemoryPressure(error: unknown): boolean {
  if (!error || typeof error !== "object") return false;
  const candidate = error as { name?: unknown; code?: unknown; message?: unknown };
  if (candidate.name === "OutOfMemoryError") return true;
  if (
    candidate.code === "ERR_MEMORY_ALLOCATION_FAILED" ||
    candidate.code === "ERR_OUT_OF_MEMORY" ||
    candidate.code === "ERR_BUFFER_TOO_LARGE"
  ) {
    return true;
  }
  const message = typeof candidate.message === "string" ? candidate.message : "";
  const allocationMessage =
    /array buffer allocation failed|invalid typed array length|invalid array length|memory allocation failed|out of memory/i.test(message);
  return candidate.name === "RangeError" && allocationMessage;
}

function toSafeMaxBytes(value: bigint | number | undefined): number {
  const resolved = value ?? MAX_FILE_SIZE_BYTES;
  if (typeof resolved === "bigint") {
    if (resolved < 0n || resolved > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw MajikFileError.invalidInput(
        "V3 streaming migration maxBytes must fit within JavaScript's safe integer range",
      );
    }
    return Number(resolved);
  }
  if (!Number.isSafeInteger(resolved) || resolved < 0) {
    throw MajikFileError.invalidInput("maxBytes must be a non-negative safe integer");
  }
  return resolved;
}



const LEGACY_DECRYPT_FEED_BYTES = 16 * 1024;
const LEGACY_GCM_MAX_CIPHERTEXT_BYTES = (1n << 36n) - 32n;

function throwIfMigrationAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw signal.reason ?? new Error("MJKB migration was aborted");
  }
}

function toSafeLimit(value: bigint | number | undefined, label: string): number {
  const resolved = value ?? MAX_FILE_SIZE_BYTES;
  if (typeof resolved === "bigint") {
    if (resolved < 0n || resolved > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw MajikFileError.invalidInput(
        label + " must fit within JavaScript's safe integer range",
      );
    }
    return Number(resolved);
  }
  if (!Number.isSafeInteger(resolved) || resolved < 0) {
    throw MajikFileError.invalidInput(label + " must be a non-negative safe integer");
  }
  return resolved;
}

function toZstdWindowLimit(value: bigint | number | undefined): number {
  const resolved = value ?? MJKB_V4_DEFAULT_MAX_ZSTD_WINDOW_BYTES;
  const maximum = BigInt(MJKB_V4_DEFAULT_MAX_ZSTD_WINDOW_BYTES);
  if (typeof resolved === "bigint") {
    if (resolved <= 0n || resolved > maximum) {
      throw MajikFileError.invalidInput(
        "maxZstdWindowBytes must be positive and no greater than the streaming decoder's 128 MiB ceiling",
      );
    }
    return Number(resolved);
  }
  if (
    !Number.isSafeInteger(resolved) ||
    resolved <= 0 ||
    resolved > MJKB_V4_DEFAULT_MAX_ZSTD_WINDOW_BYTES
  ) {
    throw MajikFileError.invalidInput(
      "maxZstdWindowBytes must be positive and no greater than the streaming decoder's 128 MiB ceiling",
    );
  }
  return resolved;
}

async function* decryptLegacyPlaintextStream(
  ciphertext: Blob,
  payload: DecodedMjkb["payload"],
  aesKey: Uint8Array,
  nonce: Uint8Array,
  limits: {
    readonly maxBytes: number;
    readonly maxTransformedBytes: number;
    readonly maxZstdWindowBytes: number;
    readonly signal?: AbortSignal;
  },
): AsyncGenerator<Uint8Array> {
  const shouldDecompress = hasCompressionFlag(payload)
    ? payload.z
    : shouldCompressMime(payload.m);
  const compressionAlgorithm = hasCompressionAlg(payload)
    ? payload.ca
    : COMPRESSION_SUITE.alg;

  if (shouldDecompress && compressionAlgorithm !== COMPRESSION_SUITE.alg) {
    throw MajikFileError.unsupportedCompressionAlg(compressionAlgorithm);
  }

  const decoder: DecompressStream | undefined = shouldDecompress
    ? await createDecompressStream()
    : undefined;
  const frameTracker = decoder
    ? new MjkbV4ZstdFrameTracker(limits.maxZstdWindowBytes)
    : undefined;
  let transformedBytes = 0n;
  let plaintextBytes = 0n;

  const emitPlaintext = async function* (
    bytes: Uint8Array,
  ): AsyncGenerator<Uint8Array> {
    if (bytes.byteLength === 0) return;
    const next = plaintextBytes + BigInt(bytes.byteLength);
    if (next > BigInt(limits.maxBytes)) {
      throw MajikFileError.sizeExceeded(
        next > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(next),
        limits.maxBytes,
      );
    }
    plaintextBytes = next;
    yield bytes;
  };

  try {
    for await (const transformed of decryptLegacyAesGcmBlob(ciphertext, aesKey, nonce)) {
      try {
        throwIfMigrationAborted(limits.signal);
        transformedBytes += BigInt(transformed.byteLength);
        if (transformedBytes > BigInt(limits.maxTransformedBytes)) {
          throw MajikFileError.sizeExceeded(
            transformedBytes > BigInt(Number.MAX_SAFE_INTEGER)
              ? Number.MAX_SAFE_INTEGER
              : Number(transformedBytes),
            limits.maxTransformedBytes,
          );
        }

        if (!decoder || !frameTracker) {
          yield* emitPlaintext(transformed);
          continue;
        }

        frameTracker.push(transformed);
        for (
          let offset = 0;
          offset < transformed.byteLength;
          offset += LEGACY_DECRYPT_FEED_BYTES
        ) {
          throwIfMigrationAborted(limits.signal);
          const decoded = decoder.push(
            transformed.subarray(
              offset,
              Math.min(offset + LEGACY_DECRYPT_FEED_BYTES, transformed.byteLength),
            ),
          );
          if (decoded.byteLength > 0) {
            try {
              yield* emitPlaintext(decoded);
            } finally {
              secureFill(decoded);
            }
          }
        }
      } finally {
        secureFill(transformed);
      }
    }

    if (decoder && frameTracker) {
      throwIfMigrationAborted(limits.signal);
      const finalPlaintext = decoder.finish();
      frameTracker.assertComplete();
      if (finalPlaintext.byteLength > 0) {
        try {
          yield* emitPlaintext(finalPlaintext);
        } finally {
          secureFill(finalPlaintext);
        }
      }
    }
  } catch (error) {
    if (error instanceof MajikFileError || error instanceof DOMException) throw error;
    throw MajikFileError.decryptionFailed(
      "Legacy MJKB V1/V2 streaming decryption or decompression failed",
      error,
    );
  } finally {
    decoder?.free();
  }
}

/**
 * Stream a legacy V1/V2 single-message AES-GCM container into V4.
 *
 * The V1/V2 layout has one authentication tag at the end of the entire
 * ciphertext, not one tag per chunk. Pass one authenticates/decompresses the
 * whole source while retaining only a digest and byte count, which supplies
 * V4's authenticated originalSize metadata. Pass two repeats the same
 * operation and streams provisional plaintext only into the V4 encryptor.
 * The V4 output remains unpublished until the second GCM tag, decompression
 * frame, byte count, and plaintext digest all pass.
 */
export async function migrateV1V2BlobToV4Stream(
  source: Blob,
  destination: MajikFileV4MigrationSink,
  options: MajikFileV3StreamingMigrationOptions,
): Promise<MajikFileMigrationProvenance> {
  if (
    !destination ||
    typeof destination.write !== "function" ||
    typeof destination.commit !== "function" ||
    typeof destination.abort !== "function"
  ) {
    throw MajikFileError.invalidInput(
      "A transactional migration sink with write, commit, and abort is required",
    );
  }

  let prepared: PreparedMjkbBlob | undefined;
  let aesKey: Uint8Array | undefined;
  let committed = false;
  let targetHasher: SHA256 | undefined;

  try {
    if (!options?.sourceIdentity?.fingerprint?.trim()) {
      throw MajikFileError.invalidInput("sourceIdentity.fingerprint is required");
    }
    if (!options.sourceIdentity.mlKemSecretKey) {
      throw MajikFileError.invalidInput("sourceIdentity.mlKemSecretKey is required");
    }
    if (!options.targetIdentity) {
      throw MajikFileError.invalidInput("targetIdentity is required");
    }

    prepared = await prepareMjkbBlob(
      source,
      options.maxSignatureBytes ?? DEFAULT_MAX_SIGNATURE_BYTES,
    );
    if (prepared.inspection.version !== 1 && prepared.inspection.version !== 2) {
      throw MajikFileError.invalidInput(
        "Legacy streaming migration accepts MJKB V1 or V2 only",
      );
    }
    if (prepared.body.size - prepared.ciphertextOffset < 16) {
      throw MajikFileError.formatError(
        "Legacy MJKB ciphertext is truncated before its 16-byte AES-GCM tag",
      );
    }

    const maxBytes = toSafeLimit(options.maxBytes, "maxBytes");
    const maxTransformedBytes = toSafeLimit(
      options.maxTransformedBytes,
      "maxTransformedBytes",
    );
    const maxZstdWindowBytes = toZstdWindowLimit(options.maxZstdWindowBytes);
    const ciphertext = prepared.body.slice(prepared.ciphertextOffset);

    // Reject impossible GCM lengths before key decapsulation or stream setup.
    if (BigInt(ciphertext.size - 16) > LEGACY_GCM_MAX_CIPHERTEXT_BYTES) {
      throw MajikFileError.formatError(
        "Legacy AES-GCM ciphertext exceeds the standard GCM message limit",
      );
    }

    const sourceIdentity = options.sourceIdentity;
    aesKey = resolveAesKeyFromPayload(prepared.decoded.payload, sourceIdentity);
    if (!(aesKey instanceof Uint8Array) || aesKey.byteLength !== 32) {
      throw MajikFileError.decryptionFailed(
        "Legacy recipient-key recovery returned an invalid AES-256 key",
      );
    }

    const limits = {
      maxBytes,
      maxTransformedBytes,
      maxZstdWindowBytes,
      signal: options.signal,
    };

    // First pass: authenticate the legacy GCM message and complete the Zstd
    // frame/checksum without retaining plaintext bytes.
    const firstPassHasher = new SHA256();
    let originalBytes = 0n;
    for await (const plaintext of decryptLegacyPlaintextStream(
      ciphertext,
      prepared.decoded.payload,
      aesKey,
      prepared.decoded.iv,
      limits,
    )) {
      throwIfMigrationAborted(options.signal);
      originalBytes += BigInt(plaintext.byteLength);
      firstPassHasher.update(plaintext);
    }
    const sourcePlaintextSha256 = toHex(firstPassHasher.digest());

    const originalName =
      options.originalName === undefined
        ? prepared.inspection.file.name
        : options.originalName;
    const mimeType =
      options.mimeType === undefined
        ? prepared.inspection.file.mimeType
        : options.mimeType;

    const [sourceArtifactSha256, sourceContainerSha256] = await Promise.all([
      sha256Blob(source),
      sha256Blob(prepared.body),
    ]);

    targetHasher = new SHA256();
    const targetWriter = new WritableStream<Uint8Array>({
      async write(chunk) {
        targetHasher!.update(chunk);
        await destination.write(chunk);
      },
      close() {
        // The outer transaction commits only after both legacy passes and
        // the V4 content digest have been compared.
      },
      abort() {
        // The outer transaction performs exactly one destination rollback.
      },
    });

    const secondPassHasher = new SHA256();
    let secondPassBytes = 0n;
    async function* secondPassPlaintext(): AsyncGenerator<Uint8Array> {
      for await (const plaintext of decryptLegacyPlaintextStream(
        ciphertext,
        prepared!.decoded.payload,
        aesKey!,
        prepared!.decoded.iv,
        limits,
      )) {
        throwIfMigrationAborted(options.signal);
        secondPassBytes += BigInt(plaintext.byteLength);
        secondPassHasher.update(plaintext);
        yield plaintext;
      }

      const secondPassDigest = toHex(secondPassHasher.digest());
      if (
        secondPassBytes !== originalBytes ||
        secondPassDigest !== sourcePlaintextSha256
      ) {
        throw MajikFileError.decryptionFailed(
          "Legacy MJKB changed between verification and V4 encryption passes",
        );
      }
    }

    const encrypted = await encryptMjkbV4SharedContainer(
      secondPassPlaintext(),
      targetWriter,
      {
        owner: options.targetIdentity,
        recipients: options.recipients ?? [],
        file: {
          name: originalName,
          mimeType,
          originalSize: originalBytes,
        },
      },
      {
        compressionApplied:
          options.compressionApplied ?? shouldCompressMime(mimeType),
        compressionLevel: options.compressionLevel,
        maxBytes,
        maxTransformedBytes: options.maxTransformedBytes,
        maxZstdWindowBytes,
        signal: options.signal,
      },
    );

    if (
      encrypted.originalBytes !== originalBytes ||
      toHex(encrypted.contentDigest) !== sourcePlaintextSha256
    ) {
      throw MajikFileError.decryptionFailed(
        "Legacy source plaintext and V4 encrypted content digest do not match",
      );
    }

    const targetContainerSha256 = toHex(targetHasher.digest());
    const provenance: MajikFileMigrationProvenance = Object.freeze({
      sourceVersion: prepared.inspection.version as 1 | 2,
      targetVersion: 4 as const,
      sourceArtifactSha256,
      sourceContainerSha256,
      sourcePlaintextSha256,
      targetContainerSha256,
      sourceDecryption: "authenticated" as const,
      sourceMetadataIntegrity: "not-bound-to-source-aead" as const,
      sourceSignature: Object.freeze({
        attached: prepared.signatureAttached,
        rawBytes: prepared.signatureRawBytes?.slice() ?? null,
        parsed: prepared.signature,
        verification: "not-verified" as const,
        scope: "source-container-only" as const,
      }),
    });

    await destination.commit();
    committed = true;
    return provenance;
  } catch (error) {
    if (!committed) {
      try {
        await destination.abort(error);
      } catch (cleanupError) {
        throw new AggregateError(
          [error, cleanupError],
          "V1/V2-to-V4 streaming migration failed and destination rollback also failed",
        );
      }
    }
    throw error;
  } finally {
    if (aesKey) secureFill(aesKey);
    targetHasher = undefined;
    if (prepared?.signatureRawBytes) secureFill(prepared.signatureRawBytes);
  }
}

/**
 * Streams a V3 Blob through its authenticated V3 decryptor and directly into
 * the V4 shared-container writer. The V3 final-manifest size is read only as
 * provisional metadata; V3 AEAD verification and actual output-size checks
 * must succeed before the destination sink is committed.
 */
export async function migrateV3BlobToV4Stream(
  source: Blob,
  destination: MajikFileV4MigrationSink,
  options: MajikFileV3StreamingMigrationOptions,
): Promise<MajikFileMigrationProvenance> {
  if (
    !destination ||
    typeof destination.write !== "function" ||
    typeof destination.commit !== "function" ||
    typeof destination.abort !== "function"
  ) {
    throw MajikFileError.invalidInput(
      "A transactional migration sink with write, commit, and abort is required",
    );
  }

  let prepared: PreparedMjkbBlob | undefined;
  let committed = false;
  let targetHasher: SHA256 | undefined;

  try {
    if (!options?.sourceIdentity?.fingerprint?.trim()) {
      throw MajikFileError.invalidInput("sourceIdentity.fingerprint is required");
    }
    if (!options.sourceIdentity.mlKemSecretKey) {
      throw MajikFileError.invalidInput("sourceIdentity.mlKemSecretKey is required");
    }
    if (!options.targetIdentity) {
      throw MajikFileError.invalidInput("targetIdentity is required");
    }

    prepared = await prepareMjkbBlob(
      source,
      options.maxSignatureBytes ?? DEFAULT_MAX_SIGNATURE_BYTES,
    );
    if (prepared.inspection.version !== 3) {
      throw MajikFileError.invalidInput(
        "Streaming migration currently supports MJKB V3 only; V1/V2 retain whole-buffer legacy decryption",
      );
    }
    if (prepared.body.size < MJKB_PREFIX_BYTES + V3_MANIFEST_TRAILER_BYTES) {
      throw MajikFileError.formatError("MJKB V3 body is too short to contain a final manifest");
    }

    const manifestTrailer = new Uint8Array(
      await prepared.body
        .slice(prepared.body.size - V3_MANIFEST_TRAILER_BYTES)
        .arrayBuffer(),
    );
    if (readU32be(manifestTrailer, 0) !== 0) {
      throw MajikFileError.formatError("MJKB V3 final manifest marker is missing");
    }
    // This is unauthenticated until decryptReaderToWriter verifies the AEAD
    // manifest tag. It is used only as a provisional V4 header value.
    const declaredOriginalSize = readU64be(manifestTrailer, 4 + 16);
    if (declaredOriginalSize > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw MajikFileError.formatError(
        "MJKB V3 plaintext size exceeds the current streaming reader's safe integer range",
      );
    }

    const maxBytes = toSafeMaxBytes(options.maxBytes);
    if (declaredOriginalSize > BigInt(maxBytes)) {
      throw MajikFileError.sizeExceeded(
        Number(declaredOriginalSize),
        maxBytes,
      );
    }

    const originalName =
      options.originalName === undefined
        ? prepared.inspection.file.name
        : options.originalName;
    const mimeType =
      options.mimeType === undefined
        ? prepared.inspection.file.mimeType
        : options.mimeType;

    const [sourceArtifactSha256, sourceContainerSha256] = await Promise.all([
      sha256Blob(source),
      sha256Blob(prepared.body),
    ]);

    targetHasher = new SHA256();
    const targetWriter = new WritableStream<Uint8Array>({
      async write(chunk) {
        targetHasher!.update(chunk);
        await destination.write(chunk);
      },
      close() {
        // Do not commit here. The source V3 manifest and both stream results
        // are checked by this function after the target writer has closed.
      },
      abort() {
        // The outer transaction owns sink abort so it happens exactly once.
      },
    });

    const bridge = new TransformStream<Uint8Array, Uint8Array>(
      {
        transform(chunk, controller) {
          // The V3 decryptor zeroizes its plaintext buffer after write()
          // resolves. Copy before enqueueing so the V4 consumer never observes
          // a buffer that the source reader may subsequently wipe.
          controller.enqueue(chunk.slice());
        },
      },
      { highWaterMark: 1 },
      { highWaterMark: 1 },
    );

    const decryptPromise = decryptReaderToWriter(
      prepared.body.stream(),
      bridge.writable,
      options.sourceIdentity,
      { maxBytes, signal: options.signal },
    );

    const encryptPromise = encryptMjkbV4SharedContainer(
      bridge.readable,
      targetWriter,
      {
        owner: options.targetIdentity,
        recipients: options.recipients ?? [],
        file: {
          name: originalName,
          mimeType,
          originalSize: declaredOriginalSize,
        },
      },
      {
        compressionApplied:
          options.compressionApplied ?? shouldCompressMime(mimeType),
        compressionLevel: options.compressionLevel,
        maxBytes,
        maxTransformedBytes: options.maxTransformedBytes,
        maxZstdWindowBytes: options.maxZstdWindowBytes,
        signal: options.signal,
      },
    );

    const [decryptedResult, encryptedResult] = await Promise.allSettled([
      decryptPromise,
      encryptPromise,
    ]);
    if (decryptedResult.status === "rejected") throw decryptedResult.reason;
    if (encryptedResult.status === "rejected") throw encryptedResult.reason;

    if (
      BigInt(decryptedResult.value.originalBytes) !== declaredOriginalSize ||
      decryptedResult.value.fileHash !== toHex(encryptedResult.value.contentDigest)
    ) {
      throw MajikFileError.decryptionFailed(
        "V3 source digest or authenticated size does not match the V4 migration stream",
      );
    }

    const targetContainerSha256 = toHex(targetHasher.digest());
    const provenance: MajikFileMigrationProvenance = Object.freeze({
      sourceVersion: 3 as const,
      targetVersion: 4 as const,
      sourceArtifactSha256,
      sourceContainerSha256,
      sourcePlaintextSha256: decryptedResult.value.fileHash,
      targetContainerSha256,
      sourceDecryption: "authenticated" as const,
      sourceMetadataIntegrity: "bound-to-source-aead" as const,
      sourceSignature: Object.freeze({
        attached: prepared.signatureAttached,
        rawBytes: prepared.signatureRawBytes?.slice() ?? null,
        parsed: prepared.signature,
        verification: "not-verified" as const,
        scope: "source-container-only" as const,
      }),
    });

    await destination.commit();
    committed = true;
    return provenance;
  } catch (error) {
    if (!committed) {
      try {
        await destination.abort(error);
      } catch (cleanupError) {
        throw new AggregateError(
          [error, cleanupError],
          "V3-to-V4 streaming migration failed and destination rollback also failed",
        );
      }
    }
    throw error;
  } finally {
    if (targetHasher) {
      // The digest has been finalized on success; dropping the reference is
      // sufficient on failure because the hasher contains no key material.
      targetHasher = undefined;
    }
    if (prepared?.signatureRawBytes) secureFill(prepared.signatureRawBytes);
  }
}
