import { MAX_LEGACY_GROUP_ENTRIES, MJKB_MAGIC } from "../core/mjkb-codec.js";
import {
  MJKB_VERSION,
  MJKB_VERSION_LEGACY,
  MJKB_VERSION_V2,
  MJKB_SUPPORTED_VERSIONS,
} from "../core/crypto/constants.js";
import { MajikFileError } from "../core/error.js";
import { mjkbV1ProtocolHandler } from "./v1/handler.js";
import { mjkbV2ProtocolHandler } from "./v2/handler.js";
import { mjkbV3ProtocolHandler } from "./v3/handler.js";
import type {
  MjkbProtocolVersion,
  ProtocolDecryptIdentity,
  ProtocolDecryptResult,
  ProtocolHandler,
} from "./protocol-handler.js";
import {
  MJKB_V4_FORMAT_VERSION,
  MJKB_V4_HEADER_BYTES,
} from "../core/crypto/transcripts/mjkb-v4.js";
import {
  parseMjkbV4Header,
  parseMjkbV4Metadata,
} from "./v4/header.js";
import type { MjkbV4ParsedMetadata } from "./v4/header.js";
import type {
  DecryptCompressionOptions,
  DecodedMjkb,
} from "../core/types.js";

export type MjkbContainerVersion = MjkbProtocolVersion | typeof MJKB_V4_FORMAT_VERSION;

const protocolHandlers: ReadonlyMap<number, ProtocolHandler> = new Map<number, ProtocolHandler>([
  [MJKB_VERSION_LEGACY, mjkbV1ProtocolHandler],
  [MJKB_VERSION_V2, mjkbV2ProtocolHandler],
  [MJKB_VERSION, mjkbV3ProtocolHandler],
]);

function readDeclaredVersion(binary: Uint8Array): MjkbContainerVersion {
  if (binary.byteLength < MJKB_MAGIC.length + 1) {
    throw MajikFileError.formatError(
      "Malformed .mjkb: too short to contain a valid header",
    );
  }

  for (let index = 0; index < MJKB_MAGIC.length; index += 1) {
    if (binary[index] !== MJKB_MAGIC[index]) {
      throw MajikFileError.formatError(
        'Malformed .mjkb: missing "MJKB" magic bytes',
      );
    }
  }

  const version = binary[MJKB_MAGIC.length];
  if (
    !(MJKB_SUPPORTED_VERSIONS as readonly number[]).includes(version) &&
    version !== MJKB_V4_FORMAT_VERSION
  ) {
    throw MajikFileError.unsupportedVersion(version, MJKB_VERSION);
  }
  return version as MjkbContainerVersion;
}

export interface ParsedMjkbProtocol {
  readonly version: MjkbProtocolVersion;
  readonly decoded: DecodedMjkb;
}

export interface MjkbInspectionRecipient {
  /** Legacy single-recipient formats do not identify the account in metadata. */
  readonly identityFingerprint: string | null;
  /** V4 stores the canonical public identity string. Legacy payloads do not. */
  readonly identityPublicKey: string | null;
  /** Permanent KEM KeyId; legacy formats used the implicit ML-KEM-768 suite. */
  readonly kemKeyId: string | null;
  /** Domain-separated KEM public-key fingerprint, available in V4 only. */
  readonly kemKeyFingerprint: Uint8Array | null;
}

export interface MjkbInspectionResult {
  readonly version: MjkbContainerVersion;
  readonly payloadEncoding: "json" | "cbor";
  readonly distributionMode: "single" | "group" | "shared" | "per-recipient";
  readonly file: {
    readonly name: string | null;
    readonly mimeType: string | null;
    /** Legacy V1–V3 payloads do not encode the original byte size. */
    readonly originalSize: bigint | null;
  };
  readonly recipients: readonly MjkbInspectionRecipient[];
  readonly compression: {
    /** null means V1's legacy context/MIME policy is required to decide. */
    readonly applied: boolean | null;
    readonly algorithm: string | null;
    readonly chunkSize: number | null;
    readonly streamSuite: string | null;
  };
  /** Present in V4; null in JSON-based V1–V3 containers. */
  readonly suiteId: string | null;
  /** Public V4 container identifier; null in V1–V3. */
  readonly containerId: Uint8Array | null;
  readonly encryptedBodyBytes: number;
  /** Inspection validates public structure only; it does not authenticate ciphertext. */
  readonly cryptographicIntegrity: "not-verified";
}

function nullableText(value: unknown, label: string): string | null {
  if (value === null || typeof value === "string") return value;
  throw MajikFileError.formatError("Malformed MJKB payload: " + label + " must be text or null");
}

function inspectLegacyPayload(
  version: MjkbProtocolVersion,
  decoded: DecodedMjkb,
): MjkbInspectionResult {
  const payload = decoded.payload as unknown as Record<string, unknown>;
  const name = nullableText(payload.n, "file name");
  const mimeType = nullableText(payload.m, "MIME type");
  const group = Array.isArray(payload.keys);
  const legacyKeys = group ? payload.keys as unknown[] : [];
  let recipients: MjkbInspectionRecipient[];

  if (group) {
    if (legacyKeys.length < 1 || legacyKeys.length > MAX_LEGACY_GROUP_ENTRIES) {
      throw MajikFileError.formatError("Malformed MJKB payload: recipient count must be between 1 and " + MAX_LEGACY_GROUP_ENTRIES);
    }
    recipients = legacyKeys.map((item) => {
      if (!item || typeof item !== "object") {
        throw MajikFileError.formatError("Malformed MJKB payload: recipient entry must be an object");
      }
      const entry = item as Record<string, unknown>;
      if (
        typeof entry.fingerprint !== "string" ||
        entry.fingerprint.length === 0 ||
        typeof entry.mlKemCipherText !== "string" ||
        entry.mlKemCipherText.length === 0 ||
        typeof entry.encryptedAesKey !== "string" ||
        entry.encryptedAesKey.length === 0
      ) {
        throw MajikFileError.formatError("Malformed MJKB payload: recipient entry is incomplete");
      }
      return Object.freeze({
        identityFingerprint: entry.fingerprint,
        identityPublicKey: null,
        kemKeyId: null,
        kemKeyFingerprint: null,
      });
    });
  } else {
    if (
      typeof payload.mlKemCipherText !== "string" ||
      payload.mlKemCipherText.length === 0
    ) {
      throw MajikFileError.formatError("Malformed MJKB payload: single-recipient encapsulation is missing");
    }
    recipients = [{
      identityFingerprint: null,
      identityPublicKey: null,
      kemKeyId: null,
      kemKeyFingerprint: null,
    }];
  }

  let compressionApplied: boolean | null = null;
  let compressionAlgorithm: string | null = null;
  let chunkSize: number | null = null;
  let streamSuite: string | null = null;

  if (version === 1) {
    if (payload.c !== null && typeof payload.c !== "string") {
      throw MajikFileError.formatError("Malformed MJKB v1 payload: context must be text or null");
    }
  } else {
    if (typeof payload.z !== "boolean") {
      throw MajikFileError.formatError("Malformed MJKB payload: compression flag must be boolean");
    }
    compressionApplied = payload.z;
    if (payload.ca !== undefined && typeof payload.ca !== "string") {
      throw MajikFileError.formatError("Malformed MJKB payload: compression algorithm must be text");
    }
    compressionAlgorithm = payload.z ? (typeof payload.ca === "string" ? payload.ca : "zstd") : null;
    if (version === 3) {
      if (
        !Number.isSafeInteger(payload.chunkSize) ||
        (payload.chunkSize as number) <= 0 ||
        typeof payload.streamSuite !== "string" ||
        payload.streamSuite.length === 0
      ) {
        throw MajikFileError.formatError("Malformed MJKB v3 payload fields");
      }
      chunkSize = payload.chunkSize as number;
      streamSuite = payload.streamSuite;
    }
  }

  return Object.freeze({
    version,
    payloadEncoding: "json" as const,
    distributionMode: group ? "group" as const : "single" as const,
    file: Object.freeze({ name, mimeType, originalSize: null }),
    recipients: Object.freeze(recipients),
    compression: Object.freeze({
      applied: compressionApplied,
      algorithm: compressionAlgorithm,
      chunkSize,
      streamSuite,
    }),
    suiteId: null,
    containerId: null,
    encryptedBodyBytes: decoded.ciphertext.byteLength,
    cryptographicIntegrity: "not-verified" as const,
  });
}

/**
 * Inspect the public structure of an MJKB V1–V4 body without a private key.
 *
 * V1–V3 retain their JSON compatibility readers. V4 parses the fixed header
 * and deterministic-CBOR schema only. This does not decrypt, decompress,
 * authenticate encrypted records, or verify an attached MJKS signature.
 * The caller must strip an optional MJKS trailer before using this function.
 */
export function inspectMjkbWithProtocol(binary: Uint8Array): MjkbInspectionResult {
  if (!(binary instanceof Uint8Array)) {
    throw MajikFileError.invalidInput("MJKB inspection input must be a Uint8Array");
  }

  const version = readDeclaredVersion(binary);
  if (version !== MJKB_V4_FORMAT_VERSION) {
    const parsed = parseMjkbWithProtocol(binary);
    return inspectLegacyPayload(parsed.version, parsed.decoded);
  }

  if (binary.byteLength < MJKB_V4_HEADER_BYTES) {
    throw MajikFileError.formatError("Malformed MJKB v4: truncated fixed header");
  }
  const headerBytes = binary.subarray(0, MJKB_V4_HEADER_BYTES);
  const header = parseMjkbV4Header(headerBytes);
  const payloadEnd = MJKB_V4_HEADER_BYTES + header.payloadLength;
  if (payloadEnd > binary.byteLength) {
    throw MajikFileError.formatError("Malformed MJKB v4: truncated deterministic-CBOR payload");
  }
  const metadata: MjkbV4ParsedMetadata = parseMjkbV4Metadata(
    headerBytes,
    binary.subarray(MJKB_V4_HEADER_BYTES, payloadEnd),
  );
  const encryptedBodyBytes = binary.byteLength - payloadEnd;
  if (encryptedBodyBytes === 0) {
    throw MajikFileError.formatError("Malformed MJKB v4: encrypted record stream is missing");
  }

  const payload = metadata.payload;
  return Object.freeze({
    version: MJKB_V4_FORMAT_VERSION,
    payloadEncoding: "cbor" as const,
    distributionMode: payload.mode,
    file: Object.freeze({
      name: payload.file.name,
      mimeType: payload.file.mimeType,
      originalSize: payload.file.originalSize,
    }),
    recipients: Object.freeze(payload.recipients.map((recipient) => Object.freeze({
      identityFingerprint: recipient.identityFingerprint,
      identityPublicKey: recipient.identityPublicKey,
      kemKeyId: recipient.kemKeyId,
      kemKeyFingerprint: recipient.kemKeyFingerprint.slice(),
    }))),
    compression: Object.freeze({
      applied: payload.stream.compressionApplied,
      algorithm: payload.stream.compressionApplied ? "zstd" : null,
      chunkSize: payload.stream.chunkSize,
      streamSuite: payload.suiteId,
    }),
    suiteId: payload.suiteId,
    containerId: payload.containerId.slice(),
    encryptedBodyBytes,
    cryptographicIntegrity: "not-verified" as const,
  });
}

/**
 * Select and parse exactly one protocol handler using the declared version
 * byte. A malformed version-specific payload is terminal; the dispatcher
 * never probes another reader.
 *
 * The input must contain the MJKB body only; strip an optional MJKS trailer
 * before calling this function.
 */
export function parseMjkbWithProtocol(binary: Uint8Array): ParsedMjkbProtocol {
  const version = readDeclaredVersion(binary);
  if (version === MJKB_V4_FORMAT_VERSION) {
    throw MajikFileError.invalidInput(
      "MJKB V4 is parsed through inspectMjkbWithProtocol and decrypted through the explicit V4 container APIs",
    );
  }
  const handler = protocolHandlers.get(version);
  if (!handler) {
    throw MajikFileError.unsupportedVersion(version, MJKB_VERSION);
  }

  const decoded = handler.parse(binary);
  if (decoded.version !== version) {
    throw MajikFileError.formatError(
      `MJKB dispatcher selected v${version} but parser returned v${decoded.version}`,
    );
  }

  return { version, decoded };
}

/**
 * Decrypt a container using the single handler chosen by its declared version.
 * No parse, authentication, decompression, or key error causes version fallback.
 */
export async function decryptMjkbWithProtocol(
  binary: Uint8Array,
  identity: ProtocolDecryptIdentity,
  options?: DecryptCompressionOptions,
): Promise<ProtocolDecryptResult> {
  const { version, decoded } = parseMjkbWithProtocol(binary);
  const handler = protocolHandlers.get(version);
  if (!handler) {
    throw MajikFileError.unsupportedVersion(version, MJKB_VERSION);
  }

  return handler.decrypt({ binary, decoded, identity, options });
}
