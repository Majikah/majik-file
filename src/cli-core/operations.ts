/**
 * CLI operations for MJKB containers.
 *
 * New V4 encryption/decryption uses the public streaming protocol APIs.
 * Legacy V1–V3 convenience operations are deliberately bounded by the CLI's
 * in-memory input limit; the CLI never guesses that a structural inspection
 * authenticates encrypted content.
 */
import { basename, dirname, extname, join } from "node:path";

import {
  MajikFile,
  MJKBV4,
  KEM_HANDLER_REGISTRY,
  ENCRYPTION_HANDLER_REGISTRY,
  KEY_DERIVATION_HANDLER_REGISTRY,
  COMPRESSION_CODEC_REGISTRY,
  CRYPTO_SUITE_REGISTRY,
  HASH_ALGORITHM_ID,
  HASH_HANDLER_REGISTRY,
} from "../index.js";

import {
  MAX_CLI_BUFFER_BYTES,
  createAtomicFileOutput,
  ensureDirectory,
  fileInfo,
  openReadStream,
  readBytes,
  readPrefix,
  removeFile,
  resolveCliPath,
  safeFilePart,
  writeAtomicFile,
} from "./io.js";
import {
  loadKeyFile,
  lockKey,
  toEncryptionIdentity,
  toRecipient,
  toV4DecryptIdentity,
  unlockKey,
} from "./key.js";
import { CliError, UsageError, errorMessage } from "./errors.js";
import type { CliResult } from "./types.js";

const MJKB_MAGIC = Uint8Array.of(0x4d, 0x4a, 0x4b, 0x42);
const MJKS_MAGIC = Uint8Array.of(0x4d, 0x4a, 0x4b, 0x53);
const MJKS_OVERHEAD = 8;
const MAX_CLI_SIGNATURE_BYTES = 1024 * 1024;

export interface EncryptOptions {
  readonly input: string;
  readonly key: string;
  readonly recipients: readonly string[];
  readonly distribution: "shared" | "per-recipient";
  readonly output?: string;
  readonly overwrite: boolean;
  readonly compress: boolean;
  readonly concurrency: number;
  readonly maxBytes?: number;
  readonly json: boolean;
}

export interface DecryptOptions {
  readonly input: string;
  readonly key: string;
  readonly output?: string;
  readonly overwrite: boolean;
  readonly passphraseStdin: boolean;
  readonly maxBytes?: number;
  readonly json: boolean;
}

export interface InspectOptions {
  readonly input: string;
  readonly json: boolean;
}

export interface ValidateOptions {
  readonly input: string;
  readonly verifyWith?: string;
  readonly passphraseStdin: boolean;
  readonly maxBytes?: number;
  readonly json: boolean;
}

export interface MigrateOptions {
  readonly input: string;
  readonly sourceKey: string;
  readonly targetKey: string;
  readonly recipients: readonly string[];
  readonly output?: string;
  readonly overwrite: boolean;
  readonly passphraseStdin: boolean;
  readonly maxBytes?: number;
  readonly json: boolean;
}

interface TrailerInfo {
  readonly bodyLength: number;
  readonly signatureAttached: boolean;
}

function assertRegularFile(path: string, size: number): void {
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new CliError(`Input "${path}" has an invalid size.`);
  }
}

function isMjkbV4(header: Uint8Array): boolean {
  return header.byteLength >= 5 &&
    MJKB_MAGIC.every((byte, index) => header[index] === byte) &&
    header[4] === 4;
}

/** Locate and bound an optional MJKS signature trailer without reading the body. */
async function locateSignatureTrailer(
  path: string,
  fileSize: number,
): Promise<TrailerInfo> {
  if (fileSize < MJKS_OVERHEAD) {
    return { bodyLength: fileSize, signatureAttached: false };
  }

  const magic = await readPrefix(path, MJKS_MAGIC.byteLength, fileSize - MJKS_MAGIC.byteLength);
  if (!MJKS_MAGIC.every((byte, index) => magic[index] === byte)) {
    return { bodyLength: fileSize, signatureAttached: false };
  }

  const lengthBytes = await readPrefix(path, 4, fileSize - MJKS_OVERHEAD);
  const signatureLength = new DataView(
    lengthBytes.buffer,
    lengthBytes.byteOffset,
    lengthBytes.byteLength,
  ).getUint32(0, false);
  const bodyLength = fileSize - MJKS_OVERHEAD - signatureLength;

  if (
    signatureLength < 1 ||
    signatureLength > MAX_CLI_SIGNATURE_BYTES ||
    bodyLength < 5
  ) {
    throw new CliError("Malformed MJKS signature trailer: invalid or oversized signature length.");
  }
  return { bodyLength, signatureAttached: true };
}

function summarizeInspection(value: {
  version: number;
  payloadEncoding: string;
  distributionMode: string;
  file: { name: string | null; mimeType: string | null; originalSize: bigint | null };
  recipients: readonly {
    identityFingerprint: string | null;
    identityPublicKey: string | null;
    kemKeyId: string | null;
  }[];
  compression: {
    applied: boolean | null;
    algorithm: string | null;
    chunkSize: number | null;
    streamSuite: string | null;
  };
  suiteId: string | null;
  encryptedBodyBytes: number;
  cryptographicIntegrity: string;
  signatureAttached: boolean;
}): Record<string, unknown> {
  return {
    version: value.version,
    format: `MJKB V${value.version}`,
    payloadEncoding: value.payloadEncoding,
    distributionMode: value.distributionMode,
    file: {
      name: value.file.name,
      mimeType: value.file.mimeType,
      originalSize: value.file.originalSize?.toString() ?? null,
    },
    recipients: value.recipients.map((recipient) => ({
      fingerprint: recipient.identityFingerprint,
      publicKey: recipient.identityPublicKey,
      kemKeyId: recipient.kemKeyId,
    })),
    compression: value.compression,
    suiteId: value.suiteId,
    encryptedBodyBytes: value.encryptedBodyBytes,
    cryptographicIntegrity: value.cryptographicIntegrity,
    signatureAttached: value.signatureAttached,
    signatureVerified: false,
  };
}

/** V4 inspection reads only its bounded fixed header and deterministic-CBOR metadata. */
async function inspectV4File(
  path: string,
  fileSize: number,
  trailer: TrailerInfo,
): Promise<Record<string, unknown>> {
  const fixedHeader = await readPrefix(path, 21);
  const header = MJKBV4.parseMjkbV4Header(fixedHeader);
  const minimumBodyLength = 21 + header.payloadLength;
  if (trailer.bodyLength < minimumBodyLength) {
    throw new CliError("Malformed MJKB V4 container: declared metadata extends beyond the container body.");
  }

  const payloadBytes = await readPrefix(path, header.payloadLength, 21);
  const metadata = MJKBV4.parseMjkbV4Metadata(fixedHeader, payloadBytes);
  const payload = metadata.payload;

  return {
    version: 4,
    format: "MJKB V4",
    payloadEncoding: "cbor",
    distributionMode: payload.mode,
    file: {
      name: payload.file.name,
      mimeType: payload.file.mimeType,
      originalSize: payload.file.originalSize.toString(),
    },
    recipients: payload.recipients.map((recipient) => ({
      fingerprint: recipient.identityFingerprint,
      publicKey: recipient.identityPublicKey,
      kemKeyId: recipient.kemKeyId,
    })),
    compression: {
      applied: payload.stream.compressionApplied,
      algorithm: payload.stream.compressionApplied ? "zstd" : null,
      chunkSize: payload.stream.chunkSize,
      streamSuite: "AES-256-GCM-CHUNKED-1",
    },
    suiteId: payload.suiteId,
    encryptedBodyBytes: trailer.bodyLength,
    cryptographicIntegrity: "not-verified",
    signatureAttached: trailer.signatureAttached,
    signatureVerified: false,
    fileBytes: fileSize,
  };
}

/** Common inspection path with a bounded fallback for JSON-based V1–V3. */
export async function inspectFile(path: string): Promise<Record<string, unknown>> {
  const info = await fileInfo(path);
  if (!info.isFile) throw new CliError(`Input "${path}" is not a regular file.`);
  assertRegularFile(path, info.size);

  const trailer = await locateSignatureTrailer(path, info.size);
  const prefix = await readPrefix(path, Math.min(21, trailer.bodyLength));
  if (isMjkbV4(prefix)) {
    return inspectV4File(path, info.size, trailer);
  }

  if (trailer.bodyLength > MAX_CLI_BUFFER_BYTES) {
    throw new CliError(
      `Legacy MJKB V1–V3 inspection is limited to ${MAX_CLI_BUFFER_BYTES} bytes by this CLI. V4 inspection is metadata-streamed.`,
    );
  }
  const artifact = await readBytes(path, MAX_CLI_BUFFER_BYTES);
  const inspected = await MajikFile.inspect(artifact);
  const summary = summarizeInspection(inspected);
  artifact.fill(0);
  return { ...summary, fileBytes: info.size };
}

function mimeTypeForName(name: string): string | null {
  const extension = extname(name).toLowerCase();
  const common: Record<string, string> = {
    ".txt": "text/plain",
    ".md": "text/markdown",
    ".json": "application/json",
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".mp3": "audio/mpeg",
    ".mp4": "video/mp4",
    ".mov": "video/quicktime",
    ".zip": "application/zip",
    ".csv": "text/csv",
    ".html": "text/html",
    ".xml": "application/xml",
  };
  return common[extension] ?? null;
}

function safeOutputPath(
  requested: string | undefined,
  defaultName: string,
): string {
  return resolveCliPath(requested ?? defaultName);
}

async function loadEncryptionInputs(
  ownerPath: string,
  recipientPaths: readonly string[],
): Promise<{
  owner: Awaited<ReturnType<typeof loadKeyFile>>;
  recipients: Awaited<ReturnType<typeof loadKeyFile>>[];
}> {
  if (recipientPaths.length > 32) {
    throw new UsageError("MJKB V4 supports at most 32 additional recipients (33 participants including the owner).");
  }
  const owner = await loadKeyFile(ownerPath);
  const recipients: Awaited<ReturnType<typeof loadKeyFile>>[] = [];
  try {
    for (const path of recipientPaths) {
      recipients.push(await loadKeyFile(path));
    }
    return { owner, recipients };
  } catch (error) {
    lockKey(owner.key);
    for (const loaded of recipients) lockKey(loaded.key);
    throw error;
  }
}

function outputInputName(path: string): string {
  return basename(path);
}

export async function runEncrypt(options: EncryptOptions): Promise<CliResult> {
  const info = await fileInfo(options.input);
  if (!info.isFile) throw new CliError(`Input "${options.input}" is not a regular file.`);
  assertRegularFile(options.input, info.size);
  if (options.maxBytes !== undefined && info.size > options.maxBytes) {
    throw new CliError(`Input size ${info.size} exceeds --max-bytes ${options.maxBytes}.`);
  }

  const name = outputInputName(options.input);
  const fileMetadata = {
    name,
    mimeType: mimeTypeForName(name),
    originalSize: BigInt(info.size),
  };
  const { owner, recipients: loadedRecipients } =
    await loadEncryptionInputs(options.key, options.recipients);

  try {
    const ownerIdentity = toEncryptionIdentity(owner.key);
    const recipientIdentities = loadedRecipients.map((loaded) => toRecipient(loaded.key));

    if (options.distribution === "per-recipient") {
      const outputDirectory = await ensureDirectory(
        options.output ?? `${resolveCliPath(options.input)}.recipients`,
      );
      const pathsByFingerprint = new Map<string, string>();

      const distribution = await MJKBV4.encryptMjkbV4PerRecipientDistribution(
        {
          owner: ownerIdentity,
          recipients: recipientIdentities,
          file: fileMetadata,
        },
        {
          concurrency: options.concurrency,
          compressionApplied: options.compress,
          ...(options.maxBytes === undefined ? {} : { maxBytes: options.maxBytes }),
          sourceFactory: () => openReadStream(options.input),
          destinationFactory: async (participant) => {
            const filename = `${safeFilePart(participant.identityFingerprint, 80)}.mjkb`;
            const target = join(outputDirectory, filename);
            const atomic = await createAtomicFileOutput(target, options.overwrite);
            pathsByFingerprint.set(participant.identityFingerprint, atomic.path);
            return atomic.writable;
          },
          cleanupOutput: async (completedOutput) => {
            const path = pathsByFingerprint.get(completedOutput.participant.identityFingerprint);
            if (path) await removeFile(path);
          },
        },
      );

      return {
        ok: true,
        command: "encrypt",
        message: `Created ${distribution.outputs.length} independently encrypted MJKB V4 containers.`,
        distribution: "per-recipient",
        outputDirectory,
        outputs: distribution.outputs.map((entry) => ({
          index: entry.participant.index,
          owner: entry.participant.isOwner,
          fingerprint: entry.participant.identityFingerprint,
          path: pathsByFingerprint.get(entry.participant.identityFingerprint),
          bytes: entry.transformedStreamBytes.toString(),
          originalBytes: entry.originalBytes.toString(),
        })),
        compressed: options.compress,
      };
    }

    const outputPath = safeOutputPath(
      options.output,
      `${name}.mjkb`,
    );
    const atomic = await createAtomicFileOutput(outputPath, options.overwrite);
    try {
      const result = await MJKBV4.encryptMjkbV4SharedContainer(
        openReadStream(options.input),
        atomic.writable,
        {
          owner: ownerIdentity,
          recipients: recipientIdentities,
          file: fileMetadata,
        },
        {
          compressionApplied: options.compress,
          ...(options.maxBytes === undefined ? {} : { maxBytes: options.maxBytes }),
        },
      );

      return {
        ok: true,
        command: "encrypt",
        message: "Created an authenticated MJKB V4 shared container.",
        distribution: "shared",
        output: atomic.path,
        originalBytes: result.originalBytes.toString(),
        transformedStreamBytes: result.transformedStreamBytes.toString(),
        dataChunkCount: result.dataChunkCount.toString(),
        compressed: options.compress,
        recipients: 1 + recipientIdentities.length,
      };
    } catch (error) {
      await atomic.abort(error);
      throw error;
    }
  } finally {
    lockKey(owner.key);
    for (const loaded of loadedRecipients) lockKey(loaded.key);
  }
}

function outputForDecryption(input: string, requested?: string): string {
  if (requested) return resolveCliPath(requested);
  const name = basename(input);
  const outputName = name.toLowerCase().endsWith(".mjkb")
    ? name.slice(0, -5)
    : `${name}.decrypted`;
  return resolveCliPath(outputName || "decrypted.bin");
}

export async function runDecrypt(options: DecryptOptions): Promise<CliResult> {
  const info = await fileInfo(options.input);
  if (!info.isFile) throw new CliError(`Input "${options.input}" is not a regular file.`);
  assertRegularFile(options.input, info.size);

  const inspection = await inspectFile(options.input);
  const outputPath = outputForDecryption(options.input, options.output);
  const loaded = await loadKeyFile(options.key);
  await unlockKey(loaded.key, { passphraseStdin: options.passphraseStdin });

  try {
    if (inspection.version === 4) {
      const trailer = await locateSignatureTrailer(options.input, info.size);
      const headerBytes = await readPrefix(options.input, 21);
      const header = MJKBV4.parseMjkbV4Header(headerBytes);
      const payloadBytes = await readPrefix(options.input, header.payloadLength, 21);
      const metadata = MJKBV4.parseMjkbV4Metadata(headerBytes, payloadBytes);
      const maximum = options.maxBytes;
      const atomic = await createAtomicFileOutput(outputPath, options.overwrite);
      const staging = {
        write: atomic.write,
        commit: atomic.commit,
        abort: atomic.abort,
      };
      try {
        const source = openReadStream(options.input, { end: trailer.bodyLength - 1 });
        const identity = toV4DecryptIdentity(loaded.key);
        const result = metadata.payload.mode === "per-recipient"
          ? await MJKBV4.decryptMjkbV4PerRecipientContainer(
              source,
              staging,
              identity,
              {
                ...(maximum === undefined ? {} : { maxBytes: maximum }),
                maxTransformedBytes: trailer.bodyLength,
              },
            )
          : await MJKBV4.decryptMjkbV4SharedContainer(
              source,
              staging,
              identity,
              {
                ...(maximum === undefined ? {} : { maxBytes: maximum }),
                maxTransformedBytes: trailer.bodyLength,
              },
            );

        return {
          ok: true,
          command: "decrypt",
          message: "Authenticated MJKB V4 stream and published the plaintext output.",
          version: 4,
          output: atomic.path,
          originalBytes: result.originalBytes.toString(),
          transformedStreamBytes: result.transformedStreamBytes.toString(),
          dataChunkCount: result.dataChunkCount.toString(),
        };
      } catch (error) {
        await atomic.abort(error);
        throw error;
      }
    }

    const binary = await readBytes(options.input, MAX_CLI_BUFFER_BYTES);
    let plaintext: Uint8Array | undefined;
    try {
      plaintext = await MajikFile.decrypt(binary, loaded.key);
      if (options.maxBytes !== undefined && plaintext.byteLength > options.maxBytes) {
        throw new CliError(`Decrypted output exceeds --max-bytes ${options.maxBytes}.`);
      }
      await writeAtomicFile(outputPath, plaintext, options.overwrite);
      return {
        ok: true,
        command: "decrypt",
        message: `Decrypted MJKB V${String(inspection.version)} and wrote the plaintext output.`,
        version: inspection.version,
        output: outputPath,
        originalBytes: plaintext.byteLength,
      };
    } finally {
      binary.fill(0);
      plaintext?.fill(0);
    }
  } finally {
    lockKey(loaded.key);
  }
}

export async function runInspect(options: InspectOptions): Promise<CliResult> {
  const inspection = await inspectFile(options.input);
  return {
    ok: true,
    command: "inspect",
    message: "Read public container metadata. No decryption or cryptographic verification was performed.",
    ...inspection,
  };
}

interface NullStagingSink {
  write(bytes: Uint8Array): void;
  commit(): void;
  abort(reason: unknown): void;
}

function createNullStagingSink(): NullStagingSink {
  let finished = false;
  return {
    write() {
      if (finished) throw new CliError("Validation staging sink is already closed.");
    },
    commit() {
      finished = true;
    },
    abort() {
      finished = true;
    },
  };
}

export async function runValidate(options: ValidateOptions): Promise<CliResult> {
  const info = await fileInfo(options.input);
  if (!info.isFile) throw new CliError(`Input "${options.input}" is not a regular file.`);
  const inspection = await inspectFile(options.input);

  if (!options.verifyWith) {
    return {
      ok: true,
      command: "validate",
      message: "Container structure and public metadata are valid. Cryptographic authenticity was not checked.",
      authenticated: false,
      inspection,
    };
  }

  const loaded = await loadKeyFile(options.verifyWith);
  await unlockKey(loaded.key, { passphraseStdin: options.passphraseStdin });
  try {
    if (inspection.version === 4) {
      const trailer = await locateSignatureTrailer(options.input, info.size);
      const headerBytes = await readPrefix(options.input, 21);
      const header = MJKBV4.parseMjkbV4Header(headerBytes);
      const payloadBytes = await readPrefix(options.input, header.payloadLength, 21);
      const metadata = MJKBV4.parseMjkbV4Metadata(headerBytes, payloadBytes);
      const sink = createNullStagingSink();
      const source = openReadStream(options.input, { end: trailer.bodyLength - 1 });
      const identity = toV4DecryptIdentity(loaded.key);
      const result = metadata.payload.mode === "per-recipient"
        ? await MJKBV4.decryptMjkbV4PerRecipientContainer(source, sink, identity, {
            ...(options.maxBytes === undefined ? {} : { maxBytes: options.maxBytes }),
            maxTransformedBytes: trailer.bodyLength,
          })
        : await MJKBV4.decryptMjkbV4SharedContainer(source, sink, identity, {
            ...(options.maxBytes === undefined ? {} : { maxBytes: options.maxBytes }),
            maxTransformedBytes: trailer.bodyLength,
          });

      return {
        ok: true,
        command: "validate",
        message: "MJKB V4 recipient wrapper, encrypted records, final manifest, digest, lengths, and EOF authenticated successfully.",
        authenticated: true,
        version: 4,
        originalBytes: result.originalBytes.toString(),
        dataChunkCount: result.dataChunkCount.toString(),
        signatureAttached: Boolean(inspection.signatureAttached),
        signatureVerified: false,
      };
    }

    const binary = await readBytes(options.input, MAX_CLI_BUFFER_BYTES);
    let plaintext: Uint8Array | undefined;
    try {
      plaintext = await MajikFile.decrypt(binary, loaded.key);
      if (options.maxBytes !== undefined && plaintext.byteLength > options.maxBytes) {
        throw new CliError(`Decrypted output exceeds --max-bytes ${options.maxBytes}.`);
      }
      return {
        ok: true,
        command: "validate",
        message: `MJKB V${String(inspection.version)} decrypted and authenticated successfully. This does not verify any attached MJKS signature.`,
        authenticated: true,
        version: inspection.version,
        originalBytes: plaintext.byteLength,
        signatureAttached: Boolean(inspection.signatureAttached),
        signatureVerified: false,
      };
    } finally {
      binary.fill(0);
      plaintext?.fill(0);
    }
  } finally {
    lockKey(loaded.key);
  }
}

export async function runMigrate(options: MigrateOptions): Promise<CliResult> {
  const inspection = await inspectFile(options.input);
  if (inspection.version === 4) {
    throw new UsageError("The input is already MJKB V4; no migration is required.");
  }

  const sourceLoaded = await loadKeyFile(options.sourceKey);
  const targetLoaded = await loadKeyFile(options.targetKey);
  const recipientLoaded: Awaited<ReturnType<typeof loadKeyFile>>[] = [];

  try {
    await unlockKey(sourceLoaded.key, { passphraseStdin: options.passphraseStdin });
    const targetIdentity = toEncryptionIdentity(targetLoaded.key);
    for (const path of options.recipients) recipientLoaded.push(await loadKeyFile(path));
    const recipients = recipientLoaded.map((loaded) => toRecipient(loaded.key));

    const info = await fileInfo(options.input);
    if (options.maxBytes !== undefined && info.size > options.maxBytes) {
      throw new CliError(`Legacy migration input exceeds --max-bytes ${options.maxBytes}.`);
    }
    const source = await readBytes(options.input, MAX_CLI_BUFFER_BYTES);
    try {
      const migrated = await MajikFile.migrateToV4(source, {
        sourceIdentity: sourceLoaded.key,
        targetIdentity,
        recipients,
        ...(options.maxBytes === undefined ? {} : { maxBytes: options.maxBytes }),
      });
      const outputPath = safeOutputPath(
        options.output,
        `${basename(options.input)}.v4.mjkb`,
      );
      try {
        await writeAtomicFile(outputPath, migrated.binary, options.overwrite);
      } finally {
        migrated.binary.fill(0);
      }
      return {
        ok: true,
        command: "migrate",
        message: "Authenticated the legacy input, re-encrypted it as MJKB V4, and wrote a new container.",
        sourceVersion: inspection.version,
        targetVersion: 4,
        output: outputPath,
        provenance: migrated.provenance,
      };
    } finally {
      source.fill(0);
    }
  } finally {
    lockKey(sourceLoaded.key);
    lockKey(targetLoaded.key);
    for (const loaded of recipientLoaded) lockKey(loaded.key);
  }
}

function registrySummary(entries: readonly unknown[]): Record<string, unknown>[] {
  return entries.map((entry) => {
    if (!entry || typeof entry !== "object") return { value: entry };
    const record = entry as Record<string, unknown>;
    const result: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(record)) {
      if (typeof value === "function" || value === undefined) continue;
      if (value instanceof Uint8Array) continue;
      result[key] = value;
    }
    return result;
  });
}

export async function runAlgorithms(json = false): Promise<CliResult> {
  const algorithms = {
    kem: registrySummary(KEM_HANDLER_REGISTRY.list()),
    encryption: registrySummary(ENCRYPTION_HANDLER_REGISTRY.list()),
    kdf: registrySummary(KEY_DERIVATION_HANDLER_REGISTRY.list()),
    hashes: registrySummary(HASH_HANDLER_REGISTRY.list()),
    compression: registrySummary(COMPRESSION_CODEC_REGISTRY.list()),
    suites: registrySummary(CRYPTO_SUITE_REGISTRY.list()),
    defaultHashIds: Object.values(HASH_ALGORITHM_ID),
    supportedContainerVersions: [1, 2, 3, 4],
    distributionModes: ["shared", "per-recipient"],
  };

  return {
    ok: true,
    command: "algorithms",
    message: "Listed algorithms and protocol profiles registered by this Majik File build.",
    algorithms,
    json,
  };
}

/** Human-facing command failures never expose loaded key bytes or passphrases. */
export function operationErrorMessage(error: unknown): string {
  return errorMessage(error);
}
