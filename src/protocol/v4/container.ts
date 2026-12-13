import type {
  MajikFileEncryptionIdentity,
  MajikFileRecipient,
} from "../../core/types.js";
import { MajikFileError } from "../../core/error.js";
import { generateRandomBytes } from "../../core/crypto/crypto-provider.js";
import { secureFill } from "../../core/crypto/zeroize.js";
import {
  MJKB_V4_CHUNK_SIZE_BYTES,
  MJKB_V4_MAX_RECIPIENTS,
  MJKB_V4_PAYLOAD_SCHEMA,
  MJKB_V4_SUITE_ID,
  type MjkbV4DistributionMode,
  type MjkbV4FileMetadata,
  type MjkbV4Payload,
} from "../../core/cbor/mjkb-v4-payload.js";
import {
  encodeMjkbV4Metadata,
  parseMjkbV4Header,
  parseMjkbV4Metadata,
  type MjkbV4EncodedMetadata,
  type MjkbV4ParsedMetadata,
} from "./header.js";
import {
  decryptMjkbV4ContainerStream,
  encryptMjkbV4ContainerStream,
  type MjkbV4ByteSource,
  type MjkbV4DecryptOptions,
  type MjkbV4DecryptionResult,
  type MjkbV4StagingSink,
  type MjkbV4StreamOptions,
  type MjkbV4StreamProgress,
  type MjkbV4StreamResult,
} from "./stream.js";
import {
  MjkbV4RecipientKeyHandler,
  type MjkbV4DecryptIdentity,
  type MjkbV4RecipientKeyEnvelope,
} from "./recipient-key-handler.js";

export interface MjkbV4SharedContainerEncryptInput {
  /** The owner is an explicit participant and receives a CEK wrapper. */
  readonly owner: MajikFileEncryptionIdentity;
  /** Additional recipients; must not include the owner a second time. */
  readonly recipients?: readonly MajikFileRecipient[];
  /** Public file metadata. originalSize must describe the exact source bytes. */
  readonly file: MjkbV4FileMetadata;
}

export interface MjkbV4SharedContainerEncryptOptions
  extends Omit<MjkbV4StreamOptions, "contentKey"> {
  /** Whether the transformed stream is one bounded Zstandard frame. @default false */
  readonly compressionApplied?: boolean;
  /** Injectable CSPRNG for tests/platform adapters; production uses Web Crypto. */
  readonly randomBytes?: (length: number) => Uint8Array;
  /** Reuse a configured recipient handler; defaults to the schema-1 handler. */
  readonly recipientKeyHandler?: MjkbV4RecipientKeyHandler;
}

export interface MjkbV4SharedContainerDecryptOptions
  extends Omit<MjkbV4DecryptOptions, "contentKey"> {
  /** Reuse a configured recipient handler; defaults to the schema-1 handler. */
  readonly recipientKeyHandler?: MjkbV4RecipientKeyHandler;
}

/**
 * Complete shared-mode MJKB V4 writer.
 *
 * This composes shared recipient wrapping, deterministic-CBOR metadata, the
 * fixed header, and the authenticated chunk/manifest stream. It is an
 * explicit low-level V4 API and is not wired into MajikFile.create().
 *
 * The prepared CEK is destroyed in a finally block after the stream writer
 * completes or fails. The destination receives one complete MJKB V4 container.
 */
export async function encryptMjkbV4SharedContainer(
  source: MjkbV4ByteSource,
  destination: WritableStream<Uint8Array>,
  input: MjkbV4SharedContainerEncryptInput,
  options: MjkbV4SharedContainerEncryptOptions = {},
): Promise<MjkbV4StreamResult & { readonly metadata: MjkbV4EncodedMetadata }> {
  if (!input || typeof input !== "object" || !input.file) {
    throw MajikFileError.invalidInput("MJKB V4 shared-container input and file metadata are required");
  }
  if (
    typeof input.file.originalSize !== "bigint" ||
    input.file.originalSize < 0n ||
    input.file.originalSize > 0xffff_ffff_ffff_ffffn
  ) {
    throw MajikFileError.invalidInput("file.originalSize must be an unsigned 64-bit bigint");
  }
  if (
    input.file.name !== null &&
    typeof input.file.name !== "string"
  ) {
    throw MajikFileError.invalidInput("file.name must be a string or null");
  }
  if (
    input.file.mimeType !== null &&
    typeof input.file.mimeType !== "string"
  ) {
    throw MajikFileError.invalidInput("file.mimeType must be a string or null");
  }

  const randomBytes = options.randomBytes ?? generateRandomBytes;
  const recipientKeys =
    options.recipientKeyHandler ??
    new MjkbV4RecipientKeyHandler({ randomBytes });
  const prepared = await recipientKeys.prepareShared({
    owner: input.owner,
    recipients: input.recipients,
  });

  let nonceBase: Uint8Array | undefined;
  try {
    nonceBase = randomBytes(12);
    if (!(nonceBase instanceof Uint8Array) || nonceBase.byteLength !== 12) {
      throw MajikFileError.encryptionFailed(
        new TypeError("CSPRNG returned an invalid MJKB V4 stream nonce base"),
      );
    }

    const payload: MjkbV4Payload = {
      schemaVersion: MJKB_V4_PAYLOAD_SCHEMA,
      containerId: prepared.containerId,
      mode: "shared",
      suiteId: MJKB_V4_SUITE_ID,
      file: {
        name: input.file.name,
        mimeType: input.file.mimeType,
        originalSize: input.file.originalSize,
      },
      recipients: prepared.recipients,
      stream: {
        compressionApplied: options.compressionApplied ?? false,
        chunkSize: MJKB_V4_CHUNK_SIZE_BYTES,
      },
    };
    const metadata = encodeMjkbV4Metadata(nonceBase, payload);
    const streamResult = await encryptMjkbV4ContainerStream(
      source,
      destination,
      metadata,
      {
        contentKey: prepared.contentKey,
        maxBytes: options.maxBytes,
        maxTransformedBytes: options.maxTransformedBytes,
        compressionLevel: options.compressionLevel,
        maxZstdWindowBytes: options.maxZstdWindowBytes,
        signal: options.signal,
        onProgress: options.onProgress,
      },
    );
    return Object.freeze({ ...streamResult, metadata });
  } finally {
    secureFill(prepared.contentKey);
    prepared.destroy();
    secureFill(nonceBase);
  }
}

function createSourceIterator(source: MjkbV4ByteSource): AsyncIterator<Uint8Array> {
  if (source instanceof Uint8Array) {
    let consumed = false;
    return {
      async next() {
        if (consumed) return { done: true, value: undefined };
        consumed = true;
        return { done: false, value: source };
      },
    };
  }

  if (source instanceof ArrayBuffer) {
    const bytes = new Uint8Array(source);
    let consumed = false;
    return {
      async next() {
        if (consumed) return { done: true, value: undefined };
        consumed = true;
        return { done: false, value: bytes };
      },
    };
  }

  if (
    source !== null &&
    typeof source === "object" &&
    typeof (source as ReadableStream<Uint8Array>).getReader === "function"
  ) {
    const reader = (source as ReadableStream<Uint8Array>).getReader();
    let released = false;
    return {
      async next() {
        const result = await reader.read();
        if (result.done && !released) {
          reader.releaseLock();
          released = true;
        }
        return result;
      },
      async return() {
        if (!released) {
          try {
            await reader.cancel();
          } finally {
            reader.releaseLock();
            released = true;
          }
        }
        return { done: true, value: undefined };
      },
    };
  }

  if (
    source !== null &&
    typeof source === "object" &&
    Symbol.asyncIterator in source
  ) {
    return (source as AsyncIterable<Uint8Array>)[Symbol.asyncIterator]();
  }

  throw MajikFileError.invalidInput(
    "MJKB V4 source must be bytes, a ReadableStream, or an AsyncIterable<Uint8Array>",
  );
}

/**
 * Bounded prefix reader used to inspect the header and CBOR metadata before
 * KEM decapsulation, then replay those exact bytes into the stream reader.
 * Only the protocol-bounded header and payload are buffered.
 */
class MjkbV4PrefixReader {
  private readonly iterator: AsyncIterator<Uint8Array>;
  private current: Uint8Array<ArrayBufferLike> = new Uint8Array(0);
  private offset = 0;
  private done = false;
  private closed = false;

  constructor(source: MjkbV4ByteSource) {
    this.iterator = createSourceIterator(source);
  }

  private async ensureBytes(): Promise<boolean> {
    while (this.offset >= this.current.byteLength && !this.done) {
      const next = await this.iterator.next();
      if (next.done) {
        this.done = true;
        this.current = new Uint8Array(0);
        this.offset = 0;
        break;
      }
      if (!(next.value instanceof Uint8Array)) {
        throw MajikFileError.formatError(
          "MJKB V4 source yielded a non-Uint8Array chunk",
        );
      }
      this.current = next.value;
      this.offset = 0;
    }
    return this.offset < this.current.byteLength;
  }

  async readExactly(length: number, label: string): Promise<Uint8Array> {
    if (!Number.isSafeInteger(length) || length < 0) {
      throw MajikFileError.invalidInput("Prefix read length is invalid");
    }
    const result = new Uint8Array(length);
    let written = 0;
    while (written < length) {
      if (!(await this.ensureBytes())) {
        throw MajikFileError.formatError(
          "Truncated MJKB V4 " + label,
        );
      }
      const count = Math.min(length - written, this.current.byteLength - this.offset);
      result.set(this.current.subarray(this.offset, this.offset + count), written);
      this.offset += count;
      written += count;
    }
    return result;
  }

  async *replay(prefix: Uint8Array): AsyncGenerator<Uint8Array> {
    try {
      yield prefix;
      if (this.offset < this.current.byteLength) {
        yield this.current.subarray(this.offset);
        this.offset = this.current.byteLength;
      }
      while (!this.done) {
        const next = await this.iterator.next();
        if (next.done) {
          this.done = true;
          break;
        }
        if (!(next.value instanceof Uint8Array)) {
          throw MajikFileError.formatError(
            "MJKB V4 source yielded a non-Uint8Array chunk",
          );
        }
        if (next.value.byteLength > 0) yield next.value;
      }
    } finally {
      await this.close();
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (!this.done) {
      try {
        await this.iterator.return?.();
      } catch {
        // Preserve the primary parse, key, or stream result.
      }
    }
  }
}

function recipientEnvelope(metadata: MjkbV4ParsedMetadata): MjkbV4RecipientKeyEnvelope {
  return {
    suiteId: metadata.payload.suiteId,
    containerId: metadata.payload.containerId,
    recipients: metadata.payload.recipients,
  };
}

/**
 * Complete shared-mode MJKB V4 reader.
 *
 * It parses and bounds the fixed header/CBOR payload, requires shared mode,
 * recovers the CEK for the supplied local identity, then replays the buffered
 * metadata prefix into the authenticated stream reader. The recovered CEK is
 * best-effort wiped after decryption regardless of success or failure.
 */
async function decryptMjkbV4ContainerWithMode(
  source: MjkbV4ByteSource,
  staging: MjkbV4StagingSink,
  identity: MjkbV4DecryptIdentity,
  expectedMode: MjkbV4DistributionMode,
  options: MjkbV4SharedContainerDecryptOptions = {},
): Promise<MjkbV4DecryptionResult> {
  if (
    !staging ||
    typeof staging.write !== "function" ||
    typeof staging.commit !== "function" ||
    typeof staging.abort !== "function"
  ) {
    throw MajikFileError.invalidInput(
      "A transactional MJKB V4 staging sink with write, commit, and abort is required",
    );
  }
  const prefixReader = new MjkbV4PrefixReader(source);
  let contentKey: Uint8Array | undefined;
  let delegatedToStreamReader = false;
  try {
    const headerBytes = await prefixReader.readExactly(21, "fixed header");
    const header = parseMjkbV4Header(headerBytes);
    const payloadBytes = await prefixReader.readExactly(
      header.payloadLength,
      "deterministic-CBOR payload",
    );
    const metadata = parseMjkbV4Metadata(headerBytes, payloadBytes);
    if (metadata.payload.mode !== expectedMode) {
      throw MajikFileError.invalidInput(
        "The requested MJKB V4 reader does not accept this distribution mode",
      );
    }

    const recipientKeys =
      options.recipientKeyHandler ?? new MjkbV4RecipientKeyHandler();
    contentKey = await recipientKeys.unwrapRecipient(
      recipientEnvelope(metadata),
      identity,
    );

    delegatedToStreamReader = true;
    return await decryptMjkbV4ContainerStream(
      prefixReader.replay(metadata.bytes),
      staging,
      {
        contentKey,
        maxBytes: options.maxBytes,
        maxTransformedBytes: options.maxTransformedBytes,
        maxZstdWindowBytes: options.maxZstdWindowBytes,
        maxExpansionRatio: options.maxExpansionRatio,
        signal: options.signal,
        onProgress: options.onProgress,
      },
    );
  } catch (error) {
    // Recipient selection/CEK unwrap happens before the stream engine owns
    // the staging sink. Abort here; after delegation, the stream reader owns
    // transactional abort handling and must not receive a duplicate abort.
    if (!delegatedToStreamReader) {
      await Promise.resolve(staging.abort(error)).catch(() => undefined);
    }
    throw error;
  } finally {
    secureFill(contentKey);
    await prefixReader.close();
  }
}


/** Stable, non-secret identity passed to per-recipient source and destination factories. */
export interface MjkbV4DistributionParticipant {
  /** Zero-based position in the owner-first distribution request. */
  readonly index: number;
  /** True only for the explicit owner participant. */
  readonly isOwner: boolean;
  readonly identityFingerprint: string;
  readonly identityPublicKey: string;
}

/** One independently encrypted output and its public recipient mapping. */
export interface MjkbV4PerRecipientOutput extends MjkbV4StreamResult {
  readonly participant: MjkbV4DistributionParticipant;
  readonly containerId: Uint8Array;
  readonly metadata: MjkbV4EncodedMetadata;
}

/** Complete result for a per-recipient distribution operation. */
export interface MjkbV4PerRecipientDistributionResult {
  /** Owner-first order, regardless of completion order when concurrency is enabled. */
  readonly outputs: readonly MjkbV4PerRecipientOutput[];
  /** Common original plaintext size and SHA-256 digest verified across every output. */
  readonly originalBytes: bigint;
  readonly contentDigest: Uint8Array;
}

export interface MjkbV4PerRecipientDistributionInput {
  /** The owner is always included and receives their own independent output. */
  readonly owner: MajikFileEncryptionIdentity;
  /** Additional recipients; must not include the owner a second time. */
  readonly recipients?: readonly MajikFileRecipient[];
  /** Public metadata shared by all independently encrypted outputs. */
  readonly file: MjkbV4FileMetadata;
}

/**
 * Per-recipient distribution is a streaming fan-out over fresh source instances.
 *
 * sourceFactory MUST return a new, readable source for every participant
 * (or a reusable Uint8Array/ArrayBuffer) containing the same original bytes.
 * The implementation verifies the SHA-256 digest after every output; a mismatch
 * aborts the distribution and invokes cleanupOutput for completed outputs.
 *
 * destinationFactory MUST return a distinct WritableStream for every
 * participant. cleanupOutput is mandatory so callers explicitly choose how
 * already-completed artifacts are rolled back if a later output fails.
 */
export interface MjkbV4PerRecipientDistributionOptions
  extends Omit<MjkbV4StreamOptions, "contentKey" | "onProgress"> {
  readonly sourceFactory: (
    participant: MjkbV4DistributionParticipant,
  ) => MjkbV4ByteSource | Promise<MjkbV4ByteSource>;
  readonly destinationFactory: (
    participant: MjkbV4DistributionParticipant,
  ) => WritableStream<Uint8Array> | Promise<WritableStream<Uint8Array>>;
  readonly cleanupOutput: (
    output: MjkbV4PerRecipientOutput,
    reason: unknown,
  ) => void | Promise<void>;
  /** Number of simultaneously encrypted outputs; defaults to 1 and is capped at 4. */
  readonly concurrency?: number;
  /** Whether each output is one bounded Zstandard frame. @default false */
  readonly compressionApplied?: boolean;
  /** Injectable CSPRNG for tests/platform adapters; production uses Web Crypto. */
  readonly randomBytes?: (length: number) => Uint8Array;
  /** Reuse a configured recipient handler; defaults to the schema-1 handler. */
  readonly recipientKeyHandler?: MjkbV4RecipientKeyHandler;
  /** Progress for a particular recipient output. */
  readonly onRecipientProgress?: (
    participant: MjkbV4DistributionParticipant,
    progress: MjkbV4StreamProgress,
  ) => void;
}

const MJKB_V4_MAX_DISTRIBUTION_CONCURRENCY = 4;

function distributionBytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  let difference = 0;
  for (let index = 0; index < left.byteLength; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

function assertDistributionNotAborted(signal: AbortSignal): void {
  if (signal.aborted) {
    throw signal.reason ?? new Error("MJKB V4 per-recipient distribution was aborted");
  }
}

async function abortDistributionDestination(
  destination: WritableStream<Uint8Array>,
  reason: unknown,
): Promise<void> {
  try {
    const writer = destination.getWriter();
    try {
      await writer.abort(reason);
    } finally {
      writer.releaseLock();
    }
  } catch {
    // The stream writer may already have aborted/released this destination.
  }
}

async function disposeDistributionSource(source: MjkbV4ByteSource): Promise<void> {
  try {
    if (
      source !== null &&
      typeof source === "object" &&
      typeof (source as ReadableStream<Uint8Array>).cancel === "function"
    ) {
      await (source as ReadableStream<Uint8Array>).cancel();
      return;
    }
    if (
      source !== null &&
      typeof source === "object" &&
      Symbol.asyncIterator in source
    ) {
      const iterator = (source as AsyncIterable<Uint8Array>)[Symbol.asyncIterator]();
      await iterator.return?.();
    }
  } catch {
    // Preserve the distribution failure; factories own any additional resources.
  }
}

/**
 * Encrypts the same source bytes into one standalone V4 container per
 * participant. Every output has its own random container ID, CEK, KEM
 * encapsulation, wrapper, stream nonce base, and authenticated ciphertext.
 *
 * The function never buffers a complete source or container. Each worker
 * obtains a fresh source from sourceFactory and writes directly to its
 * destination. At most four outputs are active simultaneously.
 *
 * This low-level API does not write a separate distribution-manifest file
 * and is not wired to MajikFile.create() or the default protocol writer.
 */
export async function encryptMjkbV4PerRecipientDistribution(
  input: MjkbV4PerRecipientDistributionInput,
  options: MjkbV4PerRecipientDistributionOptions,
): Promise<MjkbV4PerRecipientDistributionResult> {
  if (!input || typeof input !== "object" || !input.owner || !input.file) {
    throw MajikFileError.invalidInput(
      "MJKB V4 per-recipient distribution input, owner, and file metadata are required",
    );
  }
  if (!options || typeof options !== "object") {
    throw MajikFileError.invalidInput("Per-recipient distribution options are required");
  }
  if (
    typeof input.file.originalSize !== "bigint" ||
    input.file.originalSize < 0n ||
    input.file.originalSize > 0xffff_ffff_ffff_ffffn
  ) {
    throw MajikFileError.invalidInput(
      "file.originalSize must be an unsigned 64-bit bigint",
    );
  }
  if (input.file.name !== null && typeof input.file.name !== "string") {
    throw MajikFileError.invalidInput("file.name must be a string or null");
  }
  if (input.file.mimeType !== null && typeof input.file.mimeType !== "string") {
    throw MajikFileError.invalidInput("file.mimeType must be a string or null");
  }
  if (input.recipients !== undefined && !Array.isArray(input.recipients)) {
    throw MajikFileError.invalidInput("recipients must be an array when supplied");
  }
  if (1 + (input.recipients?.length ?? 0) > MJKB_V4_MAX_RECIPIENTS) {
    throw MajikFileError.invalidInput(
      "MJKB V4 per-recipient distribution supports at most " +
        MJKB_V4_MAX_RECIPIENTS +
        " participants including the owner",
    );
  }
  if (
    typeof options?.sourceFactory !== "function" ||
    typeof options?.destinationFactory !== "function" ||
    typeof options?.cleanupOutput !== "function"
  ) {
    throw MajikFileError.invalidInput(
      "sourceFactory, destinationFactory, and cleanupOutput callbacks are required",
    );
  }

  const concurrency = options.concurrency ?? 1;
  if (
    !Number.isSafeInteger(concurrency) ||
    concurrency < 1 ||
    concurrency > MJKB_V4_MAX_DISTRIBUTION_CONCURRENCY
  ) {
    throw MajikFileError.invalidInput(
      "concurrency must be an integer between 1 and " +
        MJKB_V4_MAX_DISTRIBUTION_CONCURRENCY,
    );
  }

  const participants: Array<{
    readonly identity: MajikFileEncryptionIdentity;
    readonly descriptor: MjkbV4DistributionParticipant;
  }> = [];
  const identityFingerprints = new Set<string>();
  const kemPublicKeys: Uint8Array[] = [];

  const addParticipant = (
    identity: MajikFileEncryptionIdentity,
    index: number,
    isOwner: boolean,
  ): void => {
    if (
      typeof identity?.fingerprint !== "string" ||
      identity.fingerprint.length === 0 ||
      typeof identity.publicKey !== "string" ||
      identity.publicKey.length === 0
    ) {
      throw MajikFileError.invalidInput(
        "Every per-recipient participant requires a public identity and fingerprint",
      );
    }
    if (identityFingerprints.has(identity.fingerprint)) {
      throw MajikFileError.invalidInput(
        "Duplicate MJKB V4 distribution identity fingerprint",
      );
    }
    identityFingerprints.add(identity.fingerprint);

    const kemPublicKey = identity.mlKemPublicKey;
    if (kemPublicKey instanceof Uint8Array) {
      if (kemPublicKeys.some((key) => distributionBytesEqual(key, kemPublicKey))) {
        throw MajikFileError.invalidInput(
          "Duplicate MJKB V4 distribution KEM public key",
        );
      }
      kemPublicKeys.push(kemPublicKey);
    }

    participants.push({
      identity,
      descriptor: Object.freeze({
        index,
        isOwner,
        identityFingerprint: identity.fingerprint,
        identityPublicKey: identity.publicKey,
      }),
    });
  };

  addParticipant(input.owner, 0, true);
  for (const [index, recipient] of (input.recipients ?? []).entries()) {
    if (!recipient || typeof recipient !== "object") {
      throw MajikFileError.invalidInput("Every distribution recipient must be an object");
    }
    addParticipant(
      {
        fingerprint: recipient.fingerprint,
        publicKey: recipient.publicKey,
        mlKemPublicKey: recipient.mlKemPublicKey,
      } as MajikFileEncryptionIdentity,
      index + 1,
      false,
    );
  }
  if (participants.length > MJKB_V4_MAX_RECIPIENTS) {
    throw MajikFileError.invalidInput(
      "MJKB V4 per-recipient distribution supports at most " +
        MJKB_V4_MAX_RECIPIENTS +
        " participants including the owner",
    );
  }

  const randomBytes = options.randomBytes ?? generateRandomBytes;
  const recipientKeys =
    options.recipientKeyHandler ??
    new MjkbV4RecipientKeyHandler({ randomBytes });
  const outputs: Array<MjkbV4PerRecipientOutput | undefined> = new Array(
    participants.length,
  );
  const completed: MjkbV4PerRecipientOutput[] = [];
  const usedDestinations = new WeakSet<object>();
  const usedOneShotSources = new WeakSet<object>();
  let commonDigest: Uint8Array | undefined;
  let nextIndex = 0;
  let firstFailure: unknown;
  let hasFailure = false;

  const controller = new AbortController();
  const externalSignal = options.signal;
  const forwardExternalAbort = (): void => {
    if (!controller.signal.aborted) {
      controller.abort(externalSignal?.reason);
    }
  };
  if (externalSignal?.aborted) {
    forwardExternalAbort();
  } else {
    externalSignal?.addEventListener("abort", forwardExternalAbort, { once: true });
  }

  const processParticipant = async (
    entry: (typeof participants)[number],
  ): Promise<void> => {
    let source: MjkbV4ByteSource | undefined;
    let destination: WritableStream<Uint8Array> | undefined;
    let destinationOwned = false;
    let prepared: Awaited<ReturnType<MjkbV4RecipientKeyHandler["preparePerRecipient"]>> | undefined;
    let nonceBase: Uint8Array | undefined;
    try {
      assertDistributionNotAborted(controller.signal);
      source = await options.sourceFactory(entry.descriptor);
      assertDistributionNotAborted(controller.signal);

      if (
        !(source instanceof Uint8Array) &&
        !(source instanceof ArrayBuffer)
      ) {
        if (
          source === null ||
          typeof source !== "object" ||
          usedOneShotSources.has(source)
        ) {
          source = undefined;
          throw MajikFileError.invalidInput(
            "sourceFactory must return a fresh ReadableStream or AsyncIterable for each participant",
          );
        }
        usedOneShotSources.add(source);
      }

      destination = await options.destinationFactory(entry.descriptor);
      if (!destination || typeof destination.getWriter !== "function") {
        throw MajikFileError.invalidInput(
          "destinationFactory must return a WritableStream for each participant",
        );
      }
      if (usedDestinations.has(destination)) {
        destination = undefined;
        throw MajikFileError.invalidInput(
          "destinationFactory must return a distinct WritableStream for every participant",
        );
      }
      usedDestinations.add(destination);
      destinationOwned = true;
      assertDistributionNotAborted(controller.signal);

      prepared = await recipientKeys.preparePerRecipient(entry.identity);
      nonceBase = randomBytes(12);
      if (!(nonceBase instanceof Uint8Array) || nonceBase.byteLength !== 12) {
        throw MajikFileError.encryptionFailed(
          new TypeError("CSPRNG returned an invalid MJKB V4 stream nonce base"),
        );
      }

      const payload: MjkbV4Payload = {
        schemaVersion: MJKB_V4_PAYLOAD_SCHEMA,
        containerId: prepared.containerId,
        mode: "per-recipient",
        suiteId: MJKB_V4_SUITE_ID,
        file: {
          name: input.file.name,
          mimeType: input.file.mimeType,
          originalSize: input.file.originalSize,
        },
        recipients: prepared.recipients,
        stream: {
          compressionApplied: options.compressionApplied ?? false,
          chunkSize: MJKB_V4_CHUNK_SIZE_BYTES,
        },
      };
      const metadata = encodeMjkbV4Metadata(nonceBase, payload);
      const streamResult = await encryptMjkbV4ContainerStream(
        source,
        destination,
        metadata,
        {
          contentKey: prepared.contentKey,
          maxBytes: options.maxBytes,
          maxTransformedBytes: options.maxTransformedBytes,
          compressionLevel: options.compressionLevel,
          maxZstdWindowBytes: options.maxZstdWindowBytes,
          signal: controller.signal,
          onProgress: (progress) =>
            options.onRecipientProgress?.(entry.descriptor, progress),
        },
      );

      const output: MjkbV4PerRecipientOutput = Object.freeze({
        participant: entry.descriptor,
        containerId: prepared.containerId.slice(),
        metadata,
        originalBytes: streamResult.originalBytes,
        transformedStreamBytes: streamResult.transformedStreamBytes,
        dataChunkCount: streamResult.dataChunkCount,
        contentDigest: streamResult.contentDigest.slice(),
      });
      outputs[entry.descriptor.index] = output;
      completed.push(output);

      if (commonDigest === undefined) {
        commonDigest = output.contentDigest.slice();
      } else if (!distributionBytesEqual(commonDigest, output.contentDigest)) {
        throw MajikFileError.encryptionFailed(
          new Error(
            "sourceFactory produced different plaintext bytes for different recipients",
          ),
        );
      }
    } catch (error) {
      if (destinationOwned && destination) {
        await abortDistributionDestination(destination, error);
      }
      if (source) {
        await disposeDistributionSource(source);
      }
      throw error;
    } finally {
      prepared?.destroy();
      secureFill(nonceBase);
    }
  };

  const worker = async (): Promise<void> => {
    while (!controller.signal.aborted) {
      const index = nextIndex;
      nextIndex += 1;
      if (index >= participants.length) return;
      try {
        await processParticipant(participants[index]!);
      } catch (error) {
        if (!hasFailure) {
          firstFailure = error;
          hasFailure = true;
        }
        if (!controller.signal.aborted) controller.abort(error);
        return;
      }
    }
  };

  try {
    await Promise.all(
      Array.from(
        { length: Math.min(concurrency, participants.length) },
        () => worker(),
      ),
    );

    if (externalSignal?.aborted && !hasFailure) {
      firstFailure =
        externalSignal.reason ??
        new Error("MJKB V4 per-recipient distribution was aborted");
      hasFailure = true;
    }
    if (!hasFailure && outputs.some((output) => output === undefined)) {
      firstFailure = new Error("MJKB V4 distribution did not produce every recipient output");
      hasFailure = true;
    }

    if (hasFailure) {
      const cleanupErrors: unknown[] = [];
      for (const output of completed.slice().reverse()) {
        try {
          await options.cleanupOutput(output, firstFailure);
        } catch (error) {
          cleanupErrors.push(error);
        }
      }
      if (cleanupErrors.length > 0) {
        throw new AggregateError(
          [firstFailure, ...cleanupErrors],
          "MJKB V4 distribution failed and one or more completed outputs could not be cleaned up",
        );
      }
      throw firstFailure;
    }

    if (commonDigest === undefined) {
      throw new Error("MJKB V4 distribution produced no outputs");
    }
    return Object.freeze({
      outputs: Object.freeze(outputs.map((output) => output!)),
      originalBytes: input.file.originalSize,
      contentDigest: commonDigest.slice(),
    });
  } finally {
    externalSignal?.removeEventListener("abort", forwardExternalAbort);
    secureFill(commonDigest);
  }
}

/** Decrypts a shared-mode V4 container using the recipient's local identity. */
export async function decryptMjkbV4SharedContainer(
  source: MjkbV4ByteSource,
  staging: MjkbV4StagingSink,
  identity: MjkbV4DecryptIdentity,
  options: MjkbV4SharedContainerDecryptOptions = {},
): Promise<MjkbV4DecryptionResult> {
  return decryptMjkbV4ContainerWithMode(source, staging, identity, "shared", options);
}

/** Decrypts a one-recipient V4 container using the intended recipient's local identity. */
export async function decryptMjkbV4PerRecipientContainer(
  source: MjkbV4ByteSource,
  staging: MjkbV4StagingSink,
  identity: MjkbV4DecryptIdentity,
  options: MjkbV4SharedContainerDecryptOptions = {},
): Promise<MjkbV4DecryptionResult> {
  return decryptMjkbV4ContainerWithMode(
    source,
    staging,
    identity,
    "per-recipient",
    options,
  );
}
