import type {
  MajikFileEncryptionIdentity,
  MajikFileIdentity,
  MajikFileRecipient,
} from "../../core/types.js";
import { MajikFileError } from "../../core/error.js";
import { generateRandomBytes } from "../../core/crypto/crypto-provider.js";
import { secureFill } from "../../core/crypto/zeroize.js";
import {
  MJKB_V4_CHUNK_SIZE_BYTES,
  MJKB_V4_PAYLOAD_SCHEMA,
  MJKB_V4_SUITE_ID,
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
  type MjkbV4StreamResult,
} from "./stream.js";
import {
  MjkbV4RecipientKeyHandler,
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
export async function decryptMjkbV4SharedContainer(
  source: MjkbV4ByteSource,
  staging: MjkbV4StagingSink,
  identity: MajikFileIdentity,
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
    if (metadata.payload.mode !== "shared") {
      throw MajikFileError.invalidInput(
        "decryptMjkbV4SharedContainer only accepts MJKB V4 shared-mode files",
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
