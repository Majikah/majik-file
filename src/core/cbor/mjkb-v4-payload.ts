import { KeyId } from "@majikah/majik-key";
import { MajikFileError } from "../error.js";
import {
  decodeDeterministicCbor,
  encodeDeterministicCbor,
  type CborInteger,
  type DeterministicCborValue,
} from "./deterministic-cbor.js";

export const MJKB_V4_PAYLOAD_SCHEMA = 1 as const;
export const MJKB_V4_CHUNK_SIZE_BYTES = 1_048_576;
export const MJKB_V4_MAX_RECIPIENTS = 33;
export const MJKB_V4_MAX_FILENAME_BYTES = 1_024;
export const MJKB_V4_MAX_MIME_TYPE_BYTES = 255;
export const MJKB_V4_MAX_IDENTITY_TEXT_BYTES = 256;
export const MJKB_V4_MAX_ALGORITHM_ID_BYTES = 128;
export const MJKB_V4_MAX_KEM_ENCAPSULATION_BYTES = 65_536;
export const MJKB_V4_MAX_PAYLOAD_BYTES = 4_194_304;

const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;
const encoder = new TextEncoder();

export const MJKB_V4_SUITE_ID =
  "suite:mjkb-v4-ml-kem-768-hkdf-sha256-aes-256-gcm-sha-256-zstd-chunked-v1" as const;
export const MJKB_V4_KEM_ID = KeyId.ML_KEM_768;
export const MJKB_V4_WRAPPING_AEAD_ID = "aead:aes-256-gcm" as const;

export type MjkbV4DistributionMode = "shared" | "per-recipient";

export interface MjkbV4FileMetadata {
  readonly name: string | null;
  readonly mimeType: string | null;
  readonly originalSize: bigint;
}

export interface MjkbV4CekWrapper {
  readonly algorithm: typeof MJKB_V4_WRAPPING_AEAD_ID;
  readonly nonce: Uint8Array;
  /** AES-256-GCM ciphertext and tag: 32 + 16 bytes. */
  readonly ciphertext: Uint8Array;
}

export interface MjkbV4Recipient {
  /** Existing Majik Key account/X25519 identity fingerprint. */
  readonly identityFingerprint: string;
  /** Existing canonical Majik Key address/public identity string. */
  readonly identityPublicKey: string;
  readonly kemKeyId: typeof MJKB_V4_KEM_ID;
  /** SHA-256 fingerprint of the actual KEM public key. */
  readonly kemKeyFingerprint: Uint8Array;
  readonly encapsulation: Uint8Array;
  readonly wrapping: MjkbV4CekWrapper;
}

export interface MjkbV4StreamParameters {
  readonly compressionApplied: boolean;
  readonly chunkSize: typeof MJKB_V4_CHUNK_SIZE_BYTES;
}

export interface MjkbV4Payload {
  readonly schemaVersion: typeof MJKB_V4_PAYLOAD_SCHEMA;
  readonly containerId: Uint8Array;
  readonly mode: MjkbV4DistributionMode;
  readonly suiteId: typeof MJKB_V4_SUITE_ID;
  readonly file: MjkbV4FileMetadata;
  readonly recipients: readonly MjkbV4Recipient[];
  readonly stream: MjkbV4StreamParameters;
}

function fail(message: string): never {
  throw new Error(message);
}

function utf8Bytes(value: string, label: string, maxBytes: number): Uint8Array {
  if (typeof value !== "string" || value.length === 0) {
    return fail(label + " must be a non-empty string");
  }
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return fail(label + " contains an unpaired high surrogate");
      }
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return fail(label + " contains an unpaired low surrogate");
    }
  }
  const bytes = encoder.encode(value);
  if (bytes.byteLength > maxBytes) {
    return fail(label + " exceeds " + maxBytes + " UTF-8 bytes");
  }
  return bytes;
}

function compareBytes(left: Uint8Array, right: Uint8Array): number {
  const length = Math.min(left.byteLength, right.byteLength);
  for (let index = 0; index < length; index += 1) {
    if (left[index] !== right[index]) {
      return left[index]! < right[index]! ? -1 : 1;
    }
  }
  return left.byteLength < right.byteLength
    ? -1
    : left.byteLength > right.byteLength
      ? 1
      : 0;
}

function toUnsignedBigInt(value: unknown, label: string): bigint {
  if (typeof value === "bigint" && value >= 0n && value <= MAX_UINT64) {
    return value;
  }
  if (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0
  ) {
    return BigInt(value);
  }
  return fail(label + " must be an unsigned 64-bit integer");
}

function assertBytes(
  value: unknown,
  length: number,
  label: string,
): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array) || value.byteLength !== length) {
    return fail(label + " must be exactly " + length + " bytes");
  }
}

function assertByteString(
  value: unknown,
  maximum: number,
  label: string,
): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array) || value.byteLength > maximum) {
    return fail(label + " must be a byte string no longer than " + maximum + " bytes");
  }
}

function asMap(
  value: unknown,
  expectedKeys: readonly number[],
  label: string,
): ReadonlyMap<CborInteger, DeterministicCborValue> {
  if (!(value instanceof Map) || value.size !== expectedKeys.length) {
    return fail(label + " must be a map with exactly " + expectedKeys.length + " entries");
  }
  for (const key of expectedKeys) {
    if (!value.has(key)) return fail(label + " is missing map key " + key);
  }
  return value as ReadonlyMap<CborInteger, DeterministicCborValue>;
}

function required(
  map: ReadonlyMap<CborInteger, DeterministicCborValue>,
  key: number,
  label: string,
): DeterministicCborValue {
  if (!map.has(key)) return fail(label + " is missing key " + key);
  return map.get(key)!;
}

function expectString(value: unknown, label: string): string {
  if (typeof value !== "string") return fail(label + " must be a text string");
  return value;
}

function expectNullableString(value: unknown, label: string, maxBytes: number): string | null {
  if (value === null) return null;
  const result = expectString(value, label);
  if (encoder.encode(result).byteLength > maxBytes) {
    return fail(label + " exceeds " + maxBytes + " UTF-8 bytes");
  }
  return result;
}

function expectBoolean(value: unknown, label: string): boolean {
  if (typeof value !== "boolean") return fail(label + " must be a boolean");
  return value;
}

function expectByteString(value: unknown, label: string): Uint8Array {
  if (!(value instanceof Uint8Array)) return fail(label + " must be a byte string");
  return value;
}

function toCborMap(
  entries: readonly [number, DeterministicCborValue][],
): ReadonlyMap<number, DeterministicCborValue> {
  return new Map(entries);
}

function toWireValue(payload: MjkbV4Payload): DeterministicCborValue {
  return toCborMap([
    [0, payload.schemaVersion],
    [1, payload.containerId],
    [2, payload.mode === "shared" ? 0 : 1],
    [3, payload.suiteId],
    [
      4,
      toCborMap([
        [0, payload.file.name],
        [1, payload.file.mimeType],
        [2, payload.file.originalSize],
      ]),
    ],
    [
      5,
      payload.recipients.map((recipient) =>
        toCborMap([
          [0, recipient.identityFingerprint],
          [1, recipient.identityPublicKey],
          [2, recipient.kemKeyId],
          [3, recipient.kemKeyFingerprint],
          [4, recipient.encapsulation],
          [
            5,
            toCborMap([
              [0, recipient.wrapping.algorithm],
              [1, recipient.wrapping.nonce],
              [2, recipient.wrapping.ciphertext],
            ]),
          ],
        ]),
      ),
    ],
    [
      6,
      toCborMap([
        [0, payload.stream.compressionApplied],
        [1, payload.stream.chunkSize],
      ]),
    ],
  ]);
}

function validatePayload(payload: MjkbV4Payload): void {
  if (payload.schemaVersion !== MJKB_V4_PAYLOAD_SCHEMA) {
    fail("Unsupported MJKB V4 payload schema version");
  }
  assertBytes(payload.containerId, 16, "containerId");
  if (payload.mode !== "shared" && payload.mode !== "per-recipient") {
    fail("mode must be shared or per-recipient");
  }
  if (payload.suiteId !== MJKB_V4_SUITE_ID) {
    fail("Unsupported MJKB V4 suite identifier");
  }
  if (payload.file === null || typeof payload.file !== "object") {
    fail("file metadata must be a map");
  }
  if (
    payload.file.name !== null &&
    encoder.encode(payload.file.name).byteLength > MJKB_V4_MAX_FILENAME_BYTES
  ) {
    fail("file name exceeds the protocol limit");
  }
  if (
    payload.file.mimeType !== null &&
    encoder.encode(payload.file.mimeType).byteLength > MJKB_V4_MAX_MIME_TYPE_BYTES
  ) {
    fail("MIME type exceeds the protocol limit");
  }
  toUnsignedBigInt(payload.file.originalSize, "originalSize");

  if (
    !Array.isArray(payload.recipients) ||
    payload.recipients.length < 1 ||
    payload.recipients.length > MJKB_V4_MAX_RECIPIENTS
  ) {
    fail("recipients must contain between 1 and 33 entries");
  }
  if (payload.mode === "per-recipient" && payload.recipients.length !== 1) {
    fail("per-recipient mode must contain exactly one recipient");
  }

  const identityFingerprints = new Set<string>();
  const kemFingerprints = new Set<string>();
  let previousIdentity: Uint8Array | undefined;
  for (const [index, recipient] of payload.recipients.entries()) {
    const identity = utf8Bytes(
      recipient.identityFingerprint,
      "recipient identity fingerprint",
      MJKB_V4_MAX_IDENTITY_TEXT_BYTES,
    );
    utf8Bytes(
      recipient.identityPublicKey,
      "recipient identity public key",
      MJKB_V4_MAX_IDENTITY_TEXT_BYTES,
    );
    if (recipient.kemKeyId !== MJKB_V4_KEM_ID) {
      fail("Unsupported KEM KeyId in recipient " + index);
    }
    assertBytes(recipient.kemKeyFingerprint, 32, "KEM public-key fingerprint");
    assertBytes(recipient.encapsulation, 1088, "ML-KEM-768 encapsulation");
    if (identityFingerprints.has(recipient.identityFingerprint)) {
      fail("Duplicate recipient identity fingerprint");
    }
    identityFingerprints.add(recipient.identityFingerprint);
    let fingerprintHex = "";
    for (const byte of recipient.kemKeyFingerprint) {
      fingerprintHex += byte.toString(16).padStart(2, "0");
    }
    if (kemFingerprints.has(fingerprintHex)) {
      fail("Duplicate recipient KEM public-key fingerprint");
    }
    kemFingerprints.add(fingerprintHex);
    if (previousIdentity && compareBytes(previousIdentity, identity) >= 0) {
      fail("Recipient entries must be sorted by identity fingerprint UTF-8 bytes");
    }
    previousIdentity = identity;

    if (recipient.wrapping.algorithm !== MJKB_V4_WRAPPING_AEAD_ID) {
      fail("Unsupported recipient wrapping algorithm");
    }
    assertBytes(recipient.wrapping.nonce, 12, "recipient wrapping nonce");
    assertBytes(recipient.wrapping.ciphertext, 48, "wrapped CEK ciphertext");
  }

  if (payload.stream === null || typeof payload.stream !== "object") {
    fail("stream parameters must be a map");
  }
  if (typeof payload.stream.compressionApplied !== "boolean") {
    fail("compressionApplied must be a boolean");
  }
  if (payload.stream.chunkSize !== MJKB_V4_CHUNK_SIZE_BYTES) {
    fail("stream chunkSize must be exactly 1 MiB");
  }
}

/** Encode a validated V4 payload as deterministic CBOR schema 1. */
export function encodeMjkbV4Payload(payload: MjkbV4Payload): Uint8Array {
  try {
    validatePayload(payload);
    return encodeDeterministicCbor(toWireValue(payload), {
      maxBytes: MJKB_V4_MAX_PAYLOAD_BYTES,
      maxDepth: 4,
      maxItems: 4_096,
    });
  } catch (error) {
    if (error instanceof MajikFileError) throw error;
    throw MajikFileError.invalidInput(
      "Invalid MJKB V4 payload: " +
        (error instanceof Error ? error.message : String(error)),
    );
  }
}

/** Decode and strictly validate one deterministic CBOR schema-1 V4 payload. */
export function decodeMjkbV4Payload(bytes: Uint8Array): MjkbV4Payload {
  try {
    const decoded = decodeDeterministicCbor(bytes, {
      maxBytes: MJKB_V4_MAX_PAYLOAD_BYTES,
      maxDepth: 4,
      maxItems: 4_096,
    });
    const top = asMap(decoded, [0, 1, 2, 3, 4, 5, 6], "V4 payload");
    const schemaVersion = toUnsignedBigInt(required(top, 0, "V4 payload"), "schemaVersion");
    if (schemaVersion !== BigInt(MJKB_V4_PAYLOAD_SCHEMA)) {
      fail("Unsupported MJKB V4 payload schema version");
    }

    const containerId = expectByteString(required(top, 1, "V4 payload"), "containerId");
    assertBytes(containerId, 16, "containerId");

    const modeNumber = toUnsignedBigInt(required(top, 2, "V4 payload"), "mode");
    if (modeNumber !== 0n && modeNumber !== 1n) {
      fail("mode must be 0 (shared) or 1 (per-recipient)");
    }
    const mode: MjkbV4DistributionMode = modeNumber === 0n
      ? "shared"
      : "per-recipient";

    const suiteId = expectString(required(top, 3, "V4 payload"), "suiteId");
    if (suiteId !== MJKB_V4_SUITE_ID) fail("Unsupported MJKB V4 suite identifier");

    const fileMap = asMap(required(top, 4, "V4 payload"), [0, 1, 2], "file metadata");
    const name = expectNullableString(
      required(fileMap, 0, "file metadata"),
      "file name",
      MJKB_V4_MAX_FILENAME_BYTES,
    );
    const mimeType = expectNullableString(
      required(fileMap, 1, "file metadata"),
      "MIME type",
      MJKB_V4_MAX_MIME_TYPE_BYTES,
    );
    const originalSize = toUnsignedBigInt(
      required(fileMap, 2, "file metadata"),
      "originalSize",
    );

    const recipientsValue = required(top, 5, "V4 payload");
    if (!Array.isArray(recipientsValue)) fail("recipients must be an array");
    if (
      recipientsValue.length < 1 ||
      recipientsValue.length > MJKB_V4_MAX_RECIPIENTS
    ) {
      fail("recipients must contain between 1 and 33 entries");
    }
    const recipients: MjkbV4Recipient[] = recipientsValue.map((entry, index) => {
      const recipientMap = asMap(
        entry,
        [0, 1, 2, 3, 4, 5],
        "recipient " + index,
      );
      const identityFingerprint = expectString(
        required(recipientMap, 0, "recipient"),
        "identityFingerprint",
      );
      const identityPublicKey = expectString(
        required(recipientMap, 1, "recipient"),
        "identityPublicKey",
      );
      const kemKeyId = expectString(
        required(recipientMap, 2, "recipient"),
        "kemKeyId",
      );
      if (kemKeyId !== MJKB_V4_KEM_ID) fail("Unsupported recipient KEM KeyId");
      const kemKeyFingerprint = expectByteString(
        required(recipientMap, 3, "recipient"),
        "kemKeyFingerprint",
      );
      const encapsulation = expectByteString(
        required(recipientMap, 4, "recipient"),
        "encapsulation",
      );
      const wrappingMap = asMap(
        required(recipientMap, 5, "recipient"),
        [0, 1, 2],
        "recipient wrapper",
      );
      const wrappingAlgorithm = expectString(
        required(wrappingMap, 0, "wrapper"),
        "wrapping algorithm",
      );
      if (wrappingAlgorithm !== MJKB_V4_WRAPPING_AEAD_ID) {
        fail("Unsupported wrapping AEAD identifier");
      }
      return {
        identityFingerprint,
        identityPublicKey,
        kemKeyId: MJKB_V4_KEM_ID,
        kemKeyFingerprint,
        encapsulation,
        wrapping: {
          algorithm: MJKB_V4_WRAPPING_AEAD_ID,
          nonce: expectByteString(required(wrappingMap, 1, "wrapper"), "wrapper nonce"),
          ciphertext: expectByteString(required(wrappingMap, 2, "wrapper"), "wrapped CEK"),
        },
      };
    });

    const streamMap = asMap(required(top, 6, "V4 payload"), [0, 1], "stream parameters");
    const compressionApplied = expectBoolean(
      required(streamMap, 0, "stream parameters"),
      "compressionApplied",
    );
    const chunkSize = toUnsignedBigInt(
      required(streamMap, 1, "stream parameters"),
      "chunkSize",
    );
    if (chunkSize !== BigInt(MJKB_V4_CHUNK_SIZE_BYTES)) {
      fail("stream chunkSize must be exactly 1 MiB");
    }

    const payload: MjkbV4Payload = {
      schemaVersion: MJKB_V4_PAYLOAD_SCHEMA,
      containerId,
      mode,
      suiteId: MJKB_V4_SUITE_ID,
      file: { name, mimeType, originalSize },
      recipients,
      stream: {
        compressionApplied,
        chunkSize: MJKB_V4_CHUNK_SIZE_BYTES,
      },
    };
    validatePayload(payload);

    // Enforce a final byte-for-byte canonicality check at the schema boundary.
    const canonical = encodeMjkbV4Payload(payload);
    if (canonical.byteLength !== bytes.byteLength) {
      fail("V4 payload is not canonically encoded");
    }
    for (let index = 0; index < bytes.byteLength; index += 1) {
      if (canonical[index] !== bytes[index]) {
        fail("V4 payload is not canonically encoded");
      }
    }
    return Object.freeze({
      ...payload,
      containerId: containerId.slice(),
      file: Object.freeze({ ...payload.file }),
      recipients: Object.freeze(
        recipients.map((recipient) =>
          Object.freeze({
            ...recipient,
            kemKeyFingerprint: recipient.kemKeyFingerprint.slice(),
            encapsulation: recipient.encapsulation.slice(),
            wrapping: Object.freeze({
              ...recipient.wrapping,
              nonce: recipient.wrapping.nonce.slice(),
              ciphertext: recipient.wrapping.ciphertext.slice(),
            }),
          }),
        ),
      ),
      stream: Object.freeze({ ...payload.stream }),
    });
  } catch (error) {
    if (error instanceof MajikFileError) {
      if (error.code === "FORMAT_ERROR") throw error;
      throw MajikFileError.formatError(error.message);
    }
    throw MajikFileError.formatError(
      "Invalid MJKB V4 payload: " +
        (error instanceof Error ? error.message : String(error)),
    );
  }
}
