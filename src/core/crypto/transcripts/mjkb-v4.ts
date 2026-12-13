import { sha256 } from "@noble/hashes/sha2.js";
import type { KeyId } from "@majikah/majik-key";
import { MajikFileError } from "../../error.js";
import { HKDF_SHA256_HANDLER } from "../kdf/hkdf-sha256.js";
import type { KeyDerivationHandler } from "../kdf/handler.js";

export const MJKB_V4_FORMAT_VERSION = 0x04;
export const MJKB_V4_HEADER_BYTES = 21;
export const MJKB_V4_NONCE_BYTES = 12;
export const MJKB_V4_CONTAINER_ID_BYTES = 16;
export const MJKB_V4_SHA256_BYTES = 32;
const MAX_V4_TRANSCRIPT_PAYLOAD_BYTES = 4_194_304;
export const MJKB_V4_MAX_RECORD_COUNTER = 0xffff_ffffn;
export const MJKB_V4_MAX_DATA_CIPHERTEXT_BYTES = 1_048_576 + 16;
export const MJKB_V4_MIN_CIPHERTEXT_BYTES = 17;
export const MJKB_V4_MAX_MANIFEST_CIPHERTEXT_BYTES = 4_096 + 16;

const encoder = new TextEncoder();
const MAGIC = Uint8Array.of(0x4d, 0x4a, 0x4b, 0x42);
const NUL = Uint8Array.of(0x00);
const FORMAT_VERSION = Uint8Array.of(MJKB_V4_FORMAT_VERSION);
const MAX_UINT16 = 0xffff;
const MAX_UINT32 = 0xffff_ffff;
const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;

const DOMAIN = Object.freeze({
  KEM_PUBLIC_KEY: "MajikFile/MJKB/V4/KEM-PUBLIC-KEY/v1",
  RECIPIENT_WRAP_KEY: "MajikFile/MJKB/V4/recipient-wrap-key/v1",
  RECIPIENT_WRAP_AAD: "MajikFile/MJKB/V4/recipient-wrap-aad/v1",
  METADATA_DIGEST: "MajikFile/MJKB/V4/metadata-digest/v1",
  CHUNK_AAD: "MajikFile/MJKB/V4/chunk-aad/v1",
  MANIFEST_AAD: "MajikFile/MJKB/V4/manifest-aad/v1",
} as const);

export interface MjkbV4RecipientTranscriptContext {
  readonly suiteId: string;
  readonly containerId: Uint8Array;
  readonly identityFingerprint: string;
  readonly identityPublicKey: string;
  readonly kemKeyId: KeyId;
  readonly kemKeyFingerprint: Uint8Array;
  readonly encapsulation: Uint8Array;
}

function failInvalid(message: string): never {
  throw MajikFileError.invalidInput(message);
}

function assertByteArray(value: unknown, label: string): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    failInvalid(label + " must be a Uint8Array");
  }
}

function assertExactBytes(
  value: unknown,
  length: number,
  label: string,
): asserts value is Uint8Array {
  assertByteArray(value, label);
  if (value.byteLength !== length) {
    failInvalid(label + " must be exactly " + length + " bytes");
  }
}

function assertNonEmptyBytes(value: Uint8Array, label: string, maxBytes: number): void {
  if (value.byteLength === 0 || value.byteLength > maxBytes) {
    failInvalid(label + " must contain between 1 and " + maxBytes + " bytes");
  }
}

function utf8(value: string, label: string, maxBytes: number): Uint8Array {
  if (typeof value !== "string" || value.length === 0) {
    failInvalid(label + " must be a non-empty string");
  }
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        failInvalid(label + " contains an unpaired high surrogate");
      }
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      failInvalid(label + " contains an unpaired low surrogate");
    }
  }
  const bytes = encoder.encode(value);
  if (bytes.byteLength > maxBytes) {
    failInvalid(label + " exceeds " + maxBytes + " UTF-8 bytes");
  }
  return bytes;
}

function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) {
    total += part.byteLength;
    if (!Number.isSafeInteger(total)) {
      failInvalid("Transcript length exceeds the safe allocation range");
    }
  }
  const result = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.byteLength;
  }
  return result;
}

/** Encode UTF-8 text with a two-byte unsigned big-endian byte-length prefix. */
export function encodeMjkbV4Lp16(
  value: string,
  label = "LP16 value",
  maxBytes = MAX_UINT16,
): Uint8Array {
  const bytes = utf8(value, label, Math.min(maxBytes, MAX_UINT16));
  const prefix = Uint8Array.of(
    (bytes.byteLength >>> 8) & 0xff,
    bytes.byteLength & 0xff,
  );
  return concatBytes(prefix, bytes);
}

function encodeLp32Bytes(value: Uint8Array, label: string, maxBytes: number): Uint8Array {
  assertByteArray(value, label);
  assertNonEmptyBytes(value, label, Math.min(maxBytes, MAX_UINT32));
  const length = value.byteLength;
  const prefix = Uint8Array.of(
    (length >>> 24) & 0xff,
    (length >>> 16) & 0xff,
    (length >>> 8) & 0xff,
    length & 0xff,
  );
  return concatBytes(prefix, value);
}

function encodeU32(value: number, label: string): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > MAX_UINT32) {
    failInvalid(label + " must be an unsigned 32-bit integer");
  }
  return Uint8Array.of(
    Math.floor(value / 0x1_000000) & 0xff,
    Math.floor(value / 0x1_0000) & 0xff,
    Math.floor(value / 0x100) & 0xff,
    value & 0xff,
  );
}

function decodeU64(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) {
    value = (value << 8n) | BigInt(byte);
  }
  return value;
}

function encodeU64(value: number | bigint, label: string): Uint8Array {
  let number: bigint;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      failInvalid(label + " must be a non-negative safe integer or bigint");
    }
    number = BigInt(value);
  } else if (typeof value === "bigint") {
    number = value;
  } else {
    return failInvalid(label + " must be an unsigned 64-bit integer");
  }
  if (number < 0n || number > MAX_UINT64) {
    failInvalid(label + " must be between 0 and 2^64-1");
  }
  const bytes = new Uint8Array(8);
  let remaining = number;
  for (let index = 7; index >= 0; index -= 1) {
    bytes[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return bytes;
}

function domainPrefix(label: string): Uint8Array {
  return concatBytes(encoder.encode(label), NUL);
}

function validateRecipientContext(
  context: MjkbV4RecipientTranscriptContext,
): {
  readonly suite: Uint8Array;
  readonly containerId: Uint8Array;
  readonly identityFingerprint: Uint8Array;
  readonly identityPublicKey: Uint8Array;
  readonly kemKeyId: Uint8Array;
  readonly kemKeyFingerprint: Uint8Array;
  readonly encapsulation: Uint8Array;
  readonly encapsulationDigest: Uint8Array;
} {
  if (context === null || typeof context !== "object") {
    failInvalid("Recipient transcript context is required");
  }
  const suite = utf8(context.suiteId, "suiteId", 128);
  assertExactBytes(context.containerId, MJKB_V4_CONTAINER_ID_BYTES, "containerId");
  const identityFingerprint = utf8(
    context.identityFingerprint,
    "identityFingerprint",
    256,
  );
  const identityPublicKey = utf8(
    context.identityPublicKey,
    "identityPublicKey",
    256,
  );
  const kemKeyId = utf8(context.kemKeyId, "kemKeyId", 128);
  assertExactBytes(
    context.kemKeyFingerprint,
    MJKB_V4_SHA256_BYTES,
    "kemKeyFingerprint",
  );
  assertByteArray(context.encapsulation, "encapsulation");
  assertNonEmptyBytes(context.encapsulation, "encapsulation", 65_536);

  return {
    suite,
    containerId: context.containerId,
    identityFingerprint,
    identityPublicKey,
    kemKeyId,
    kemKeyFingerprint: context.kemKeyFingerprint,
    encapsulation: context.encapsulation,
    encapsulationDigest: sha256(context.encapsulation),
  };
}

/**
 * Fingerprint the actual raw KEM public key, not the account/X25519 identity.
 * The KEM ID and key length are part of the domain-separated preimage.
 */
export function computeMjkbV4KemPublicKeyFingerprint(
  kemKeyId: KeyId,
  rawKemPublicKey: Uint8Array,
): Uint8Array {
  const encodedKeyId = encodeMjkbV4Lp16(kemKeyId, "kemKeyId", 128);
  const encodedPublicKey = encodeLp32Bytes(
    rawKemPublicKey,
    "raw KEM public key",
    65_536,
  );
  return sha256(
    concatBytes(
      domainPrefix(DOMAIN.KEM_PUBLIC_KEY),
      encodedKeyId,
      encodedPublicKey,
    ),
  );
}

/** Build the exact HKDF-SHA-256 info bytes for a recipient CEK wrapper. */
export function buildMjkbV4RecipientWrapKeyInfo(
  context: MjkbV4RecipientTranscriptContext,
): Uint8Array {
  const validated = validateRecipientContext(context);
  return concatBytes(
    domainPrefix(DOMAIN.RECIPIENT_WRAP_KEY),
    FORMAT_VERSION,
    encodeMjkbV4Lp16(context.suiteId, "suiteId", 128),
    validated.containerId,
    encodeMjkbV4Lp16(
      context.identityFingerprint,
      "identityFingerprint",
      256,
    ),
    encodeMjkbV4Lp16(
      context.identityPublicKey,
      "identityPublicKey",
      256,
    ),
    encodeMjkbV4Lp16(context.kemKeyId, "kemKeyId", 128),
    validated.kemKeyFingerprint,
    validated.encapsulationDigest,
  );
}

/** The V4 recipient wrapping HKDF salt is the raw 16-byte container ID. */
export function buildMjkbV4RecipientWrapKeySalt(
  context: MjkbV4RecipientTranscriptContext,
): Uint8Array {
  assertExactBytes(context.containerId, MJKB_V4_CONTAINER_ID_BYTES, "containerId");
  return context.containerId.slice();
}

/** Build the exact associated data used to authenticate one recipient's CEK wrapper. */
export function buildMjkbV4RecipientWrapAad(
  context: MjkbV4RecipientTranscriptContext,
  wrappingAlgorithmId = "aead:aes-256-gcm",
): Uint8Array {
  const validated = validateRecipientContext(context);
  return concatBytes(
    domainPrefix(DOMAIN.RECIPIENT_WRAP_AAD),
    FORMAT_VERSION,
    encodeMjkbV4Lp16(context.suiteId, "suiteId", 128),
    validated.containerId,
    encodeMjkbV4Lp16(
      context.identityFingerprint,
      "identityFingerprint",
      256,
    ),
    encodeMjkbV4Lp16(
      context.identityPublicKey,
      "identityPublicKey",
      256,
    ),
    encodeMjkbV4Lp16(context.kemKeyId, "kemKeyId", 128),
    validated.kemKeyFingerprint,
    validated.encapsulationDigest,
    encodeMjkbV4Lp16(wrappingAlgorithmId, "wrappingAlgorithmId", 128),
  );
}

/**
 * Derive the 32-byte recipient wrapping key using the V4 frozen HKDF transcript.
 * Callers retain ownership of the supplied KEM shared-secret buffer and must
 * zeroize it when its protocol operation has finished.
 */
export async function deriveMjkbV4RecipientWrappingKey(
  kemSharedSecret: Uint8Array,
  context: MjkbV4RecipientTranscriptContext,
  handler: KeyDerivationHandler = HKDF_SHA256_HANDLER,
): Promise<Uint8Array> {
  assertByteArray(kemSharedSecret, "KEM shared secret");
  assertNonEmptyBytes(kemSharedSecret, "KEM shared secret", 65_536);
  const key = await handler.derive({
    inputKeyMaterial: kemSharedSecret,
    salt: buildMjkbV4RecipientWrapKeySalt(context),
    info: buildMjkbV4RecipientWrapKeyInfo(context),
    length: 32,
  });
  if (!(key instanceof Uint8Array) || key.byteLength !== 32) {
    failInvalid("KDF handler " + handler.id + " returned an invalid key length");
  }
  return key;
}

/**
 * Hash the exact fixed V4 header and CBOR payload. The header's declared
 * payload length MUST match the supplied payload bytes.
 */
export function computeMjkbV4MetadataDigest(
  header: Uint8Array,
  payloadBytes: Uint8Array,
): Uint8Array {
  assertExactBytes(header, MJKB_V4_HEADER_BYTES, "MJKB V4 header");
  assertByteArray(payloadBytes, "CBOR payload");
  if (
    header[0] !== MAGIC[0] ||
    header[1] !== MAGIC[1] ||
    header[2] !== MAGIC[2] ||
    header[3] !== MAGIC[3]
  ) {
    failInvalid("MJKB V4 header has an invalid magic value");
  }
  if (header[4] !== MJKB_V4_FORMAT_VERSION) {
    failInvalid("MJKB metadata digest requires format version 0x04");
  }
  if (
    payloadBytes.byteLength < 1 ||
    payloadBytes.byteLength > MAX_V4_TRANSCRIPT_PAYLOAD_BYTES
  ) {
    failInvalid("CBOR payload length is outside the MJKB V4 protocol bounds");
  }
  const declaredLength =
    header[17]! * 0x1_000000 +
    header[18]! * 0x1_0000 +
    header[19]! * 0x100 +
    header[20]!;
  if (declaredLength !== payloadBytes.byteLength) {
    failInvalid("MJKB V4 header payload length does not match the payload bytes");
  }
  return sha256(
    concatBytes(
      domainPrefix(DOMAIN.METADATA_DIGEST),
      header,
      payloadBytes,
    ),
  );
}

/** Derive the per-record 96-bit GCM nonce from the frozen counter schedule. */
export function deriveMjkbV4StreamNonce(
  nonceBase: Uint8Array,
  counter: number | bigint,
): Uint8Array {
  assertExactBytes(nonceBase, MJKB_V4_NONCE_BYTES, "nonceBase");
  const encodedCounter = encodeU64(counter, "record counter");
  const numericCounter = decodeU64(encodedCounter);
  if (numericCounter > MJKB_V4_MAX_RECORD_COUNTER) {
    failInvalid("MJKB V4 record counter exceeds the protocol maximum");
  }
  const nonce = nonceBase.slice();
  for (let index = 0; index < 8; index += 1) {
    nonce[index + 4] = nonceBase[index + 4]! ^ encodedCounter[index]!;
  }
  return nonce;
}

/** Build AAD for one data record. Ciphertext length includes the 16-byte GCM tag. */
export function buildMjkbV4ChunkAad(
  metadataDigest: Uint8Array,
  chunkIndex: number | bigint,
  ciphertextLength: number,
): Uint8Array {
  assertExactBytes(metadataDigest, MJKB_V4_SHA256_BYTES, "metadataDigest");
  if (
    !Number.isInteger(ciphertextLength) ||
    ciphertextLength < MJKB_V4_MIN_CIPHERTEXT_BYTES ||
    ciphertextLength > MJKB_V4_MAX_DATA_CIPHERTEXT_BYTES
  ) {
    failInvalid("Chunk ciphertext length is outside the MJKB V4 protocol bounds");
  }
  const indexBytes = encodeU64(chunkIndex, "chunk index");
  const index = decodeU64(indexBytes);
  if (index >= MJKB_V4_MAX_RECORD_COUNTER) {
    failInvalid("Chunk index must be below the reserved final-manifest counter");
  }
  return concatBytes(
    domainPrefix(DOMAIN.CHUNK_AAD),
    metadataDigest,
    indexBytes,
    encodeU32(ciphertextLength, "chunk ciphertext length"),
  );
}

/** Build AAD for the mandatory encrypted final manifest. */
export function buildMjkbV4ManifestAad(
  metadataDigest: Uint8Array,
  chunkCount: number | bigint,
  ciphertextLength: number,
): Uint8Array {
  assertExactBytes(metadataDigest, MJKB_V4_SHA256_BYTES, "metadataDigest");
  if (
    !Number.isInteger(ciphertextLength) ||
    ciphertextLength < MJKB_V4_MIN_CIPHERTEXT_BYTES ||
    ciphertextLength > MJKB_V4_MAX_MANIFEST_CIPHERTEXT_BYTES
  ) {
    failInvalid("Manifest ciphertext length is outside the MJKB V4 protocol bounds");
  }
  const countBytes = encodeU64(chunkCount, "manifest chunk count");
  const count = decodeU64(countBytes);
  if (count > MJKB_V4_MAX_RECORD_COUNTER) {
    failInvalid("Manifest chunk count exceeds the MJKB V4 record counter maximum");
  }
  return concatBytes(
    domainPrefix(DOMAIN.MANIFEST_AAD),
    metadataDigest,
    countBytes,
    encodeU32(ciphertextLength, "manifest ciphertext length"),
  );
}
