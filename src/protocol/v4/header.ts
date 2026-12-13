import {
  decodeMjkbV4Payload,
  encodeMjkbV4Payload,
  MJKB_V4_MAX_PAYLOAD_BYTES,
  type MjkbV4Payload,
} from "../../core/cbor/mjkb-v4-payload.js";
import { MajikFileError } from "../../core/error.js";
import {
  computeMjkbV4MetadataDigest,
  MJKB_V4_FORMAT_VERSION,
  MJKB_V4_HEADER_BYTES,
  MJKB_V4_NONCE_BYTES,
} from "../../core/crypto/transcripts/mjkb-v4.js";

const MAGIC = Uint8Array.of(0x4d, 0x4a, 0x4b, 0x42);
const PAYLOAD_LENGTH_OFFSET = 17;

export interface MjkbV4Header {
  readonly formatVersion: typeof MJKB_V4_FORMAT_VERSION;
  readonly nonceBase: Uint8Array;
  readonly payloadLength: number;
}

export interface MjkbV4EncodedMetadata {
  readonly header: MjkbV4Header;
  readonly headerBytes: Uint8Array;
  readonly payloadBytes: Uint8Array;
  readonly metadataDigest: Uint8Array;
  /** Fixed header followed by the exact deterministic-CBOR payload. */
  readonly bytes: Uint8Array;
}

export interface MjkbV4ParsedMetadata extends MjkbV4EncodedMetadata {
  readonly payload: MjkbV4Payload;
}

function fail(message: string): never {
  throw MajikFileError.formatError("Invalid MJKB V4 envelope: " + message);
}

function assertByteArray(value: unknown, label: string): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    fail(label + " must be a Uint8Array");
  }
}

function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let totalLength = 0;
  for (const part of parts) {
    totalLength += part.byteLength;
    if (!Number.isSafeInteger(totalLength)) {
      fail("metadata length exceeds the safe allocation range");
    }
  }

  const output = new Uint8Array(totalLength);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.byteLength;
  }
  return output;
}

function validatePayloadLength(payloadLength: number): void {
  if (
    !Number.isSafeInteger(payloadLength) ||
    payloadLength < 1 ||
    payloadLength > MJKB_V4_MAX_PAYLOAD_BYTES
  ) {
    fail(
      "CBOR payload length must be between 1 and " +
        MJKB_V4_MAX_PAYLOAD_BYTES +
        " bytes",
    );
  }
}

function writeU32BigEndian(output: Uint8Array, offset: number, value: number): void {
  output[offset] = Math.floor(value / 0x1_000000) & 0xff;
  output[offset + 1] = Math.floor(value / 0x1_0000) & 0xff;
  output[offset + 2] = Math.floor(value / 0x100) & 0xff;
  output[offset + 3] = value & 0xff;
}

function readU32BigEndian(bytes: Uint8Array, offset: number): number {
  return (
    bytes[offset]! * 0x1_000000 +
    bytes[offset + 1]! * 0x1_0000 +
    bytes[offset + 2]! * 0x100 +
    bytes[offset + 3]!
  );
}

/**
 * Encode the fixed 21-byte MJKB V4 header.
 *
 * The caller must provide a fresh 12-byte nonce base from a CSPRNG. This
 * function validates its size but does not generate randomness.
 */
export function encodeMjkbV4Header(
  nonceBase: Uint8Array,
  payloadLength: number,
): Uint8Array {
  assertByteArray(nonceBase, "nonceBase");
  if (nonceBase.byteLength !== MJKB_V4_NONCE_BYTES) {
    fail("nonceBase must be exactly " + MJKB_V4_NONCE_BYTES + " bytes");
  }
  validatePayloadLength(payloadLength);

  const header = new Uint8Array(MJKB_V4_HEADER_BYTES);
  header.set(MAGIC, 0);
  header[4] = MJKB_V4_FORMAT_VERSION;
  header.set(nonceBase, 5);
  writeU32BigEndian(header, PAYLOAD_LENGTH_OFFSET, payloadLength);
  return header;
}

/** Parse exactly one fixed 21-byte MJKB V4 header. */
export function parseMjkbV4Header(bytes: Uint8Array): MjkbV4Header {
  assertByteArray(bytes, "header");
  if (bytes.byteLength !== MJKB_V4_HEADER_BYTES) {
    fail("header must be exactly " + MJKB_V4_HEADER_BYTES + " bytes");
  }

  for (let index = 0; index < MAGIC.byteLength; index += 1) {
    if (bytes[index] !== MAGIC[index]) {
      fail('header is missing the "MJKB" magic bytes');
    }
  }

  const formatVersion = bytes[4]!;
  if (formatVersion !== MJKB_V4_FORMAT_VERSION) {
    fail(
      "expected format version 0x04, received 0x" +
        formatVersion.toString(16).padStart(2, "0"),
    );
  }

  const payloadLength = readU32BigEndian(bytes, PAYLOAD_LENGTH_OFFSET);
  validatePayloadLength(payloadLength);

  return Object.freeze({
    formatVersion: MJKB_V4_FORMAT_VERSION,
    nonceBase: bytes.slice(5, 5 + MJKB_V4_NONCE_BYTES),
    payloadLength,
  });
}

/**
 * Encode the V4 fixed header and deterministic-CBOR schema-1 payload.
 * The nonce base is supplied by the caller and must be freshly randomized.
 */
export function encodeMjkbV4Metadata(
  nonceBase: Uint8Array,
  payload: MjkbV4Payload,
): MjkbV4EncodedMetadata {
  const payloadBytes = encodeMjkbV4Payload(payload);
  const headerBytes = encodeMjkbV4Header(nonceBase, payloadBytes.byteLength);
  const header = parseMjkbV4Header(headerBytes);
  const metadataDigest = computeMjkbV4MetadataDigest(headerBytes, payloadBytes);

  return Object.freeze({
    header,
    headerBytes,
    payloadBytes,
    metadataDigest,
    bytes: concatBytes(headerBytes, payloadBytes),
  });
}

/**
 * Parse a separately supplied fixed header and payload. The declared length
 * must match exactly, and the payload must be one valid deterministic-CBOR
 * schema-1 item before its metadata digest is accepted.
 */
export function parseMjkbV4Metadata(
  headerBytes: Uint8Array,
  payloadBytes: Uint8Array,
): MjkbV4ParsedMetadata {
  assertByteArray(headerBytes, "header");
  assertByteArray(payloadBytes, "payload");
  const header = parseMjkbV4Header(headerBytes);
  if (payloadBytes.byteLength !== header.payloadLength) {
    fail(
      "declared CBOR payload length " +
        header.payloadLength +
        " does not match supplied payload length " +
        payloadBytes.byteLength,
    );
  }

  // Do not copy or decode unbounded payload input before validating the
  // 21-byte header's declared length and the protocol's 4 MiB maximum.
  const copiedHeader = headerBytes.slice();
  const copiedPayload = payloadBytes.slice();
  const payload = decodeMjkbV4Payload(copiedPayload);
  const metadataDigest = computeMjkbV4MetadataDigest(
    copiedHeader,
    copiedPayload,
  );

  return Object.freeze({
    header,
    headerBytes: copiedHeader,
    payloadBytes: copiedPayload,
    metadataDigest,
    bytes: concatBytes(copiedHeader, copiedPayload),
    payload,
  });
}
