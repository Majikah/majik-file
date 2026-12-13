import { MJKB_V4_CHUNK_SIZE_BYTES } from "../../core/cbor/mjkb-v4-payload.js";
import { MajikFileError } from "../../core/error.js";
import {
  MJKB_V4_MAX_DATA_CIPHERTEXT_BYTES,
  MJKB_V4_MAX_MANIFEST_CIPHERTEXT_BYTES,
  MJKB_V4_MAX_RECORD_COUNTER,
  MJKB_V4_MIN_CIPHERTEXT_BYTES,
} from "../../core/crypto/transcripts/mjkb-v4.js";

export {
  MJKB_V4_MAX_DATA_CIPHERTEXT_BYTES,
  MJKB_V4_MAX_MANIFEST_CIPHERTEXT_BYTES,
  MJKB_V4_MAX_RECORD_COUNTER,
  MJKB_V4_MIN_CIPHERTEXT_BYTES,
} from "../../core/crypto/transcripts/mjkb-v4.js";

export const MJKB_V4_RECORD_HEADER_BYTES = 13;
export const MJKB_V4_DATA_RECORD_TYPE = 0x01;
export const MJKB_V4_MANIFEST_RECORD_TYPE = 0x02;
export const MJKB_V4_GCM_TAG_BYTES = 16;

export type MjkbV4RecordType = "data" | "manifest";

export interface MjkbV4RecordHeader {
  readonly type: MjkbV4RecordType;
  readonly counter: bigint;
  /** Serialized ciphertext length, including the 16-byte GCM tag. */
  readonly ciphertextLength: number;
}

export interface MjkbV4Record extends MjkbV4RecordHeader {
  readonly ciphertext: Uint8Array;
}

export interface MjkbV4RecordSequenceSummary {
  readonly dataChunkCount: bigint;
  readonly manifestCounter: bigint;
}

function fail(message: string): never {
  throw MajikFileError.formatError("Invalid MJKB V4 record stream: " + message);
}

function normalizeCounter(value: unknown): bigint {
  let counter: bigint;
  if (typeof value === "bigint") {
    counter = value;
  } else if (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0
  ) {
    counter = BigInt(value);
  } else {
    return fail("record counter must be a non-negative safe integer or bigint");
  }

  if (counter < 0n || counter > MJKB_V4_MAX_RECORD_COUNTER) {
    fail("record counter exceeds the MJKB V4 maximum");
  }
  return counter;
}

function validateCiphertextLength(
  type: MjkbV4RecordType,
  ciphertextLength: number,
): void {
  const maximum =
    type === "data"
      ? MJKB_V4_MAX_DATA_CIPHERTEXT_BYTES
      : MJKB_V4_MAX_MANIFEST_CIPHERTEXT_BYTES;

  if (
    !Number.isSafeInteger(ciphertextLength) ||
    ciphertextLength < MJKB_V4_MIN_CIPHERTEXT_BYTES ||
    ciphertextLength > maximum
  ) {
    fail(
      type +
        " ciphertext length must be between " +
        MJKB_V4_MIN_CIPHERTEXT_BYTES +
        " and " +
        maximum +
        " bytes",
    );
  }
}

function validateRecordHeader(
  type: unknown,
  counter: unknown,
  ciphertextLength: unknown,
): MjkbV4RecordHeader {
  if (type !== "data" && type !== "manifest") {
    fail("record type is unknown");
  }
  if (typeof ciphertextLength !== "number") {
    fail("ciphertext length must be an integer");
  }

  const normalizedCounter = normalizeCounter(counter);
  if (type === "data" && normalizedCounter >= MJKB_V4_MAX_RECORD_COUNTER) {
    fail("data record counter must be below the reserved final-manifest counter");
  }
  validateCiphertextLength(type, ciphertextLength);

  return Object.freeze({
    type,
    counter: normalizedCounter,
    ciphertextLength,
  });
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

function writeU64BigEndian(output: Uint8Array, offset: number, value: bigint): void {
  let remaining = value;
  for (let index = 7; index >= 0; index -= 1) {
    output[offset + index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
}

function readU64BigEndian(bytes: Uint8Array, offset: number): bigint {
  let value = 0n;
  for (let index = 0; index < 8; index += 1) {
    value = (value << 8n) | BigInt(bytes[offset + index]!);
  }
  return value;
}

/** Encode a record's 13-byte type/counter/ciphertext-length header. */
export function encodeMjkbV4RecordHeader(
  type: MjkbV4RecordType,
  counter: number | bigint,
  ciphertextLength: number,
): Uint8Array {
  const record = validateRecordHeader(type, counter, ciphertextLength);
  const output = new Uint8Array(MJKB_V4_RECORD_HEADER_BYTES);
  output[0] =
    record.type === "data"
      ? MJKB_V4_DATA_RECORD_TYPE
      : MJKB_V4_MANIFEST_RECORD_TYPE;
  writeU64BigEndian(output, 1, record.counter);
  writeU32BigEndian(output, 9, record.ciphertextLength);
  return output;
}

/** Parse exactly one 13-byte record header and enforce its type-specific bounds. */
export function parseMjkbV4RecordHeader(bytes: Uint8Array): MjkbV4RecordHeader {
  if (!(bytes instanceof Uint8Array)) {
    fail("record header must be a Uint8Array");
  }
  if (bytes.byteLength !== MJKB_V4_RECORD_HEADER_BYTES) {
    fail("record header must be exactly " + MJKB_V4_RECORD_HEADER_BYTES + " bytes");
  }

  let type: MjkbV4RecordType;
  if (bytes[0] === MJKB_V4_DATA_RECORD_TYPE) {
    type = "data";
  } else if (bytes[0] === MJKB_V4_MANIFEST_RECORD_TYPE) {
    type = "manifest";
  } else {
    fail("record type 0x" + bytes[0]!.toString(16).padStart(2, "0") + " is unknown");
  }

  const counter = readU64BigEndian(bytes, 1);
  const ciphertextLength = readU32BigEndian(bytes, 9);
  return validateRecordHeader(type, counter, ciphertextLength);
}

/**
 * Encode one complete record. No encryption is performed here: ciphertextAndTag
 * must already be the output of the selected authenticated-encryption handler.
 */
export function encodeMjkbV4Record(
  type: MjkbV4RecordType,
  counter: number | bigint,
  ciphertextAndTag: Uint8Array,
): Uint8Array {
  if (!(ciphertextAndTag instanceof Uint8Array)) {
    fail("record ciphertext must be a Uint8Array");
  }
  const header = encodeMjkbV4RecordHeader(
    type,
    counter,
    ciphertextAndTag.byteLength,
  );
  const record = new Uint8Array(header.byteLength + ciphertextAndTag.byteLength);
  record.set(header, 0);
  record.set(ciphertextAndTag, header.byteLength);
  return record;
}

/**
 * Decode exactly one complete record. Truncation and any bytes after the
 * declared ciphertext are rejected; callers can therefore detect a trailing
 * byte by attempting to decode the next record at EOF.
 */
export function decodeMjkbV4Record(bytes: Uint8Array): MjkbV4Record {
  if (!(bytes instanceof Uint8Array)) {
    fail("record must be a Uint8Array");
  }
  if (bytes.byteLength < MJKB_V4_RECORD_HEADER_BYTES) {
    fail("truncated record header");
  }

  const header = parseMjkbV4RecordHeader(
    bytes.subarray(0, MJKB_V4_RECORD_HEADER_BYTES),
  );
  const expectedLength =
    MJKB_V4_RECORD_HEADER_BYTES + header.ciphertextLength;

  if (bytes.byteLength < expectedLength) {
    fail("truncated record ciphertext");
  }
  if (bytes.byteLength > expectedLength) {
    fail("record contains trailing bytes after its ciphertext");
  }

  return Object.freeze({
    ...header,
    ciphertext: bytes.slice(MJKB_V4_RECORD_HEADER_BYTES),
  });
}

/**
 * Stateful structural guard for a sequence of parsed record headers.
 *
 * It enforces consecutive data counters, chunk-size rules for non-final
 * chunks, exactly one manifest after all data records, and the manifest
 * counter equal to the data chunk count. The caller must invoke finish() only
 * after reaching transport EOF. This class does not authenticate ciphertext
 * or validate decrypted manifest contents.
 */
export class MjkbV4RecordSequenceValidator {
  private dataChunkCount = 0n;
  private previousDataPlaintextLength: number | undefined;
  private manifestSeen = false;
  private finished = false;

  accept(header: MjkbV4RecordHeader): void {
    if (this.finished) {
      fail("record sequence has already been finalized");
    }
    if (this.manifestSeen) {
      fail("the manifest must be the final record");
    }

    const record = validateRecordHeader(
      header?.type,
      header?.counter,
      header?.ciphertextLength,
    );

    if (
      record.type === "data" &&
      this.previousDataPlaintextLength !== undefined &&
      this.previousDataPlaintextLength !== MJKB_V4_CHUNK_SIZE_BYTES
    ) {
      fail("every non-final data chunk must decrypt to exactly 1 MiB");
    }

    if (record.type === "data") {
      if (this.dataChunkCount >= MJKB_V4_MAX_RECORD_COUNTER) {
        fail("data chunk count exceeds the MJKB V4 maximum");
      }
      if (record.counter !== this.dataChunkCount) {
        fail(
          "data record counter must be consecutive; expected " +
            this.dataChunkCount +
            " but received " +
            record.counter,
        );
      }

      this.dataChunkCount += 1n;
      this.previousDataPlaintextLength =
        record.ciphertextLength - MJKB_V4_GCM_TAG_BYTES;
      return;
    }

    if (record.counter !== this.dataChunkCount) {
      fail(
        "manifest counter must equal the data chunk count " +
          this.dataChunkCount,
      );
    }
    this.manifestSeen = true;
  }

  /** Call only after the byte stream reaches EOF. */
  finish(): MjkbV4RecordSequenceSummary {
    if (this.finished) {
      fail("record sequence has already been finalized");
    }
    if (!this.manifestSeen) {
      fail("EOF reached before the mandatory final manifest");
    }
    this.finished = true;

    return Object.freeze({
      dataChunkCount: this.dataChunkCount,
      manifestCounter: this.dataChunkCount,
    });
  }
}
