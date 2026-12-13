import { MajikFileError } from "../error.js";

export const DEFAULT_CBOR_MAX_BYTES = 4_194_304;
export const DEFAULT_CBOR_MAX_DEPTH = 4;
export const DEFAULT_CBOR_MAX_ITEMS = 4_096;
const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

export type CborInteger = number | bigint;
export type DeterministicCborValue =
  | null
  | boolean
  | string
  | Uint8Array
  | CborInteger
  | readonly DeterministicCborValue[]
  | ReadonlyMap<CborInteger, DeterministicCborValue>;

export interface DeterministicCborLimits {
  readonly maxBytes?: number;
  readonly maxDepth?: number;
  readonly maxItems?: number;
}

interface ResolvedLimits {
  readonly maxBytes: number;
  readonly maxDepth: number;
  readonly maxItems: number;
}

function resolveLimits(limits: DeterministicCborLimits = {}): ResolvedLimits {
  const resolved = {
    maxBytes: limits.maxBytes ?? DEFAULT_CBOR_MAX_BYTES,
    maxDepth: limits.maxDepth ?? DEFAULT_CBOR_MAX_DEPTH,
    maxItems: limits.maxItems ?? DEFAULT_CBOR_MAX_ITEMS,
  };
  for (const [name, value] of Object.entries(resolved)) {
    if (!Number.isSafeInteger(value) || value <= 0) {
      throw MajikFileError.invalidInput("CBOR " + name + " must be a positive safe integer");
    }
  }
  return resolved;
}

function asUnsignedBigInt(value: CborInteger, label: string): bigint {
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new Error(label + " must be a non-negative safe integer or bigint");
    }
    return BigInt(value);
  }
  if (typeof value !== "bigint" || value < 0n || value > MAX_UINT64) {
    throw new Error(label + " must be between 0 and 2^64-1");
  }
  return value;
}

function toLength(value: bigint, label: string): number {
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error(label + " exceeds the safe allocation range");
  }
  return Number(value);
}

function assertWellFormedUtf16(value: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new Error("Text contains an unpaired high surrogate");
      }
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw new Error("Text contains an unpaired low surrogate");
    }
  }
}

function headBytes(major: number, argument: bigint): Uint8Array {
  if (argument < 0n || argument > MAX_UINT64) {
    throw new Error("CBOR argument is outside the unsigned 64-bit range");
  }
  if (argument < 24n) {
    return Uint8Array.of((major << 5) | Number(argument));
  }
  if (argument <= 0xffn) {
    return Uint8Array.of((major << 5) | 24, Number(argument));
  }
  if (argument <= 0xffffn) {
    return Uint8Array.of(
      (major << 5) | 25,
      Number((argument >> 8n) & 0xffn),
      Number(argument & 0xffn),
    );
  }
  if (argument <= 0xffff_ffffn) {
    return Uint8Array.of(
      (major << 5) | 26,
      Number((argument >> 24n) & 0xffn),
      Number((argument >> 16n) & 0xffn),
      Number((argument >> 8n) & 0xffn),
      Number(argument & 0xffn),
    );
  }
  const bytes = new Uint8Array(9);
  bytes[0] = (major << 5) | 27;
  let remaining = argument;
  for (let index = 8; index >= 1; index -= 1) {
    bytes[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return bytes;
}

class CborEncoder {
  private readonly chunks: Uint8Array[] = [];
  private totalBytes = 0;
  private items = 0;
  private readonly limits: ResolvedLimits;
  private readonly utf8 = new TextEncoder();

  constructor(limits: ResolvedLimits) {
    this.limits = limits;
  }

  encode(value: DeterministicCborValue): Uint8Array {
    this.writeValue(value, 0);
    const output = new Uint8Array(this.totalBytes);
    let offset = 0;
    for (const chunk of this.chunks) {
      output.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return output;
  }

  private write(bytes: Uint8Array): void {
    this.totalBytes += bytes.byteLength;
    if (this.totalBytes > this.limits.maxBytes) {
      throw new Error("CBOR payload exceeds the configured byte limit");
    }
    this.chunks.push(bytes);
  }

  private countItem(): void {
    this.items += 1;
    if (this.items > this.limits.maxItems) {
      throw new Error("CBOR item count exceeds the configured limit");
    }
  }

  private writeValue(value: DeterministicCborValue, depth: number): void {
    this.countItem();
    if (depth > this.limits.maxDepth) {
      throw new Error("CBOR nesting depth exceeds the configured limit");
    }

    if (value === null) {
      this.write(Uint8Array.of(0xf6));
      return;
    }
    if (value === false) {
      this.write(Uint8Array.of(0xf4));
      return;
    }
    if (value === true) {
      this.write(Uint8Array.of(0xf5));
      return;
    }
    if (typeof value === "number" || typeof value === "bigint") {
      this.write(headBytes(0, asUnsignedBigInt(value, "CBOR integer")));
      return;
    }
    if (typeof value === "string") {
      assertWellFormedUtf16(value);
      const bytes = this.utf8.encode(value);
      this.write(headBytes(3, BigInt(bytes.byteLength)));
      this.write(bytes);
      return;
    }
    if (value instanceof Uint8Array) {
      this.write(headBytes(2, BigInt(value.byteLength)));
      this.write(value);
      return;
    }
    if (Array.isArray(value)) {
      this.write(headBytes(4, BigInt(value.length)));
      for (const child of value) {
        this.writeValue(child, depth + 1);
      }
      return;
    }
    if (value instanceof Map) {
      const entries = Array.from(value.entries());
      const normalized = entries.map(([key, child]) => ({
        key: asUnsignedBigInt(key, "CBOR map key"),
        child,
      }));
      normalized.sort((left, right) =>
        left.key < right.key ? -1 : left.key > right.key ? 1 : 0,
      );
      for (let index = 1; index < normalized.length; index += 1) {
        if (normalized[index - 1]!.key === normalized[index]!.key) {
          throw new Error("CBOR map contains duplicate keys");
        }
      }
      this.write(headBytes(5, BigInt(normalized.length)));
      for (const entry of normalized) {
        this.countItem();
        this.write(headBytes(0, entry.key));
        this.writeValue(entry.child, depth + 1);
      }
      return;
    }
    throw new Error("Unsupported CBOR value type");
  }
}

class CborDecoder {
  private offset = 0;
  private items = 0;
  private readonly limits: ResolvedLimits;
  private readonly utf8 = new TextDecoder("utf-8", {
    fatal: true,
    ignoreBOM: true,
  });

  constructor(
    private readonly bytes: Uint8Array,
    limits: ResolvedLimits,
  ) {
    this.limits = limits;
  }

  decode(): DeterministicCborValue {
    if (this.bytes.byteLength === 0) {
      throw new Error("CBOR payload is empty");
    }
    if (this.bytes.byteLength > this.limits.maxBytes) {
      throw new Error("CBOR payload exceeds the configured byte limit");
    }
    const value = this.readValue(0);
    if (this.offset !== this.bytes.byteLength) {
      throw new Error("Trailing bytes follow the CBOR item");
    }
    return value;
  }

  private countItem(): void {
    this.items += 1;
    if (this.items > this.limits.maxItems) {
      throw new Error("CBOR item count exceeds the configured limit");
    }
  }

  private readByte(): number {
    if (this.offset >= this.bytes.byteLength) {
      throw new Error("Unexpected end of CBOR payload");
    }
    const value = this.bytes[this.offset]!;
    this.offset += 1;
    return value;
  }

  private readBytes(length: number): Uint8Array {
    if (length > this.bytes.byteLength - this.offset) {
      throw new Error("CBOR byte or text string is truncated");
    }
    const result = this.bytes.slice(this.offset, this.offset + length);
    this.offset += length;
    return result;
  }

  private readArgument(additional: number): bigint {
    if (additional < 24) {
      return BigInt(additional);
    }
    let byteLength: number;
    let minimum: bigint;
    switch (additional) {
      case 24:
        byteLength = 1;
        minimum = 24n;
        break;
      case 25:
        byteLength = 2;
        minimum = 0x100n;
        break;
      case 26:
        byteLength = 4;
        minimum = 0x1_0000n;
        break;
      case 27:
        byteLength = 8;
        minimum = 0x1_0000_0000n;
        break;
      default:
        throw new Error("Indefinite-length or reserved CBOR additional information is forbidden");
    }
    if (byteLength > this.bytes.byteLength - this.offset) {
      throw new Error("Truncated CBOR argument");
    }
    let value = 0n;
    for (let index = 0; index < byteLength; index += 1) {
      value = (value << 8n) | BigInt(this.readByte());
    }
    if (value < minimum) {
      throw new Error("CBOR integer or length is not encoded in its shortest form");
    }
    return value;
  }

  private readValue(depth: number): DeterministicCborValue {
    this.countItem();
    if (depth > this.limits.maxDepth) {
      throw new Error("CBOR nesting depth exceeds the configured limit");
    }

    const initial = this.readByte();
    const major = initial >> 5;
    const additional = initial & 0x1f;

    if (major === 7) {
      if (additional === 20) return false;
      if (additional === 21) return true;
      if (additional === 22) return null;
      throw new Error("CBOR floats and unsupported simple values are forbidden");
    }
    if (major === 1 || major === 6) {
      throw new Error("Negative integers and CBOR tags are forbidden");
    }

    const argument = this.readArgument(additional);
    if (major === 0) {
      return argument <= MAX_SAFE_BIGINT ? Number(argument) : argument;
    }
    if (major === 2 || major === 3) {
      const length = toLength(argument, "CBOR string length");
      if (length > this.limits.maxBytes) {
        throw new Error("CBOR string exceeds the configured byte limit");
      }
      const bytes = this.readBytes(length);
      if (major === 2) {
        return bytes;
      }
      try {
        return this.utf8.decode(bytes);
      } catch {
        throw new Error("CBOR text string is not valid UTF-8");
      }
    }
    if (major === 4) {
      const length = toLength(argument, "CBOR array length");
      if (length > this.limits.maxItems - this.items) {
        throw new Error("CBOR array exceeds the remaining item budget");
      }
      const values: DeterministicCborValue[] = [];
      for (let index = 0; index < length; index += 1) {
        values.push(this.readValue(depth + 1));
      }
      return values;
    }
    if (major === 5) {
      const length = toLength(argument, "CBOR map length");
      if (length > Math.floor((this.limits.maxItems - this.items) / 2)) {
        throw new Error("CBOR map exceeds the remaining item budget");
      }
      const result = new Map<CborInteger, DeterministicCborValue>();
      let previousKey: bigint | undefined;
      for (let index = 0; index < length; index += 1) {
        const key = this.readValue(depth + 1);
        if (typeof key !== "number" && typeof key !== "bigint") {
          throw new Error("CBOR map keys must be unsigned integers");
        }
        const numericKey = BigInt(key);
        if (previousKey !== undefined && numericKey <= previousKey) {
          throw new Error("CBOR map keys must be unique and in ascending numeric order");
        }
        previousKey = numericKey;
        const value = this.readValue(depth + 1);
        result.set(key, value);
      }
      return result;
    }
    throw new Error("Unsupported CBOR major type");
  }
}

/**
 * Encode the restricted MJKB deterministic-CBOR value model.
 * Maps are integer-keyed and encoded in ascending numeric-key order.
 */
export function encodeDeterministicCbor(
  value: DeterministicCborValue,
  limits?: DeterministicCborLimits,
): Uint8Array {
  try {
    return new CborEncoder(resolveLimits(limits)).encode(value);
  } catch (error) {
    if (error instanceof MajikFileError) throw error;
    throw MajikFileError.invalidInput(
      "Invalid deterministic CBOR value: " +
        (error instanceof Error ? error.message : String(error)),
    );
  }
}

/**
 * Decode exactly one restricted deterministic-CBOR item.
 * Non-shortest encodings, unordered/duplicate map keys, invalid UTF-8,
 * indefinite lengths, unsupported types, and trailing bytes are rejected.
 */
export function decodeDeterministicCbor(
  bytes: Uint8Array,
  limits?: DeterministicCborLimits,
): DeterministicCborValue {
  try {
    if (!(bytes instanceof Uint8Array)) {
      throw new Error("CBOR input must be a Uint8Array");
    }
    return new CborDecoder(bytes, resolveLimits(limits)).decode();
  } catch (error) {
    if (error instanceof MajikFileError) throw error;
    throw MajikFileError.formatError(
      "Invalid deterministic CBOR payload: " +
        (error instanceof Error ? error.message : String(error)),
    );
  }
}
