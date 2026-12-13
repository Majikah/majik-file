import { MajikFileError } from "../../core/error.js";

const ZSTD_MAGIC = Uint8Array.of(0x28, 0xb5, 0x2f, 0xfd);
const SKIPPABLE_MAGIC_MASK = 0xfffffff0;
const SKIPPABLE_MAGIC = 0x184d2a50;
const MAX_BLOCK_BYTES = 128 * 1024;
const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;

type FramePhase =
  | "header-prefix"
  | "header-rest"
  | "block-header"
  | "block-body"
  | "checksum"
  | "done";

function fail(message: string): never {
  throw MajikFileError.formatError(
    "Invalid MJKB V4 Zstandard frame: " + message,
  );
}

function concat(left: Uint8Array, right: Uint8Array): Uint8Array {
  const output = new Uint8Array(left.byteLength + right.byteLength);
  output.set(left, 0);
  output.set(right, left.byteLength);
  return output;
}

function readLittleEndian(bytes: Uint8Array, offset: number, length: number): bigint {
  let value = 0n;
  for (let index = length - 1; index >= 0; index -= 1) {
    value = (value << 8n) | BigInt(bytes[offset + index]!);
  }
  return value;
}

/**
 * Incremental structural validator for exactly one standard Zstandard frame.
 *
 * It rejects skippable/dictionary frames, non-zero reserved descriptor bits,
 * windows above the caller's configured ceiling, malformed block types/sizes,
 * concatenated frames, and trailing bytes. It does not decompress or validate
 * the optional XXH64 content checksum; the streaming decoder does that.
 */
export class MjkbV4ZstdFrameTracker {
  private phase: FramePhase = "header-prefix";
  private pending: Uint8Array<ArrayBufferLike> = new Uint8Array(0);
  private headerRestLength = 0;
  private bodyRemaining = 0;
  private lastBlock = false;
  private hasChecksum = false;
  private readonly maximumWindowBytes: bigint;

  constructor(maximumWindowBytes: number | bigint) {
    if (
      typeof maximumWindowBytes === "number" &&
      (!Number.isSafeInteger(maximumWindowBytes) || maximumWindowBytes <= 0)
    ) {
      throw MajikFileError.invalidInput(
        "maxZstdWindowBytes must be a positive safe integer or bigint",
      );
    }
    const maximum = typeof maximumWindowBytes === "bigint"
      ? maximumWindowBytes
      : BigInt(maximumWindowBytes);
    if (maximum <= 0n || maximum > MAX_UINT64) {
      throw MajikFileError.invalidInput(
        "maxZstdWindowBytes must be between 1 and 2^64-1",
      );
    }
    this.maximumWindowBytes = maximum;
  }

  push(input: Uint8Array): void {
    if (!(input instanceof Uint8Array)) {
      throw MajikFileError.invalidInput("Zstandard frame bytes must be a Uint8Array");
    }

    let offset = 0;
    while (offset < input.byteLength) {
      if (this.phase === "done") {
        fail("second frame or trailing bytes after the first frame");
      }

      if (this.phase === "block-body") {
        const count = Math.min(
          this.bodyRemaining,
          input.byteLength - offset,
        );
        this.bodyRemaining -= count;
        offset += count;
        if (this.bodyRemaining === 0) this.finishBlock();
        continue;
      }

      const targetLength = this.phase === "header-prefix"
        ? 5
        : this.phase === "header-rest"
          ? this.headerRestLength
          : this.phase === "block-header"
            ? 3
            : 4;
      const count = Math.min(
        targetLength - this.pending.byteLength,
        input.byteLength - offset,
      );
      this.pending = concat(
        this.pending,
        input.subarray(offset, offset + count),
      );
      offset += count;

      if (this.pending.byteLength < targetLength) return;

      if (this.phase === "header-prefix") {
        this.parseHeaderPrefix();
      } else if (this.phase === "header-rest") {
        this.parseHeaderRest();
      } else if (this.phase === "block-header") {
        this.parseBlockHeader();
      } else if (this.phase === "checksum") {
        this.pending = new Uint8Array(0);
        this.phase = "done";
      }
    }
  }

  /** Require the complete frame, including its optional checksum trailer. */
  assertComplete(): void {
    if (this.phase !== "done") {
      fail("authenticated transformed stream ended before the final frame byte");
    }
  }

  private parseHeaderPrefix(): void {
    for (let index = 0; index < ZSTD_MAGIC.byteLength; index += 1) {
      if (this.pending[index] !== ZSTD_MAGIC[index]) {
        const magic = (
          this.pending[0]! |
          (this.pending[1]! << 8) |
          (this.pending[2]! << 16) |
          (this.pending[3]! << 24)
        ) >>> 0;
        if ((magic & SKIPPABLE_MAGIC_MASK) === SKIPPABLE_MAGIC) {
          fail("skippable frames are not permitted");
        }
        fail("invalid Zstandard frame magic");
      }
    }

    const descriptor = this.pending[4]!;
    if ((descriptor & 0x18) !== 0) {
      fail("reserved or unused frame-header descriptor bits are non-zero");
    }

    const frameContentSizeFlag = descriptor >> 6;
    const singleSegment = ((descriptor >> 5) & 1) === 1;
    const dictionaryIdFlag = descriptor & 0x03;
    const dictionaryIdLength = [0, 1, 2, 4][dictionaryIdFlag]!;
    const contentSizeLength = frameContentSizeFlag === 0
      ? (singleSegment ? 1 : 0)
      : frameContentSizeFlag === 1
        ? 2
        : frameContentSizeFlag === 2
          ? 4
          : 8;

    this.singleSegment = singleSegment;
    this.dictionaryIdLength = dictionaryIdLength;
    this.contentSizeLength = contentSizeLength;

    if (dictionaryIdLength !== 0) {
      fail("dictionary-coded frames are not permitted");
    }

    const windowDescriptorLength = singleSegment ? 0 : 1;
    this.headerRestLength =
      windowDescriptorLength + dictionaryIdLength + contentSizeLength;
    this.hasChecksum = ((descriptor >> 2) & 1) === 1;
    this.pending = new Uint8Array(0);

    if (this.headerRestLength === 0) {
      fail("frame header does not declare a bounded window");
    }
    this.phase = "header-rest";
  }

  private parseHeaderRest(): void {
    const descriptor = this.pending.length > 0
      ? this.pending
      : new Uint8Array(0);
    // The descriptor byte is stored separately from the remaining header.
    // Recover its single-segment flag from the frame prefix saved below.
    const singleSegment = this.singleSegment;
    let cursor = 0;
    let windowBytes: bigint;

    if (singleSegment) {
      const storedContentSize = readLittleEndian(
        descriptor,
        cursor,
        this.contentSizeLength,
      );
      // Zstandard's two-byte Frame_Content_Size representation stores
      // contentSize - 256 rather than the literal content size.
      windowBytes = this.contentSizeLength === 2
        ? storedContentSize + 256n
        : storedContentSize;
    } else {
      const windowDescriptor = descriptor[cursor++]!;
      const windowLog = 10 + (windowDescriptor >> 3);
      const windowBase = 1n << BigInt(windowLog);
      const windowAdd = (windowBase >> 3n) * BigInt(windowDescriptor & 0x07);
      windowBytes = windowBase + windowAdd;
      cursor += this.dictionaryIdLength;
      if (this.contentSizeLength > 0) {
        // A non-single-segment content-size field follows the window and
        // dictionary ID. It is informational; windowDescriptor is authoritative.
        cursor += this.contentSizeLength;
      }
    }

    if (windowBytes > this.maximumWindowBytes) {
      fail(
        "frame window " + windowBytes +
        " bytes exceeds maxZstdWindowBytes " + this.maximumWindowBytes,
      );
    }

    this.pending = new Uint8Array(0);
    this.phase = "block-header";
  }

  private singleSegment = false;
  private dictionaryIdLength = 0;
  private contentSizeLength = 0;

  private finishBlock(): void {
    if (!this.lastBlock) {
      this.phase = "block-header";
    } else if (this.hasChecksum) {
      this.phase = "checksum";
    } else {
      this.phase = "done";
    }
  }

  private parseBlockHeader(): void {
    const header =
      this.pending[0]! |
      (this.pending[1]! << 8) |
      (this.pending[2]! << 16);
    this.lastBlock = (header & 1) === 1;
    const blockType = (header >> 1) & 0x03;
    const blockSize = header >> 3;

    if (blockType === 3) {
      fail("reserved Zstandard block type");
    }
    if (blockSize > MAX_BLOCK_BYTES) {
      fail("Zstandard block exceeds the 128 KiB protocol block limit");
    }

    this.bodyRemaining = blockType === 1 ? 1 : blockSize;
    this.pending = new Uint8Array(0);
    if (this.bodyRemaining === 0) this.finishBlock();
    else this.phase = "block-body";
  }
}
