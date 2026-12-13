import { describe, expect, it } from "vitest";
import {
  MJKB_V4_CHUNK_SIZE_BYTES,
  MJKB_V4_SUITE_ID,
  type MjkbV4Payload,
} from "../src/core/cbor/index.js";
import { MajikFileError } from "../src/core/error.js";
import {
  decodeMjkbV4Manifest,
  encodeMjkbV4Manifest,
} from "../src/protocol/v4/manifest.js";
import {
  encryptMjkbV4ContainerStream,
  decryptMjkbV4ContainerStream,
  type MjkbV4DecryptOptions,
  type MjkbV4StagingSink,
  type MjkbV4StreamOptions,
} from "../src/protocol/v4/stream.js";
import { createCompressStream } from "@structured-world/structured-zstd";
import { MjkbV4ZstdFrameTracker } from "../src/protocol/v4/zstd-frame-tracker.js";
import { encodeMjkbV4Metadata } from "../src/protocol/v4/header.js";

const CONTENT_KEY = Uint8Array.from(
  { length: 32 },
  (_, index) => 0x80 + index,
);

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((sum, part) => sum + part.byteLength, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.byteLength;
  }
  return result;
}

function validPayload(originalSize: bigint, compressionApplied = false): MjkbV4Payload {
  return {
    schemaVersion: 1,
    containerId: new Uint8Array(16).fill(0x11),
    mode: "shared",
    suiteId: MJKB_V4_SUITE_ID,
    file: {
      name: "sample.bin",
      mimeType: "application/octet-stream",
      originalSize,
    },
    recipients: [
      {
        identityFingerprint: "account:alice",
        identityPublicKey: "did:majik:alice",
        kemKeyId: "pq:ml-kem-768",
        kemKeyFingerprint: new Uint8Array(32).fill(0x22),
        encapsulation: new Uint8Array(1088).fill(0x33),
        wrapping: {
          algorithm: "aead:aes-256-gcm",
          nonce: new Uint8Array(12).fill(0x44),
          ciphertext: new Uint8Array(48).fill(0x55),
        },
      },
    ],
    stream: {
      compressionApplied,
      chunkSize: MJKB_V4_CHUNK_SIZE_BYTES,
    },
  };
}

function metadataFor(size: number, compressionApplied = false) {
  return encodeMjkbV4Metadata(
    Uint8Array.from({ length: 12 }, (_, index) => 0x60 + index),
    validPayload(BigInt(size), compressionApplied),
  );
}

async function* byteSource(bytes: Uint8Array, stride = 17): AsyncGenerator<Uint8Array> {
  for (let offset = 0; offset < bytes.byteLength; offset += stride) {
    yield bytes.subarray(offset, Math.min(offset + stride, bytes.byteLength));
  }
}

async function encrypt(
  bytes: Uint8Array,
  compressionApplied = false,
  options: Partial<Omit<MjkbV4StreamOptions, "contentKey">> = {},
  sourceStride = 23,
): Promise<Uint8Array> {
  const output: Uint8Array[] = [];
  const destination = new WritableStream<Uint8Array>({
    write(chunk) {
      output.push(chunk.slice());
    },
  });
  await encryptMjkbV4ContainerStream(
    byteSource(bytes, sourceStride),
    destination,
    metadataFor(bytes.byteLength, compressionApplied),
    { contentKey: CONTENT_KEY, ...options },
  );
  return concat(output);
}

function createStaging() {
  const chunks: Uint8Array[] = [];
  let committed = false;
  let aborted = false;
  let abortReason: unknown;
  const sink: MjkbV4StagingSink = {
    write(bytes) {
      chunks.push(bytes.slice());
    },
    commit() {
      committed = true;
    },
    abort(reason) {
      aborted = true;
      abortReason = reason;
      chunks.length = 0;
    },
  };
  return {
    sink,
    get bytes() {
      return concat(chunks);
    },
    get committed() {
      return committed;
    },
    get aborted() {
      return aborted;
    },
    get abortReason() {
      return abortReason;
    },
  };
}

async function decrypt(
  bytes: Uint8Array,
  key = CONTENT_KEY,
  options: Partial<Omit<MjkbV4DecryptOptions, "contentKey">> = {},
) {
  const staging = createStaging();
  const result = await decryptMjkbV4ContainerStream(
    byteSource(bytes, 11),
    staging.sink,
    { contentKey: key, ...options },
  );
  return { result, staging };
}

describe("MJKB V4 encrypted manifest", () => {
  it("matches the deterministic-CBOR schema-1 vector", () => {
    const digest = Uint8Array.from(
      { length: 32 },
      (_, index) => index + 1,
    );
    const encoded = encodeMjkbV4Manifest({
      schemaVersion: 1,
      dataChunkCount: 2n,
      originalSize: 3n,
      transformedStreamSize: 4n,
      contentDigest: digest,
    });
    expect(hex(encoded)).toBe(
      "a50001010202030304045820" +
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
    );
    expect(decodeMjkbV4Manifest(encoded)).toEqual({
      schemaVersion: 1,
      dataChunkCount: 2n,
      originalSize: 3n,
      transformedStreamSize: 4n,
      contentDigest: digest,
    });
  });

  it("rejects manifest chunk counts outside the V4 counter schedule", () => {
    expect(() => encodeMjkbV4Manifest({
      schemaVersion: 1,
      dataChunkCount: 0x1_0000_0000n,
      originalSize: 0n,
      transformedStreamSize: 0n,
      contentDigest: new Uint8Array(32),
    })).toThrow(/protocol maximum/);
  });

  it.each([
    ["empty file", new Uint8Array(0)],
    ["short file", Uint8Array.from([0, 1, 2, 3, 4, 5, 6])],
    [
      "partial final chunk",
      Uint8Array.from(
        { length: MJKB_V4_CHUNK_SIZE_BYTES + 19 },
        (_, index) => index & 0xff,
      ),
    ],
  ])("round-trips an uncompressed %s through authenticated records", async (_label, input) => {
    const container = await encrypt(input);
    const { result, staging } = await decrypt(container);

    expect(staging.committed).toBe(true);
    expect(staging.aborted).toBe(false);
    expect(staging.bytes).toEqual(input);
    expect(result.originalBytes).toBe(BigInt(input.byteLength));
    expect(result.transformedStreamBytes).toBe(BigInt(input.byteLength));
    expect(result.dataChunkCount).toBe(
      input.byteLength === 0
        ? 0n
        : BigInt(Math.ceil(input.byteLength / MJKB_V4_CHUNK_SIZE_BYTES)),
    );
    expect(result.contentDigest.byteLength).toBe(32);
  });

  it("uses a full chunk for every non-final data record", async () => {
    const input = new Uint8Array(MJKB_V4_CHUNK_SIZE_BYTES * 2 + 1).fill(0x7a);
    const container = await encrypt(input);
    const view = new DataView(
      container.buffer,
      container.byteOffset,
      container.byteLength,
    );
    const payloadLength = view.getUint32(17, false);
    let offset = 21 + payloadLength;
    const firstCiphertextLength = view.getUint32(offset + 9, false);
    expect(firstCiphertextLength).toBe(MJKB_V4_CHUNK_SIZE_BYTES + 16);
    offset += 13 + firstCiphertextLength;
    const secondCiphertextLength = view.getUint32(offset + 9, false);
    expect(secondCiphertextLength).toBe(MJKB_V4_CHUNK_SIZE_BYTES + 16);
  });

  it.each([
    ["empty", new Uint8Array(0)],
    ["highly compressible", new Uint8Array(96 * 1024).fill(0x42)],
    [
      "multi-chunk",
      Uint8Array.from(
        { length: MJKB_V4_CHUNK_SIZE_BYTES + 19 },
        (_, index) => (index * 31 + (index >>> 7)) & 0xff,
      ),
    ],
  ])("round-trips a compressed %s through exactly one authenticated Zstandard frame", async (_label, input) => {
    const container = await encrypt(input, true);
    const { result, staging } = await decrypt(container);

    expect(staging.committed).toBe(true);
    expect(staging.aborted).toBe(false);
    expect(staging.bytes).toEqual(input);
    expect(result.originalBytes).toBe(BigInt(input.byteLength));
    expect(result.transformedStreamBytes).toBeGreaterThan(0n);
    expect(result.dataChunkCount).toBeGreaterThan(0n);
  });

  it("streams a compressed source across multiple encrypted records", async () => {
    let state = 0x12345678;
    const input = new Uint8Array(MJKB_V4_CHUNK_SIZE_BYTES + 32 * 1024);
    for (let index = 0; index < input.byteLength; index += 1) {
      state ^= state << 13;
      state ^= state >>> 17;
      state ^= state << 5;
      input[index] = state & 0xff;
    }

    const container = await encrypt(input, true, {}, 64 * 1024);
    const { result, staging } = await decrypt(container);
    expect(staging.bytes).toEqual(input);
    expect(staging.committed).toBe(true);
    expect(result.dataChunkCount).toBeGreaterThan(1n);
    expect(result.originalBytes).toBe(BigInt(input.byteLength));
  });

  it("rejects an encoded Zstandard frame above the configured window limit", async () => {
    const input = new Uint8Array(256 * 1024).fill(0x5a);
    const container = await encrypt(input, true);
    const staging = createStaging();

    await expect(
      decryptMjkbV4ContainerStream(
        byteSource(container),
        staging.sink,
        { contentKey: CONTENT_KEY, maxZstdWindowBytes: 1024 },
      ),
    ).rejects.toThrow(/window.*maxZstdWindowBytes/i);
    expect(staging.committed).toBe(false);
    expect(staging.aborted).toBe(true);
  });

  it("rejects input that does not match the public metadata size", async () => {
    const output: Uint8Array[] = [];
    const destination = new WritableStream<Uint8Array>({
      write(chunk) {
        output.push(chunk.slice());
      },
    });
    await expect(
      encryptMjkbV4ContainerStream(
        new Uint8Array([1, 2]),
        destination,
        metadataFor(1),
        { contentKey: CONTENT_KEY },
      ),
    ).rejects.toThrow(MajikFileError);
  });
});

describe("MJKB V4 authenticated stream decryption", () => {
  it("does not commit staged plaintext when a data record is tampered", async () => {
    const container = await encrypt(Uint8Array.from([1, 2, 3, 4]));
    const payloadLength = new DataView(
      container.buffer,
      container.byteOffset,
      container.byteLength,
    ).getUint32(17, false);
    const dataCiphertextOffset = 21 + payloadLength + 13;
    container[dataCiphertextOffset] ^= 0x01;

    const staging = createStaging();
    await expect(
      decryptMjkbV4ContainerStream(
        byteSource(container),
        staging.sink,
        { contentKey: CONTENT_KEY },
      ),
    ).rejects.toThrow(MajikFileError);
    expect(staging.committed).toBe(false);
    expect(staging.aborted).toBe(true);
    expect(staging.bytes).toHaveLength(0);
  });

  it("rejects a wrong CEK and discards staged output", async () => {
    const container = await encrypt(new Uint8Array(100).fill(0x42));
    const wrongKey = new Uint8Array(32).fill(0x99);
    const staging = createStaging();
    await expect(
      decryptMjkbV4ContainerStream(
        byteSource(container),
        staging.sink,
        { contentKey: wrongKey },
      ),
    ).rejects.toThrow(/authentication failed|authentication/);
    expect(staging.committed).toBe(false);
    expect(staging.aborted).toBe(true);
  });

  it("rejects tampered manifest authentication", async () => {
    const container = await encrypt(Uint8Array.from([9, 8, 7]));
    container[container.byteLength - 1] ^= 0x80;
    const staging = createStaging();
    await expect(
      decryptMjkbV4ContainerStream(
        byteSource(container),
        staging.sink,
        { contentKey: CONTENT_KEY },
      ),
    ).rejects.toThrow(/authentication/);
    expect(staging.committed).toBe(false);
    expect(staging.aborted).toBe(true);
  });

  it("rejects missing manifests, truncation, and trailing bytes", async () => {
    const container = await encrypt(Uint8Array.from([1, 2, 3]));
    const payloadLength = new DataView(
      container.buffer,
      container.byteOffset,
      container.byteLength,
    ).getUint32(17, false);
    const dataStart = 21 + payloadLength;
    const dataLength = new DataView(
      container.buffer,
      container.byteOffset + dataStart,
      13,
    ).getUint32(9, false);
    const manifestStart = dataStart + 13 + dataLength;

    const missingManifest = container.slice(0, manifestStart);
    const truncated = container.slice(0, container.byteLength - 1);
    const trailing = concat([container, Uint8Array.of(0)]);

    for (const invalid of [missingManifest, truncated, trailing]) {
      const staging = createStaging();
      await expect(
        decryptMjkbV4ContainerStream(
          byteSource(invalid),
          staging.sink,
          { contentKey: CONTENT_KEY },
        ),
      ).rejects.toThrow(MajikFileError);
      expect(staging.committed).toBe(false);
      expect(staging.aborted).toBe(true);
    }
  });

  it("rejects record counter gaps before committing data", async () => {
    const input = new Uint8Array(MJKB_V4_CHUNK_SIZE_BYTES + 1).fill(0x5a);
    const container = await encrypt(input);
    const payloadLength = new DataView(
      container.buffer,
      container.byteOffset,
      container.byteLength,
    ).getUint32(17, false);
    const secondRecord = 21 + payloadLength + 13 + MJKB_V4_CHUNK_SIZE_BYTES + 16;
    container[secondRecord + 8] = 0x02;

    const staging = createStaging();
    await expect(
      decryptMjkbV4ContainerStream(
        byteSource(container),
        staging.sink,
        { contentKey: CONTENT_KEY },
      ),
    ).rejects.toThrow(/consecutive/);
    expect(staging.committed).toBe(false);
    expect(staging.aborted).toBe(true);
  });

  it("enforces caller output limits before publishing", async () => {
    const container = await encrypt(new Uint8Array(64).fill(0x31));
    const staging = createStaging();
    await expect(
      decryptMjkbV4ContainerStream(
        byteSource(container),
        staging.sink,
        { contentKey: CONTENT_KEY, maxBytes: 32 },
      ),
    ).rejects.toThrow(/maxBytes/);
    expect(staging.committed).toBe(false);
    expect(staging.aborted).toBe(true);
  });

  it("enforces the configured decompression expansion ratio before publishing", async () => {
    const container = await encrypt(
      new Uint8Array(96 * 1024).fill(0x37),
      true,
    );
    const staging = createStaging();
    await expect(
      decryptMjkbV4ContainerStream(
        byteSource(container),
        staging.sink,
        { contentKey: CONTENT_KEY, maxExpansionRatio: 2 },
      ),
    ).rejects.toThrow(/maxExpansionRatio/);
    expect(staging.committed).toBe(false);
    expect(staging.aborted).toBe(true);
  });

  it("enforces transformed-stream limits before publishing", async () => {
    const container = await encrypt(new Uint8Array(64).fill(0x31));
    const staging = createStaging();
    await expect(
      decryptMjkbV4ContainerStream(
        byteSource(container),
        staging.sink,
        { contentKey: CONTENT_KEY, maxTransformedBytes: 32 },
      ),
    ).rejects.toThrow(/maxTransformedBytes/);
    expect(staging.committed).toBe(false);
    expect(staging.aborted).toBe(true);
  });
});


describe("MJKB V4 Zstandard frame validation", () => {
  async function makeFrame(bytes: Uint8Array): Promise<Uint8Array> {
    const compressor = await createCompressStream(6, true);
    try {
      return concat([compressor.push(bytes), compressor.finish()]);
    } finally {
      compressor.free();
    }
  }

  it("accepts one complete standard frame with a verified checksum", async () => {
    const frame = await makeFrame(new Uint8Array(64 * 1024).fill(0x41));
    const tracker = new MjkbV4ZstdFrameTracker(128 * 1024 * 1024);
    tracker.push(frame);
    expect(() => tracker.assertComplete()).not.toThrow();
  });

  it("rejects a second frame and any bytes after the first frame", async () => {
    const frame = await makeFrame(Uint8Array.from([1, 2, 3, 4]));
    const secondFrame = new MjkbV4ZstdFrameTracker(128 * 1024 * 1024);
    secondFrame.push(frame);
    expect(() => secondFrame.push(frame)).toThrow(/second frame or trailing bytes/);

    const trailingByte = new MjkbV4ZstdFrameTracker(128 * 1024 * 1024);
    expect(() =>
      trailingByte.push(concat([frame, Uint8Array.of(0)])),
    ).toThrow(/second frame or trailing bytes/);
  });

  it("rejects dictionary identifiers and reserved frame-header bits", async () => {
    const frame = await makeFrame(new Uint8Array(32 * 1024).fill(0x66));
    const dictionaryCoded = frame.slice();
    dictionaryCoded[4] = (dictionaryCoded[4]! & 0xfc) | 0x01;
    expect(() =>
      new MjkbV4ZstdFrameTracker(128 * 1024 * 1024).push(dictionaryCoded),
    ).toThrow(/dictionary-coded/);

    const reserved = frame.slice();
    reserved[4] = reserved[4]! | 0x08;
    expect(() =>
      new MjkbV4ZstdFrameTracker(128 * 1024 * 1024).push(reserved),
    ).toThrow(/reserved or unused/);
  });

  it("rejects skippable frames, oversized windows, and truncated frame bytes", async () => {
    const frame = await makeFrame(new Uint8Array(256 * 1024).fill(0x52));
    const skippable = Uint8Array.of(0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0);
    expect(() => new MjkbV4ZstdFrameTracker(1024).push(skippable)).toThrow(/skippable/);

    expect(() =>
      new MjkbV4ZstdFrameTracker(1024).push(frame),
    ).toThrow(/window.*maxZstdWindowBytes/i);

    const truncated = new MjkbV4ZstdFrameTracker(128 * 1024 * 1024);
    truncated.push(frame.slice(0, frame.byteLength - 2));
    expect(() => truncated.assertComplete()).toThrow(/ended before the final frame byte/);
  });
});
