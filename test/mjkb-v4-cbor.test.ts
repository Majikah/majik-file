import { describe, expect, it } from "vitest";
import {
  decodeDeterministicCbor,
  decodeMjkbV4Payload,
  encodeDeterministicCbor,
  encodeMjkbV4Payload,
  MJKB_V4_CHUNK_SIZE_BYTES,
  MJKB_V4_SUITE_ID,
  type MjkbV4Payload,
} from "../src/core/cbor/index.js";
import { MajikFileError } from "../src/core/error.js";

const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

function validPayload(): MjkbV4Payload {
  return {
    schemaVersion: 1,
    containerId: new Uint8Array(16),
    mode: "shared",
    suiteId: MJKB_V4_SUITE_ID,
    file: {
      name: "sample.txt",
      mimeType: "text/plain",
      originalSize: 4n,
    },
    recipients: [
      {
        identityFingerprint: "account:alice",
        identityPublicKey: "did:majik:alice",
        kemKeyId: "pq:ml-kem-768",
        kemKeyFingerprint: new Uint8Array(32).fill(0x11),
        encapsulation: new Uint8Array(1088).fill(0x22),
        wrapping: {
          algorithm: "aead:aes-256-gcm",
          nonce: new Uint8Array(12).fill(0x33),
          ciphertext: new Uint8Array(48).fill(0x44),
        },
      },
    ],
    stream: {
      compressionApplied: false,
      chunkSize: MJKB_V4_CHUNK_SIZE_BYTES,
    },
  };
}

describe("restricted deterministic CBOR codec", () => {
  it("matches a fixed canonical integer-keyed map vector", () => {
    const encoded = encodeDeterministicCbor(
      new Map<number, unknown>([
        [0, 1],
        [1, new Uint8Array([0x01, 0x02])],
      ]) as never,
    );
    expect(hex(encoded)).toBe("a2000101420102");
    expect(decodeDeterministicCbor(encoded)).toEqual(
      new Map([
        [0, 1],
        [1, new Uint8Array([0x01, 0x02])],
      ]),
    );
  });

  it("uses shortest integer encodings and preserves unsigned 64-bit values", () => {
    const vector = [
      23,
      24,
      255,
      256,
      65_535,
      65_536,
      4_294_967_295,
      4_294_967_296,
      18_446_744_073_709_551_615n,
    ] as const;
    const encoded = encodeDeterministicCbor(vector);
    expect(hex(encoded)).toBe(
      "8917181818ff19010019ffff1a000100001affffffff1b00000001000000001bffffffffffffffff",
    );
    const decoded = decodeDeterministicCbor(encoded);
    expect(decoded).toEqual([
      23,
      24,
      255,
      256,
      65_535,
      65_536,
      4_294_967_295,
      4_294_967_296,
      18_446_744_073_709_551_615n,
    ]);
  });

  it("encodes maps in ascending unsigned-integer key order", () => {
    const encoded = encodeDeterministicCbor(
      new Map<number, number>([
        [2, 2],
        [0, 0],
        [1, 1],
      ]),
    );
    expect(hex(encoded)).toBe("a3000001010202");
  });

  it.each([
    ["non-shortest integer", "1801"],
    ["unordered map keys", "a201000000"],
    ["duplicate map keys", "a200000000"],
    ["indefinite map", "bf0000ff"],
    ["negative integer", "20"],
    ["tagged value", "c000"],
    ["float", "f90000"],
    ["trailing data", "0000"],
    ["invalid UTF-8", "61ff"],
    ["truncated byte string", "4201"],
  ])("rejects %s", (_label, encodedHex) => {
    const bytes = Uint8Array.from(
      encodedHex.match(/../g)!.map((byte) => Number.parseInt(byte, 16)),
    );
    expect(() => decodeDeterministicCbor(bytes)).toThrow(MajikFileError);
  });

  it("enforces payload, item, and nesting limits", () => {
    expect(() =>
      encodeDeterministicCbor(new Uint8Array(9), { maxBytes: 8 }),
    ).toThrow(/byte limit/);
    expect(() =>
      encodeDeterministicCbor([1, 2, 3], { maxItems: 3 }),
    ).toThrow(/item count/);
    expect(() =>
      encodeDeterministicCbor([[[[["too deep"]]]]], { maxDepth: 3 }),
    ).toThrow(/nesting depth/);
  });

  it("contains bounded deterministic adversarial CBOR byte strings to typed failures", () => {
    let state = 0x6d6a6b62;
    for (let sample = 0; sample < 768; sample += 1) {
      state ^= state << 13;
      state ^= state >>> 17;
      state ^= state << 5;
      const length = (state >>> 24) & 0x7f;
      const bytes = new Uint8Array(length);
      for (let index = 0; index < length; index += 1) {
        state ^= state << 13;
        state ^= state >>> 17;
        state ^= state << 5;
        bytes[index] = state & 0xff;
      }

      for (const parse of [
        () => decodeDeterministicCbor(bytes),
        () => decodeMjkbV4Payload(bytes),
      ]) {
        try {
          parse();
        } catch (error) {
          expect(error).toBeInstanceOf(MajikFileError);
        }
      }
    }
  });

  it("does not normalize Unicode text", () => {
    const text = "\u00e9";
    const combining = "e\u0301";
    expect(decodeDeterministicCbor(encodeDeterministicCbor(text))).toBe(text);
    expect(decodeDeterministicCbor(encodeDeterministicCbor(combining))).toBe(combining);
    expect(hex(encodeDeterministicCbor(text))).not.toBe(
      hex(encodeDeterministicCbor(combining)),
    );
  });
});

describe("MJKB V4 payload schema 1", () => {
  it("round-trips the exact schema and retains 64-bit sizes as bigint", () => {
    const payload = validPayload();
    payload.file.originalSize = 9_007_199_254_740_999n;
    const encoded = encodeMjkbV4Payload(payload);
    expect(encoded.byteLength).toBeLessThan(4_194_304);

    const decoded = decodeMjkbV4Payload(encoded);
    expect(decoded.schemaVersion).toBe(1);
    expect(decoded.mode).toBe("shared");
    expect(decoded.suiteId).toBe(MJKB_V4_SUITE_ID);
    expect(decoded.file.originalSize).toBe(9_007_199_254_740_999n);
    expect(decoded.recipients).toHaveLength(1);
    expect(decoded.recipients[0]!.encapsulation).toHaveLength(1088);
    expect(decoded.recipients[0]!.wrapping.ciphertext).toHaveLength(48);
    expect(encodeMjkbV4Payload(decoded)).toEqual(encoded);
  });

  it("rejects unsupported suites and incorrect binary field sizes", () => {
    const wrongSuite = {
      ...validPayload(),
      suiteId: "suite:unknown",
    } as unknown as MjkbV4Payload;
    expect(() => encodeMjkbV4Payload(wrongSuite)).toThrow(/Unsupported MJKB V4 suite/);

    const wrongEncapsulation = validPayload();
    wrongEncapsulation.recipients[0]!.encapsulation = new Uint8Array(1087);
    expect(() => encodeMjkbV4Payload(wrongEncapsulation)).toThrow(/encapsulation/);
  });

  it("rejects unsorted or duplicate recipient identities", () => {
    const first = validPayload().recipients[0]!;
    const second = {
      ...first,
      identityFingerprint: "account:bob",
      identityPublicKey: "did:majik:bob",
      kemKeyFingerprint: new Uint8Array(32).fill(0x55),
    };
    const unsorted = {
      ...validPayload(),
      recipients: [second, first],
    };
    expect(() => encodeMjkbV4Payload(unsorted)).toThrow(/sorted/);

    const duplicate = {
      ...validPayload(),
      recipients: [first, { ...second, identityFingerprint: first.identityFingerprint }],
    };
    expect(() => encodeMjkbV4Payload(duplicate)).toThrow(/Duplicate recipient identity/);
  });

  it("enforces per-recipient mode cardinality and the fixed chunk size", () => {
    const first = validPayload().recipients[0]!;
    const two = {
      ...first,
      identityFingerprint: "account:bob",
      identityPublicKey: "did:majik:bob",
      kemKeyFingerprint: new Uint8Array(32).fill(0x55),
    };
    expect(() =>
      encodeMjkbV4Payload({
        ...validPayload(),
        mode: "per-recipient",
        recipients: [first, two],
      }),
    ).toThrow(/exactly one recipient/);
    expect(() =>
      encodeMjkbV4Payload({
        ...validPayload(),
        stream: {
          compressionApplied: false,
          chunkSize: 4096 as typeof MJKB_V4_CHUNK_SIZE_BYTES,
        },
      }),
    ).toThrow(/exactly 1 MiB/);
  });

  it("rejects unknown schema keys and non-canonical CBOR payload encodings", () => {
    const encoded = encodeMjkbV4Payload(validPayload());
    const decoded = decodeDeterministicCbor(encoded) as Map<number, unknown>;
    decoded.set(7, 1);
    const extraKey = encodeDeterministicCbor(
      decoded as never,
      { maxBytes: 4_194_304, maxDepth: 4, maxItems: 4_096 },
    );
    expect(() => decodeMjkbV4Payload(extraKey)).toThrow(/exactly 7 entries/);

    const nonCanonical = new Uint8Array([...encoded, 0x00]);
    expect(() => decodeMjkbV4Payload(nonCanonical)).toThrow(/Trailing bytes/);
  });
});
