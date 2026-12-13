import { describe, expect, it } from "vitest";
import {
  MJKB_V4_CHUNK_SIZE_BYTES,
  MJKB_V4_SUITE_ID,
  type MjkbV4Payload,
} from "../src/core/cbor/index.js";
import { MajikFileError } from "../src/core/error.js";
import {
  encodeMjkbV4Header,
  encodeMjkbV4Metadata,
  parseMjkbV4Header,
  parseMjkbV4Metadata,
} from "../src/protocol/v4/header.js";
import {
  decodeMjkbV4Record,
  encodeMjkbV4Record,
  encodeMjkbV4RecordHeader,
  MjkbV4RecordSequenceValidator,
  parseMjkbV4RecordHeader,
  MJKB_V4_GCM_TAG_BYTES,
  MJKB_V4_MAX_DATA_CIPHERTEXT_BYTES,
  MJKB_V4_MAX_MANIFEST_CIPHERTEXT_BYTES,
  MJKB_V4_RECORD_HEADER_BYTES,
} from "../src/protocol/v4/record-framing.js";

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

describe("MJKB V4 fixed envelope header", () => {
  it("encodes and parses the 21-byte header with big-endian payload length", () => {
    const nonceBase = Uint8Array.from(
      { length: 12 },
      (_, index) => index,
    );
    const encoded = encodeMjkbV4Header(nonceBase, 0x102);

    expect(encoded.byteLength).toBe(21);
    expect(hex(encoded)).toBe(
      "4d4a4b4204000102030405060708090a0b00000102",
    );
    expect(parseMjkbV4Header(encoded)).toEqual({
      formatVersion: 0x04,
      nonceBase,
      payloadLength: 0x102,
    });
  });

  it("rejects malformed magic, wrong versions, and incorrect fixed-header lengths", () => {
    const valid = encodeMjkbV4Header(new Uint8Array(12), 1);
    const badMagic = valid.slice();
    badMagic[0] = 0;
    expect(() => parseMjkbV4Header(badMagic)).toThrow(MajikFileError);

    const wrongVersion = valid.slice();
    wrongVersion[4] = 3;
    expect(() => parseMjkbV4Header(wrongVersion)).toThrow(/version/);

    expect(() => parseMjkbV4Header(valid.slice(0, 20))).toThrow(/exactly 21 bytes/);
    expect(() => parseMjkbV4Header(new Uint8Array(22))).toThrow(/exactly 21 bytes/);
  });

  it("enforces nonce and payload length bounds before producing a header", () => {
    expect(() => encodeMjkbV4Header(new Uint8Array(11), 1)).toThrow(/12 bytes/);
    expect(() => encodeMjkbV4Header(new Uint8Array(12), 0)).toThrow(/payload length/);
    expect(() =>
      encodeMjkbV4Header(new Uint8Array(12), 4_194_305),
    ).toThrow(/payload length/);

    const invalidLength = encodeMjkbV4Header(new Uint8Array(12), 1);
    invalidLength[17] = 0;
    invalidLength[18] = 0;
    invalidLength[19] = 0;
    invalidLength[20] = 0;
    expect(() => parseMjkbV4Header(invalidLength)).toThrow(/payload length/);
  });

  it("encodes and parses the exact deterministic-CBOR metadata block", () => {
    const nonceBase = Uint8Array.from(
      { length: 12 },
      (_, index) => 0x20 + index,
    );
    const encoded = encodeMjkbV4Metadata(nonceBase, validPayload());
    const parsed = parseMjkbV4Metadata(
      encoded.headerBytes,
      encoded.payloadBytes,
    );

    expect(encoded.bytes).toEqual(
      new Uint8Array([...encoded.headerBytes, ...encoded.payloadBytes]),
    );
    expect(parsed.header.nonceBase).toEqual(nonceBase);
    expect(parsed.payload.file.originalSize).toBe(4n);
    expect(parsed.metadataDigest).toEqual(encoded.metadataDigest);
    expect(parsed.bytes).toEqual(encoded.bytes);
  });

  it("rejects mismatched payload lengths and malformed CBOR", () => {
    const encoded = encodeMjkbV4Metadata(new Uint8Array(12), validPayload());
    expect(() =>
      parseMjkbV4Metadata(
        encoded.headerBytes,
        new Uint8Array(encoded.payloadBytes.byteLength - 1),
      ),
    ).toThrow(/does not match/);

    const badPayload = Uint8Array.of(0xff);
    const badHeader = encodeMjkbV4Header(new Uint8Array(12), badPayload.byteLength);
    expect(() => parseMjkbV4Metadata(badHeader, badPayload)).toThrow(MajikFileError);
  });
});

describe("MJKB V4 record framing", () => {
  it("matches the 13-byte data-record header vector", () => {
    const encoded = encodeMjkbV4RecordHeader("data", 1n, 17);
    expect(encoded.byteLength).toBe(MJKB_V4_RECORD_HEADER_BYTES);
    expect(hex(encoded)).toBe("01000000000000000100000011");
    expect(parseMjkbV4RecordHeader(encoded)).toEqual({
      type: "data",
      counter: 1n,
      ciphertextLength: 17,
    });
  });

  it("encodes and decodes one complete record without changing ciphertext bytes", () => {
    const ciphertext = new Uint8Array(17).fill(0xa5);
    const encoded = encodeMjkbV4Record("manifest", 0n, ciphertext);
    const decoded = decodeMjkbV4Record(encoded);
    expect(decoded.type).toBe("manifest");
    expect(decoded.counter).toBe(0n);
    expect(decoded.ciphertextLength).toBe(17);
    expect(decoded.ciphertext).toEqual(ciphertext);
  });

  it("enforces data and manifest ciphertext limits, including the GCM tag", () => {
    expect(
      parseMjkbV4RecordHeader(
        encodeMjkbV4RecordHeader("data", 0n, MJKB_V4_MAX_DATA_CIPHERTEXT_BYTES),
      ).ciphertextLength,
    ).toBe(1_048_592);
    expect(
      parseMjkbV4RecordHeader(
        encodeMjkbV4RecordHeader(
          "manifest",
          0n,
          MJKB_V4_MAX_MANIFEST_CIPHERTEXT_BYTES,
        ),
      ).ciphertextLength,
    ).toBe(4_112);

    expect(() => encodeMjkbV4RecordHeader("data", 0n, 16)).toThrow(/ciphertext length/);
    expect(() =>
      encodeMjkbV4RecordHeader("data", 0n, 1_048_593),
    ).toThrow(/ciphertext length/);
    expect(() =>
      encodeMjkbV4RecordHeader("manifest", 0n, 4_113),
    ).toThrow(/ciphertext length/);
    expect(() =>
      encodeMjkbV4RecordHeader("manifest", 0x1_0000_0000n, 17),
    ).toThrow(/counter/);
    expect(() =>
      encodeMjkbV4RecordHeader("data", 0xffff_ffffn, 17),
    ).toThrow(/reserved final-manifest counter/);
  });

  it("rejects unknown record types, truncated records, and trailing bytes", () => {
    const validHeader = encodeMjkbV4RecordHeader("data", 0n, 17);
    const unknownType = validHeader.slice();
    unknownType[0] = 0x7f;
    expect(() => parseMjkbV4RecordHeader(unknownType)).toThrow(/unknown/);

    const encoded = encodeMjkbV4Record("data", 0n, new Uint8Array(17));
    expect(() => decodeMjkbV4Record(encoded.slice(0, 12))).toThrow(/truncated record header/);
    expect(() => decodeMjkbV4Record(encoded.slice(0, 20))).toThrow(/truncated record ciphertext/);
    expect(() => decodeMjkbV4Record(new Uint8Array([...encoded, 0]))).toThrow(/trailing bytes/);
  });

  it("allows an empty file with a zero-chunk manifest at counter zero", () => {
    const sequence = new MjkbV4RecordSequenceValidator();
    sequence.accept({
      type: "manifest",
      counter: 0n,
      ciphertextLength: 17,
    });
    expect(sequence.finish()).toEqual({
      dataChunkCount: 0n,
      manifestCounter: 0n,
    });
  });

  it("accepts full non-final chunks and a partial final chunk", () => {
    const sequence = new MjkbV4RecordSequenceValidator();
    sequence.accept({
      type: "data",
      counter: 0n,
      ciphertextLength: MJKB_V4_CHUNK_SIZE_BYTES + MJKB_V4_GCM_TAG_BYTES,
    });
    sequence.accept({
      type: "data",
      counter: 1n,
      ciphertextLength: 3 + MJKB_V4_GCM_TAG_BYTES,
    });
    sequence.accept({
      type: "manifest",
      counter: 2n,
      ciphertextLength: 17,
    });
    expect(sequence.finish().dataChunkCount).toBe(2n);
  });

  it("rejects a short chunk when another data record makes it non-final", () => {
    const sequence = new MjkbV4RecordSequenceValidator();
    sequence.accept({
      type: "data",
      counter: 0n,
      ciphertextLength: 3 + MJKB_V4_GCM_TAG_BYTES,
    });
    expect(() =>
      sequence.accept({
        type: "data",
        counter: 1n,
        ciphertextLength: MJKB_V4_CHUNK_SIZE_BYTES + MJKB_V4_GCM_TAG_BYTES,
      }),
    ).toThrow(/non-final data chunk/);
  });

  it("rejects counter gaps, incorrect manifest counters, missing manifests, and records after the manifest", () => {
    const gap = new MjkbV4RecordSequenceValidator();
    expect(() =>
      gap.accept({ type: "data", counter: 1n, ciphertextLength: 17 }),
    ).toThrow(/consecutive/);

    const wrongManifest = new MjkbV4RecordSequenceValidator();
    expect(() =>
      wrongManifest.accept({ type: "manifest", counter: 1n, ciphertextLength: 17 }),
    ).toThrow(/manifest counter/);

    const missingManifest = new MjkbV4RecordSequenceValidator();
    expect(() => missingManifest.finish()).toThrow(/mandatory final manifest/);

    const afterManifest = new MjkbV4RecordSequenceValidator();
    afterManifest.accept({ type: "manifest", counter: 0n, ciphertextLength: 17 });
    expect(() =>
      afterManifest.accept({ type: "manifest", counter: 0n, ciphertextLength: 17 }),
    ).toThrow(/final record/);
    expect(() =>
      afterManifest.accept({ type: "data", counter: 0n, ciphertextLength: 17 }),
    ).toThrow(/final record/);
  });
});
