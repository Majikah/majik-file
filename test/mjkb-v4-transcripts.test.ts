import { describe, expect, it } from "vitest";
import { MajikFileError } from "../src/core/error.js";
import {
  buildMjkbV4ChunkAad,
  buildMjkbV4ManifestAad,
  buildMjkbV4RecipientWrapAad,
  buildMjkbV4RecipientWrapKeyInfo,
  buildMjkbV4RecipientWrapKeySalt,
  computeMjkbV4KemPublicKeyFingerprint,
  computeMjkbV4MetadataDigest,
  deriveMjkbV4RecipientWrappingKey,
  deriveMjkbV4StreamNonce,
  MJKB_V4_MAX_RECORD_COUNTER,
  type MjkbV4RecipientTranscriptContext,
} from "../src/core/crypto/transcripts/mjkb-v4.js";

const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

const context = (): MjkbV4RecipientTranscriptContext => ({
  suiteId:
    "suite:mjkb-v4-ml-kem-768-hkdf-sha256-aes-256-gcm-sha-256-zstd-chunked-v1",
  containerId: Uint8Array.from({ length: 16 }, (_, index) => index),
  identityFingerprint: "account:alice",
  identityPublicKey: "did:majik:alice",
  kemKeyId: "pq:ml-kem-768",
  kemKeyFingerprint: Uint8Array.from(
    "aee2292a82fff3327f77e25407b3821f3d1d2d21299c57173364201b88442789"
      .match(/../g)!
      .map((byte) => Number.parseInt(byte, 16)),
  ),
  encapsulation: Uint8Array.from(
    { length: 1088 },
    (_, index) => index & 0xff,
  ),
});

function expectedHeaderAndDigest() {
  const nonceBase = Uint8Array.from(
    { length: 12 },
    (_, index) => 0x20 + index,
  );
  const header = Uint8Array.of(
    0x4d, 0x4a, 0x4b, 0x42, 0x04,
    ...nonceBase,
    0x00, 0x00, 0x00, 0x05,
  );
  const payload = Uint8Array.of(0xa2, 0x00, 0x01, 0x01, 0x02);
  return { header, payload };
}

describe("MJKB V4 cryptographic transcript bytes", () => {
  it("computes the domain-separated KEM public-key fingerprint", () => {
    const publicKey = Uint8Array.from(
      { length: 1184 },
      (_, index) => index & 0xff,
    );
    expect(
      hex(computeMjkbV4KemPublicKeyFingerprint("pq:ml-kem-768", publicKey)),
    ).toBe("aee2292a82fff3327f77e25407b3821f3d1d2d21299c57173364201b88442789");
  });

  it("builds the exact HKDF salt and info transcript", () => {
    const recipient = context();
    expect(hex(buildMjkbV4RecipientWrapKeySalt(recipient))).toBe(
      "000102030405060708090a0b0c0d0e0f",
    );
    const info = buildMjkbV4RecipientWrapKeyInfo(recipient);
    expect(info.byteLength).toBe(242);
    expect(hex(info)).toBe(
      "4d616a696b46696c652f4d4a4b422f56342f726563697069656e742d777261702d6b65792f76310004004873756974653a6d6a6b622d76342d6d6c2d6b656d2d3736382d686b64662d7368613235362d6165732d3235362d67636d2d7368612d3235362d7a7374642d6368756e6b65642d7631000102030405060708090a0b0c0d0e0f000d6163636f756e743a616c696365000f6469643a6d616a696b3a616c696365000d70713a6d6c2d6b656d2d373638aee2292a82fff3327f77e25407b3821f3d1d2d21299c57173364201b884427895080fb324b7ac1bf0677a807524e206d3a3f05a86f494e3e46e58719a7877a62",
    );
  });

  it("derives the expected RFC 5869 wrapping key for the frozen V4 context", async () => {
    const sharedSecret = Uint8Array.from(
      { length: 32 },
      (_, index) => 0xa0 + index,
    );
    const derived = await deriveMjkbV4RecipientWrappingKey(
      sharedSecret,
      context(),
    );
    expect(hex(derived)).toBe(
      "03319e8d14fba1457fad8eedb851afcf81a938416a1ff9014a75e9316a99cf82",
    );
    expect(sharedSecret[0]).toBe(0xa0); // Borrowed input is not mutated.
    derived.fill(0);
  });

  it("builds exact recipient wrapper AAD bytes", () => {
    const aad = buildMjkbV4RecipientWrapAad(context());
    expect(aad.byteLength).toBe(260);
    expect(hex(aad)).toBe(
      "4d616a696b46696c652f4d4a4b422f56342f726563697069656e742d777261702d6161642f76310004004873756974653a6d6a6b622d76342d6d6c2d6b656d2d3736382d686b64662d7368613235362d6165732d3235362d67636d2d7368612d3235362d7a7374642d6368756e6b65642d7631000102030405060708090a0b0c0d0e0f000d6163636f756e743a616c696365000f6469643a6d616a696b3a616c696365000d70713a6d6c2d6b656d2d373638aee2292a82fff3327f77e25407b3821f3d1d2d21299c57173364201b884427895080fb324b7ac1bf0677a807524e206d3a3f05a86f494e3e46e58719a7877a620010616561643a6165732d3235362d67636d",
    );
  });

  it("hashes the exact 21-byte header and payload", () => {
    const { header, payload } = expectedHeaderAndDigest();
    expect(
      hex(computeMjkbV4MetadataDigest(header, payload)),
    ).toBe("fc10222e8fec1fb3f3a9f6ee8c123476bbdbcdd6aac91e200cc1e6424addab45");
  });

  it("builds exact data-chunk and final-manifest AAD", () => {
    const digest = Uint8Array.from(
      "fc10222e8fec1fb3f3a9f6ee8c123476bbdbcdd6aac91e200cc1e6424addab45"
        .match(/../g)!
        .map((byte) => Number.parseInt(byte, 16)),
    );
    expect(hex(buildMjkbV4ChunkAad(digest, 1, 1_048_592))).toBe(
      "4d616a696b46696c652f4d4a4b422f56342f6368756e6b2d6161642f763100fc10222e8fec1fb3f3a9f6ee8c123476bbdbcdd6aac91e200cc1e6424addab45000000000000000100100010",
    );
    expect(hex(buildMjkbV4ManifestAad(digest, 2, 4_112))).toBe(
      "4d616a696b46696c652f4d4a4b422f56342f6d616e69666573742d6161642f763100fc10222e8fec1fb3f3a9f6ee8c123476bbdbcdd6aac91e200cc1e6424addab45000000000000000200001010",
    );
  });

  it("derives the unique content nonce for counter zero, one, and maximum", () => {
    const nonceBase = Uint8Array.from(
      { length: 12 },
      (_, index) => 0x20 + index,
    );
    expect(hex(deriveMjkbV4StreamNonce(nonceBase, 0))).toBe(
      "202122232425262728292a2b",
    );
    expect(hex(deriveMjkbV4StreamNonce(nonceBase, 1))).toBe(
      "202122232425262728292a2a",
    );
    expect(hex(deriveMjkbV4StreamNonce(nonceBase, MJKB_V4_MAX_RECORD_COUNTER))).toBe(
      "2021222324252627d7d6d5d4",
    );
  });

  it("rejects malformed inputs and out-of-range record counters", () => {
    const recipient = context();
    expect(() =>
      computeMjkbV4KemPublicKeyFingerprint(
        "pq:ml-kem-768",
        new Uint8Array(),
      ),
    ).toThrow(MajikFileError);
    expect(() =>
      buildMjkbV4RecipientWrapKeyInfo({
        ...recipient,
        identityFingerprint: "\ud800",
      }),
    ).toThrow(/surrogate/);
    expect(() =>
      deriveMjkbV4StreamNonce(new Uint8Array(11), 0),
    ).toThrow(/12 bytes/);
    expect(() =>
      deriveMjkbV4StreamNonce(new Uint8Array(12), 0x1_0000_0000n),
    ).toThrow(/maximum/);
    expect(() =>
      buildMjkbV4ChunkAad(new Uint8Array(31), 0, 17),
    ).toThrow(/32 bytes/);
    expect(() =>
      buildMjkbV4ChunkAad(new Uint8Array(32), 0, 16),
    ).toThrow(/ciphertext length/);
    expect(() =>
      buildMjkbV4ManifestAad(new Uint8Array(32), 0, 4_113),
    ).toThrow(/ciphertext length/);
    expect(() =>
      buildMjkbV4ChunkAad(
        new Uint8Array(32),
        MJKB_V4_MAX_RECORD_COUNTER,
        17,
      ),
    ).toThrow(/reserved final-manifest counter/);
    const { header, payload } = expectedHeaderAndDigest();
    header[20] = 4;
    expect(() => computeMjkbV4MetadataDigest(header, payload)).toThrow(
      /does not match/,
    );
  });
});
