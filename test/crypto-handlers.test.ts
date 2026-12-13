import { describe, expect, it } from "vitest";
import {
  generateMlKemKeypair,
  KeyId,
  getAlgorithm,
} from "@majikah/majik-key";
import {
  HASH_ALGORITHM_ID,
  HASH_HANDLER_REGISTRY,
  MajikHash,
} from "@majikah/majik-signature";
import {
  AES_256_GCM_HANDLER,
  AES_256_GCM_ID,
  AES_256_GCM_NONCE_BYTES,
  AES_256_GCM_TAG_BYTES,
  COMPRESSION_CODEC_REGISTRY,
  CRYPTO_SUITE_REGISTRY,
  DEFAULT_MJKB_V4_SUITE,
  ENCRYPTION_HANDLER_REGISTRY,
  HKDF_SHA256_HANDLER,
  HKDF_SHA256_MAX_OUTPUT_BYTES,
  HKDF_SHA256_ID,
  KEM_HANDLER_REGISTRY,
  KEMHandlerRegistry,
  ML_KEM_768_HANDLER,
  KEY_DERIVATION_HANDLER_REGISTRY,
  CryptoSuiteRegistry,
  MJKB_V4_KDF_INFO_LABELS,
} from "../src/core/crypto/index.js";
import { secureFill } from "../src/core/crypto/zeroize.js";
import type { CryptoSuiteV4, KEMHandler } from "../src/core/crypto/index.js";

const encoder = new TextEncoder();
const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

describe("ML-KEM handler and registry", () => {
  it("uses Majik Key registry metadata for the stable ML-KEM-768 adapter", () => {
    const definition = getAlgorithm(KeyId.ML_KEM_768);
    expect(definition?.purpose).toBe("kem");
    expect(definition?.implemented).toBe(true);
    expect(definition?.status).toBe("stable");
    expect(ML_KEM_768_HANDLER.status).toBe(definition?.status);
    expect(KEM_HANDLER_REGISTRY.get(KeyId.ML_KEM_768)).toBe(ML_KEM_768_HANDLER);
    expect(KEM_HANDLER_REGISTRY.list()).toHaveLength(1);
    expect(ML_KEM_768_HANDLER.sizes).toEqual({
      publicKey: 1184,
      secretKey: 2400,
      encapsulation: 1088,
      sharedSecret: 32,
    });
  });

  it("encapsulates and decapsulates with the same shared secret", async () => {
    const recipient = generateMlKemKeypair();
    const other = generateMlKemKeypair();
    let encapsulatedSecret: Uint8Array | undefined;
    let recoveredSecret: Uint8Array | undefined;
    let rejectedSecret: Uint8Array | undefined;
    try {
      const result = await ML_KEM_768_HANDLER.encapsulate({
        publicKey: recipient.publicKey,
      });
      encapsulatedSecret = result.sharedSecret;
      recoveredSecret = await ML_KEM_768_HANDLER.decapsulate({
        encapsulation: result.encapsulation,
        secretKey: recipient.secretKey,
      });
      expect(recoveredSecret).toEqual(encapsulatedSecret);

      // ML-KEM uses implicit rejection for a wrong same-size secret key.
      rejectedSecret = await ML_KEM_768_HANDLER.decapsulate({
        encapsulation: result.encapsulation,
        secretKey: other.secretKey,
      });
      expect(rejectedSecret).not.toEqual(encapsulatedSecret);
    } finally {
      secureFill(recipient.secretKey);
      secureFill(other.secretKey);
      secureFill(encapsulatedSecret);
      secureFill(recoveredSecret);
      secureFill(rejectedSecret);
    }
  });

  it("rejects invalid public, secret, and encapsulation sizes", () => {
    expect(() =>
      ML_KEM_768_HANDLER.encapsulate({ publicKey: new Uint8Array(32) }),
    ).toThrow(/public key must be 1184 bytes/);
    expect(() =>
      ML_KEM_768_HANDLER.decapsulate({
        encapsulation: new Uint8Array(32),
        secretKey: new Uint8Array(2400),
      }),
    ).toThrow(/encapsulation must be 1088 bytes/);
    expect(() =>
      ML_KEM_768_HANDLER.decapsulate({
        encapsulation: new Uint8Array(1088),
        secretKey: new Uint8Array(32),
      }),
    ).toThrow(/secret key must be 2400 bytes/);
  });

  it("rejects registry entries that are not implemented KEM-purpose algorithms", () => {
    const dsa = {
      ...ML_KEM_768_HANDLER,
      keyId: KeyId.ML_DSA_87,
    } as unknown as KEMHandler;
    expect(() => new KEMHandlerRegistry([dsa])).toThrow(/purpose signature, not kem/);

    const reserved = {
      ...ML_KEM_768_HANDLER,
      keyId: KeyId.HQC_128,
      name: "HQC-128",
      status: "reserved",
    } as unknown as KEMHandler;
    expect(() => new KEMHandlerRegistry([reserved])).toThrow(/has no implementation/);
  });

  it("rejects duplicate KEM identifiers", () => {
    expect(
      () =>
        new KEMHandlerRegistry([
          ML_KEM_768_HANDLER,
          ML_KEM_768_HANDLER,
        ]),
    ).toThrow(/Duplicate KEM handler/);
  });
});

describe("AES-256-GCM EncryptionHandler", () => {
  const key = new Uint8Array(32).fill(0x11);
  const associatedData = encoder.encode("mjkb-v4/test/aad");
  const plaintext = encoder.encode("Majik File authenticated encryption");

  it("matches the AES-256-GCM NIST known-answer vector", async () => {
    const ciphertext = await AES_256_GCM_HANDLER.encrypt({
      key: new Uint8Array(32),
      nonce: new Uint8Array(AES_256_GCM_NONCE_BYTES),
      plaintext: new Uint8Array(16),
      associatedData: new Uint8Array(),
    });
    expect(hex(ciphertext)).toBe(
      "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919",
    );
  });

  it("round-trips and authenticates associated data", async () => {
    const nonce = new Uint8Array(AES_256_GCM_NONCE_BYTES).fill(0x22);
    const ciphertext = await AES_256_GCM_HANDLER.encrypt({
      key,
      nonce,
      plaintext,
      associatedData,
    });
    expect(ciphertext.byteLength).toBe(plaintext.byteLength + AES_256_GCM_TAG_BYTES);
    expect(
      await AES_256_GCM_HANDLER.decrypt({
        key,
        nonce,
        ciphertext,
        associatedData,
      }),
    ).toEqual(plaintext);
    expect(
      await AES_256_GCM_HANDLER.decrypt({
        key,
        nonce,
        ciphertext,
        associatedData: encoder.encode("different/aad"),
      }),
    ).toBeNull();
  });

  it("rejects tampered ciphertext and malformed parameters", async () => {
    const nonce = new Uint8Array(AES_256_GCM_NONCE_BYTES).fill(0x23);
    const ciphertext = await AES_256_GCM_HANDLER.encrypt({
      key,
      nonce,
      plaintext,
      associatedData,
    });
    const tampered = ciphertext.slice();
    tampered[0] ^= 0x80;
    expect(
      await AES_256_GCM_HANDLER.decrypt({
        key,
        nonce,
        ciphertext: tampered,
        associatedData,
      }),
    ).toBeNull();

    expect(() =>
      AES_256_GCM_HANDLER.encrypt({
        key: new Uint8Array(16),
        nonce,
        plaintext,
        associatedData,
      }),
    ).toThrow(/key must be 32 bytes/);
    expect(() =>
      AES_256_GCM_HANDLER.decrypt({
        key,
        nonce: new Uint8Array(8),
        ciphertext,
        associatedData,
      }),
    ).toThrow(/nonce must be 12 bytes/);
    expect(() =>
      AES_256_GCM_HANDLER.decrypt({
        key,
        nonce,
        ciphertext: new Uint8Array(8),
        associatedData,
      }),
    ).toThrow(/must include a 16-byte authentication tag/);
  });

  it("supports the explicit empty-AAD representation", async () => {
    const nonce = new Uint8Array(AES_256_GCM_NONCE_BYTES).fill(0x24);
    const ciphertext = await AES_256_GCM_HANDLER.encrypt({
      key,
      nonce,
      plaintext,
      associatedData: new Uint8Array(),
    });
    expect(
      await AES_256_GCM_HANDLER.decrypt({
        key,
        nonce,
        ciphertext,
        associatedData: new Uint8Array(),
      }),
    ).toEqual(plaintext);
  });

  it("registers the AEAD under its dedicated namespace", () => {
    expect(ENCRYPTION_HANDLER_REGISTRY.get(AES_256_GCM_ID)).toBe(
      AES_256_GCM_HANDLER,
    );
  });
});

describe("HKDF-SHA-256 KeyDerivationHandler", () => {
  it("matches RFC 5869 test case 1", async () => {
    const ikm = new Uint8Array(22).fill(0x0b);
    const salt = Uint8Array.from([
      0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
      0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ]);
    const info = Uint8Array.from([
      0xf0, 0xf1, 0xf2, 0xf3, 0xf4,
      0xf5, 0xf6, 0xf7, 0xf8, 0xf9,
    ]);
    const output = await HKDF_SHA256_HANDLER.derive({
      inputKeyMaterial: ikm,
      salt,
      info,
      length: 42,
    });
    expect(hex(output)).toBe(
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    );
  });

  it("separates derivations by purpose-specific info labels", async () => {
    const common = {
      inputKeyMaterial: new Uint8Array(32).fill(0x7a),
      salt: new Uint8Array(32).fill(0x31),
      length: 32,
    };
    const content = await HKDF_SHA256_HANDLER.derive({
      ...common,
      info: encoder.encode(MJKB_V4_KDF_INFO_LABELS.CONTENT_KEY),
    });
    const wrapping = await HKDF_SHA256_HANDLER.derive({
      ...common,
      info: encoder.encode(MJKB_V4_KDF_INFO_LABELS.RECIPIENT_WRAP_KEY),
    });
    expect(content).not.toEqual(wrapping);
  });

  it("rejects empty input key material and lengths outside the RFC bound", async () => {
    await expect(
      HKDF_SHA256_HANDLER.derive({
        inputKeyMaterial: new Uint8Array(),
        salt: new Uint8Array(),
        info: new Uint8Array(),
        length: 32,
      }),
    ).rejects.toThrow(/inputKeyMaterial must not be empty/);
    await expect(
      HKDF_SHA256_HANDLER.derive({
        inputKeyMaterial: new Uint8Array([1]),
        salt: new Uint8Array(),
        info: new Uint8Array(),
        length: HKDF_SHA256_MAX_OUTPUT_BYTES + 1,
      }),
    ).rejects.toThrow(/cannot exceed/);
  });

  it("registers the HKDF implementation under kdf:", () => {
    expect(KEY_DERIVATION_HANDLER_REGISTRY.get(HKDF_SHA256_ID)).toBe(
      HKDF_SHA256_HANDLER,
    );
  });
});

describe("Hash, compression, and V4 suite registries", () => {
  it("reuses Majik Signature MajikHash and SHA-256 registry", () => {
    const digest = MajikHash.digest(encoder.encode("majik-file"));
    expect(digest.alg).toBe(HASH_ALGORITHM_ID.SHA_256);
    expect(digest.toBytes()).toHaveLength(32);
    expect(HASH_HANDLER_REGISTRY.has(HASH_ALGORITHM_ID.SHA_256)).toBe(true);
  });

  it("reuses the existing Zstandard CompressionCodec", () => {
    expect(COMPRESSION_CODEC_REGISTRY.get("zstd")).toBeDefined();
    expect(COMPRESSION_CODEC_REGISTRY.list()).toHaveLength(1);
  });

  it("registers a V4 suite only when every primitive and profile exists", () => {
    expect(CRYPTO_SUITE_REGISTRY.get(DEFAULT_MJKB_V4_SUITE.id)).toEqual(
      DEFAULT_MJKB_V4_SUITE,
    );
    expect(
      CRYPTO_SUITE_REGISTRY.require(DEFAULT_MJKB_V4_SUITE.id).protocolVersion,
    ).toBe(4);
  });

  it("rejects suites that reference an unregistered stream profile", () => {
    const suite: CryptoSuiteV4 = {
      ...DEFAULT_MJKB_V4_SUITE,
      id: "suite:test-unregistered-stream",
      stream: "stream:not-registered",
    };
    expect(
      () =>
        new CryptoSuiteRegistry([suite], {
          kems: KEM_HANDLER_REGISTRY,
          encryptions: ENCRYPTION_HANDLER_REGISTRY,
          kdfs: KEY_DERIVATION_HANDLER_REGISTRY,
          hashes: HASH_HANDLER_REGISTRY,
          compressions: COMPRESSION_CODEC_REGISTRY,
          streamProfiles: [],
        }),
    ).toThrow(/unapproved stream profile/);
  });

  it("rejects unregistered suite IDs on lookup", () => {
    expect(() => CRYPTO_SUITE_REGISTRY.require("suite:unknown")).toThrow(
      /Unsupported MJKB V4 crypto suite/,
    );
  });
});
