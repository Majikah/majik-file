import { beforeAll, describe, expect, it } from "vitest";
import { MajikFile } from "../src/majik-file.js";
import {
  majikKeyToDecryptionIdentity,
  majikKeyToEncryptionIdentity,
  majikKeyToRecipient,
  migrateMajikFileToV4,
  migrateMajikFileToV4Adaptive,
  normalizeMajikFileDecryptionIdentity,
  normalizeMajikFileEncryptionIdentity,
  normalizeMajikFileIdentity,
  normalizeMajikFileV4MigrationOptions,
  reconstructMajikFileAsV4,
} from "../src/utils/index.js";
import { getTestKey } from "./helpers/crypto.js";

const PLAINTEXT = new TextEncoder().encode(
  "Majik File accepts MajikKey instances directly and through normalized identity helpers.",
);
const USER_ID = "majik-file-key-input-utils";

describe("MajikKey identity helpers", () => {
  let owner: Awaited<ReturnType<typeof getTestKey>>;
  let recipient: Awaited<ReturnType<typeof getTestKey>>;

  beforeAll(async () => {
    [owner, recipient] = await Promise.all([getTestKey(), getTestKey()]);
  }, 180_000);

  it("converts a MajikKey into public encryption and recipient identities", () => {
    const encryptionIdentity = majikKeyToEncryptionIdentity(owner);
    const recipientIdentity = majikKeyToRecipient(owner);

    expect(encryptionIdentity).toMatchObject({
      publicKey: owner.publicKeyBase64,
      fingerprint: owner.fingerprint,
      mlKemPublicKey: owner.getPublicKey("pq:ml-kem-768"),
    });
    expect(recipientIdentity).toEqual({
      publicKey: encryptionIdentity.publicKey,
      fingerprint: encryptionIdentity.fingerprint,
      mlKemPublicKey: encryptionIdentity.mlKemPublicKey,
    });
    expect(normalizeMajikFileEncryptionIdentity(owner)).toEqual(encryptionIdentity);
    expect(normalizeMajikFileEncryptionIdentity(recipientIdentity)).toEqual(encryptionIdentity);
    expect(normalizeMajikFileIdentity(owner, "encryption")).toEqual(encryptionIdentity);
  });

  it("converts an unlocked MajikKey into a decryption identity with V4 public binding fields", () => {
    const decryptionIdentity = majikKeyToDecryptionIdentity(owner);

    expect(decryptionIdentity).toMatchObject({
      publicKey: owner.publicKeyBase64,
      fingerprint: owner.fingerprint,
      mlKemPublicKey: owner.getPublicKey("pq:ml-kem-768"),
    });
    expect(decryptionIdentity.mlKemSecretKey).toBe(owner.getPrivateKey("pq:ml-kem-768"));
    expect(normalizeMajikFileDecryptionIdentity(owner)).toEqual(decryptionIdentity);
    expect(normalizeMajikFileIdentity(owner, "decryption")).toEqual(decryptionIdentity);
  });

  it("permits public encryption identity extraction from a locked MajikKey but refuses decryption", async () => {
    const key = await getTestKey();
    const publicIdentity = majikKeyToEncryptionIdentity(key);
    key.lock();

    expect(normalizeMajikFileEncryptionIdentity(key)).toEqual(publicIdentity);
    expect(() => majikKeyToDecryptionIdentity(key)).toThrow(/locked/i);
    expect(() => normalizeMajikFileDecryptionIdentity(key)).toThrow(/locked/i);
  }, 60_000);

  it("creates and decrypts a container using MajikKey instances directly", async () => {
    const lockedOwner = await getTestKey();
    lockedOwner.lock();

    const file = await MajikFile.create({
      data: PLAINTEXT,
      userId: USER_ID,
      identity: lockedOwner,
      recipients: [recipient],
      originalName: "key-input.txt",
      mimeType: "text/plain",
    });

    await expect(MajikFile.decrypt(file.toBinaryBytes(), recipient)).resolves.toEqual(PLAINTEXT);
    await expect(MajikFile.decrypt(file.toBinaryBytes(), owner)).rejects.toThrow();

    await lockedOwner.unlock("test_passphrase");
    await expect(MajikFile.decrypt(file.toBinaryBytes(), lockedOwner)).resolves.toEqual(PLAINTEXT);
  }, 180_000);
});

describe("MajikFile migration utility helpers", () => {
  let sourceKey: Awaited<ReturnType<typeof getTestKey>>;
  let targetKey: Awaited<ReturnType<typeof getTestKey>>;
  let legacy: MajikFile;

  beforeAll(async () => {
    [sourceKey, targetKey] = await Promise.all([getTestKey(), getTestKey()]);
    legacy = await MajikFile.createV3({
      data: PLAINTEXT,
      userId: USER_ID,
      identity: sourceKey,
      originalName: "legacy.txt",
      mimeType: "text/plain",
    });
  }, 180_000);

  it("normalizes source, target, and recipients in migration options", () => {
    const normalized = normalizeMajikFileV4MigrationOptions({
      sourceIdentity: sourceKey,
      targetIdentity: targetKey,
      recipients: [sourceKey],
      maxBytes: 1024 * 1024,
    });

    expect(normalized.sourceIdentity.fingerprint).toBe(sourceKey.fingerprint);
    expect(normalized.targetIdentity.fingerprint).toBe(targetKey.fingerprint);
    expect(normalized.recipients?.[0]?.fingerprint).toBe(sourceKey.fingerprint);
  });

  it("migrates V3 to V4 when source and target are supplied as MajikKey instances", async () => {
    const migrated = await migrateMajikFileToV4(legacy.toBinaryBytes(), {
      sourceIdentity: sourceKey,
      targetIdentity: targetKey,
    });

    expect(migrated.binary[4]).toBe(4);
    await expect(MajikFile.decrypt(migrated.binary, targetKey)).resolves.toEqual(PLAINTEXT);
  }, 180_000);

  it("supports adaptive streaming migration with MajikKey inputs", async () => {
    const chunks: Uint8Array[] = [];
    let committed = false;
    let aborted = false;
    const result = await migrateMajikFileToV4Adaptive(
      new Blob([legacy.toBinaryBytes()]),
      {
        async write(bytes) { chunks.push(bytes.slice()); },
        async commit() { committed = true; },
        async abort() { aborted = true; chunks.length = 0; },
      },
      {
        sourceIdentity: sourceKey,
        targetIdentity: targetKey,
        maxInMemoryBytes: 0,
      },
    );

    const totalLength = chunks.reduce((length, chunk) => length + chunk.byteLength, 0);
    const binary = new Uint8Array(totalLength);
    let offset = 0;
    for (const chunk of chunks) {
      binary.set(chunk, offset);
      offset += chunk.byteLength;
    }

    expect(result.strategy).toBe("streaming");
    expect(committed).toBe(true);
    expect(aborted).toBe(false);
    expect(binary[4]).toBe(4);
    await expect(MajikFile.decrypt(binary, targetKey)).resolves.toEqual(PLAINTEXT);
  }, 180_000);

  it("reconstructs a metadata record as V4 using MajikKey instances", async () => {
    const restored = await reconstructMajikFileAsV4(
      legacy.toJSON(),
      legacy.toBinaryBytes(),
      {
        sourceIdentity: sourceKey,
        targetIdentity: targetKey,
      },
    );

    expect(restored.file.toBinaryBytes()[4]).toBe(4);
    expect(restored.provenance?.sourceVersion).toBe(3);
    await expect(MajikFile.decrypt(restored.file.toBinaryBytes(), targetKey)).resolves.toEqual(PLAINTEXT);
  }, 180_000);
});
