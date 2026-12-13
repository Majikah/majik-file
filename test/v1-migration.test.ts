import { beforeAll, describe, expect, it } from "vitest";
import { MajikSignature } from "@majikah/majik-signature";
import type {
  MajikFileEncryptionIdentity,
  MajikFileIdentity,
  MajikFileRecipient,
} from "../src/core/types.js";
import { MajikFile } from "../src/majik-file.js";
import { sha256Hex } from "../src/core/utils.js";
import { getTestKey } from "./helpers/crypto.js";
import { buildLegacyV1Single } from "./helpers/legacy-mjkb.js";

interface TestUser {
  readonly key: Awaited<ReturnType<typeof getTestKey>>;
  readonly identity: MajikFileIdentity;
  readonly encryptionIdentity: MajikFileEncryptionIdentity;
  readonly recipient: MajikFileRecipient;
}

async function createTestUser(): Promise<TestUser> {
  const key = await getTestKey();
  if (!key.mlKemSecretKey) throw new Error("Test key has no ML-KEM secret key");
  return {
    key,
    identity: {
      publicKey: key.publicKeyBase64,
      fingerprint: key.fingerprint,
      mlKemPublicKey: key.mlKemPublicKey,
      mlKemSecretKey: key.mlKemSecretKey,
    },
    encryptionIdentity: {
      publicKey: key.publicKeyBase64,
      fingerprint: key.fingerprint,
      mlKemPublicKey: key.mlKemPublicKey,
    },
    recipient: {
      publicKey: key.publicKeyBase64,
      fingerprint: key.fingerprint,
      mlKemPublicKey: key.mlKemPublicKey,
    },
  };
}

function appendMjksSignature(
  binary: Uint8Array,
  signatureJson: Uint8Array,
): Uint8Array {
  const trailer = new Uint8Array(signatureJson.byteLength + 8);
  trailer.set(signatureJson);
  const lengthOffset = signatureJson.byteLength;
  trailer[lengthOffset] = (signatureJson.byteLength >>> 24) & 0xff;
  trailer[lengthOffset + 1] = (signatureJson.byteLength >>> 16) & 0xff;
  trailer[lengthOffset + 2] = (signatureJson.byteLength >>> 8) & 0xff;
  trailer[lengthOffset + 3] = signatureJson.byteLength & 0xff;
  trailer.set(Uint8Array.of(0x4d, 0x4a, 0x4b, 0x53), lengthOffset + 4);

  const signed = new Uint8Array(binary.byteLength + trailer.byteLength);
  signed.set(binary);
  signed.set(trailer, binary.byteLength);
  return signed;
}

const PLAINTEXT = new TextEncoder().encode(
  "Authenticated V1 migration test data. ".repeat(90),
);

describe("MJKB V1 to V3 migration", () => {
  let owner: TestUser;
  let recipient: TestUser;
  let outsider: TestUser;

  beforeAll(async () => {
    [owner, recipient, outsider] = await Promise.all([
      createTestUser(),
      createTestUser(),
      createTestUser(),
    ]);
  }, 240_000);

  it(
    "authenticates a V1 source, writes V3 for the selected recipients, and records content/container hashes",
    async () => {
      const source = await buildLegacyV1Single(
        owner.encryptionIdentity,
        PLAINTEXT,
        "migrated-v1.txt",
        "text/plain",
      );

      const migrated = await MajikFile.migrateV1ToV3(source, {
        sourceIdentity: owner.identity,
        targetIdentity: owner.encryptionIdentity,
        userId: "v1-migration-test",
        recipients: [recipient.recipient],
      });

      expect(migrated.file.toBinaryBytes()[4]).toBe(3);
      expect(migrated.file.originalName).toBe("migrated-v1.txt");
      expect(migrated.file.mimeType).toBe("text/plain");
      expect(migrated.file.isSigned).toBe(false);
      expect(migrated.provenance).toMatchObject({
        sourceVersion: 1,
        targetVersion: 3,
        sourceArtifactSha256: sha256Hex(source),
        sourceContainerSha256: sha256Hex(source),
        sourcePlaintextSha256: sha256Hex(PLAINTEXT),
        targetContainerSha256: sha256Hex(migrated.file.toBinaryBytes()),
        sourceDecryption: "authenticated",
      });
      expect(migrated.provenance.sourceSignature).toMatchObject({
        attached: false,
        rawBytes: null,
        parsed: null,
        verification: "not-verified",
        scope: "source-container-only",
      });
      expect(migrated.file.fileHash).toBe(sha256Hex(PLAINTEXT));

      await expect(
        MajikFile.decrypt(migrated.file.toBinaryBytes(), owner.identity),
      ).resolves.toEqual(PLAINTEXT);
      await expect(
        MajikFile.decrypt(migrated.file.toBinaryBytes(), recipient.identity),
      ).resolves.toEqual(PLAINTEXT);
    },
    180_000,
  );

  it(
    "preserves the exact MJKS source-signature bytes without attaching or re-scoping them to the new V3 file",
    async () => {
      const source = await buildLegacyV1Single(
        owner.encryptionIdentity,
        PLAINTEXT,
        "signed-source-v1.txt",
        "text/plain",
      );
      const signature = await MajikSignature.v1.sign(source, owner.key, {
        contentType: "application/vnd.majikah.bundle",
      });
      const signatureBytes = new TextEncoder().encode(
        JSON.stringify(signature.toJSON()),
      );
      const signedSource = appendMjksSignature(source, signatureBytes);

      const migrated = await MajikFile.migrateV1ToV3(signedSource, {
        sourceIdentity: owner.identity,
        targetIdentity: owner.encryptionIdentity,
        userId: "v1-migration-signed-test",
      });

      expect(migrated.provenance.sourceArtifactSha256).toBe(sha256Hex(signedSource));
      expect(migrated.provenance.sourceContainerSha256).toBe(sha256Hex(source));
      expect(migrated.provenance.sourceSignature.attached).toBe(true);
      expect(migrated.provenance.sourceSignature.rawBytes).toEqual(signatureBytes);
      expect(migrated.provenance.sourceSignature.parsed?.toJSON()).toEqual(
        signature.toJSON(),
      );
      expect(migrated.provenance.sourceSignature.verification).toBe("not-verified");
      expect(migrated.provenance.sourceSignature.scope).toBe("source-container-only");
      expect(migrated.file.isSigned).toBe(false);
      expect(migrated.file.signature).toBeNull();
      await expect(
        MajikFile.decrypt(migrated.file.toBinaryBytes(), owner.identity),
      ).resolves.toEqual(PLAINTEXT);
    },
    180_000,
  );

  it(
    "does not create migrated output for a wrong key or modified V1 ciphertext",
    async () => {
      const source = await buildLegacyV1Single(
        owner.encryptionIdentity,
        PLAINTEXT,
      );
      await expect(
        MajikFile.migrateV1ToV3(source, {
          sourceIdentity: outsider.identity,
          targetIdentity: owner.encryptionIdentity,
          userId: "v1-migration-wrong-key",
        }),
      ).rejects.toThrow();

      const corrupted = source.slice();
      corrupted[corrupted.byteLength - 1] ^= 0x01;
      await expect(
        MajikFile.migrateV1ToV3(corrupted, {
          sourceIdentity: owner.identity,
          targetIdentity: owner.encryptionIdentity,
          userId: "v1-migration-tampered",
        }),
      ).rejects.toThrow();
    },
    180_000,
  );

  it(
    "rejects V2 and V3 inputs rather than silently changing the declared migration path",
    async () => {
      const v2 = await MajikFile.createV2({
        data: PLAINTEXT,
        userId: "v1-migration-version-guard",
        identity: owner.identity,
        originalName: "v2.txt",
        mimeType: "text/plain",
      });
      const v3 = await MajikFile.create({
        data: PLAINTEXT,
        userId: "v1-migration-version-guard",
        identity: owner.identity,
        originalName: "v3.txt",
        mimeType: "text/plain",
      });

      const options = {
        sourceIdentity: owner.identity,
        targetIdentity: owner.encryptionIdentity,
        userId: "v1-migration-version-guard",
      };
      await expect(
        MajikFile.migrateV1ToV3(v2.toBinaryBytes(), options),
      ).rejects.toThrow(/only accepts MJKB V1/);
      await expect(
        MajikFile.migrateV1ToV3(v3.toBinaryBytes(), options),
      ).rejects.toThrow(/only accepts MJKB V1/);
    },
    180_000,
  );
});
