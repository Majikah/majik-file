import {
  beforeAll,
  describe,
  expect,
  it,
} from "vitest";
import { MajikFile } from "../src/majik-file";
import { decodeMjkb, isMjkbGroupPayload } from "../src/core/mjkb-codec";
import {
  MJKB_VERSION_LEGACY,
  MJKB_VERSION_V2,
} from "../src/core/crypto/constants";
import type {
  MajikFileEncryptionIdentity,
  MajikFileIdentity,
  MajikFileRecipient,
} from "../src/core/types";
import type { MajikKey } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto";
import {
  buildLegacyV1Group,
  buildLegacyV1Single,
} from "./helpers/legacy-mjkb";

interface TestUser {
  key: MajikKey;
  identity: MajikFileIdentity;
  encryptionIdentity: MajikFileEncryptionIdentity;
  recipient: MajikFileRecipient;
}

async function createTestUser(): Promise<TestUser> {
  const key = await getTestKey();
  const mlKemSecretKey = key.mlKemSecretKey;
  if (!mlKemSecretKey) throw new Error("Test Majik Key has no ML-KEM secret key");

  const identity: MajikFileIdentity = {
    publicKey: key.publicKeyBase64,
    fingerprint: key.fingerprint,
    mlKemPublicKey: key.mlKemPublicKey,
    mlKemSecretKey,
  };

  const encryptionIdentity: MajikFileEncryptionIdentity = {
    publicKey: key.publicKeyBase64,
    fingerprint: key.fingerprint,
    mlKemPublicKey: key.mlKemPublicKey,
  };

  const recipient: MajikFileRecipient = {
    publicKey: key.publicKeyBase64,
    fingerprint: key.fingerprint,
    mlKemPublicKey: key.mlKemPublicKey,
  };

  return { key, identity, encryptionIdentity, recipient };
}

const PLAINTEXT = new TextEncoder().encode(
  "Legacy MJKB compatibility test payload. ".repeat(120),
);

describe("MJKB legacy compatibility baseline", () => {
  let alice: TestUser;
  let bob: TestUser;
  let charlie: TestUser;

  beforeAll(async () => {
    [alice, bob, charlie] = await Promise.all([
      createTestUser(),
      createTestUser(),
      createTestUser(),
    ]);
  }, 180_000);

  describe("V1 JSON payload reader", () => {
    it(
      "decrypts a V1 single-recipient file using the legacy c-field and MIME compression inference",
      async () => {
        const binary = await buildLegacyV1Single(
          alice.encryptionIdentity,
          PLAINTEXT,
        );

        const decoded = decodeMjkb(binary);
        expect(decoded.version).toBe(MJKB_VERSION_LEGACY);
        expect("c" in decoded.payload).toBe(true);
        expect("z" in decoded.payload).toBe(false);

        await expect(MajikFile.decrypt(binary, alice.identity)).resolves.toEqual(
          PLAINTEXT,
        );
      },
      120_000,
    );

    it(
      "decrypts a V1 group file for the owner and each named recipient, but rejects an outsider",
      async () => {
        const binary = await buildLegacyV1Group(
          alice.encryptionIdentity,
          [bob.recipient],
          PLAINTEXT,
        );

        const decoded = decodeMjkb(binary);
        expect(decoded.version).toBe(MJKB_VERSION_LEGACY);
        expect(isMjkbGroupPayload(decoded.payload)).toBe(true);
        if (isMjkbGroupPayload(decoded.payload)) {
          expect(decoded.payload.keys).toHaveLength(2);
        }

        await expect(MajikFile.decrypt(binary, alice.identity)).resolves.toEqual(
          PLAINTEXT,
        );
        await expect(MajikFile.decrypt(binary, bob.identity)).resolves.toEqual(
          PLAINTEXT,
        );
        await expect(
          MajikFile.decrypt(binary, charlie.identity),
        ).rejects.toThrow();
      },
      120_000,
    );
  });

  describe("V2 whole-buffer compatibility writer and reader", () => {
    it(
      "round-trips a V2 group file for the owner and recipient",
      async () => {
        const file = await MajikFile.createV2({
          data: PLAINTEXT,
          userId: "legacy-compatibility-test",
          identity: alice.identity,
          recipients: [bob.recipient],
          originalName: "legacy-v2-group.txt",
          mimeType: "text/plain",
        });

        const binary = file.toBinaryBytes();
        expect(binary[4]).toBe(MJKB_VERSION_V2);

        await expect(MajikFile.decrypt(binary, alice.identity)).resolves.toEqual(
          PLAINTEXT,
        );
        await expect(MajikFile.decrypt(binary, bob.identity)).resolves.toEqual(
          PLAINTEXT,
        );
        await expect(
          MajikFile.decrypt(binary, charlie.identity),
        ).rejects.toThrow();
      },
      120_000,
    );
  });
});
