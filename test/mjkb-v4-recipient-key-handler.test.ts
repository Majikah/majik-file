import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { beforeAll, describe, expect, it } from "vitest";
import type {
  MajikFileEncryptionIdentity,
  MajikFileIdentity,
  MajikFileRecipient,
} from "../src/core/types.js";
import { MjkbV4RecipientKeyHandler } from "../src/protocol/v4/recipient-key-handler.js";

function makeIdentity(name: string): {
  readonly publicIdentity: MajikFileEncryptionIdentity;
  readonly recipient: MajikFileRecipient;
  readonly fullIdentity: MajikFileIdentity;
} {
  const keyPair = ml_kem768.keygen();
  const publicIdentity = {
    fingerprint: "account:" + name,
    publicKey: "did:majik:" + name,
    mlKemPublicKey: keyPair.publicKey,
  } as unknown as MajikFileEncryptionIdentity;
  const fullIdentity = {
    ...publicIdentity,
    mlKemSecretKey: keyPair.secretKey,
  } as unknown as MajikFileIdentity;
  return {
    publicIdentity,
    recipient: publicIdentity as unknown as MajikFileRecipient,
    fullIdentity,
  };
}

describe("MJKB V4 recipient key orchestration", () => {
  let handler: MjkbV4RecipientKeyHandler;

  beforeAll(() => {
    handler = new MjkbV4RecipientKeyHandler();
  });

  it("creates one shared CEK with an independently authenticated wrapper per explicit participant", async () => {
    const owner = makeIdentity("z-owner");
    const alice = makeIdentity("alice");
    const bob = makeIdentity("bob");
    const ownerSecretBefore = owner.fullIdentity.mlKemSecretKey.slice();
    const prepared = await handler.prepareShared({
      owner: owner.publicIdentity,
      recipients: [bob.recipient, alice.recipient],
    });

    try {
      expect(prepared.mode).toBe("shared");
      expect(prepared.suiteId).toContain("suite:mjkb-v4-");
      expect(prepared.containerId).toHaveLength(16);
      expect(prepared.contentKey).toHaveLength(32);
      expect(prepared.recipients).toHaveLength(3);
      expect(prepared.recipients.map((entry) => entry.identityFingerprint)).toEqual([
        "account:alice",
        "account:bob",
        "account:z-owner",
      ]);
      expect(
        new Set(prepared.recipients.map((entry) => Array.from(entry.encapsulation).join(","))).size,
      ).toBe(3);
      expect(prepared.recipients.every((entry) => entry.wrapping.nonce.length === 12)).toBe(true);
      expect(prepared.recipients.every((entry) => entry.wrapping.ciphertext.length === 48)).toBe(true);

      const [ownerCek, aliceCek, bobCek] = await Promise.all([
        handler.unwrapRecipient(prepared, owner.fullIdentity),
        handler.unwrapRecipient(prepared, alice.fullIdentity),
        handler.unwrapRecipient(prepared, bob.fullIdentity),
      ]);
      try {
        expect(ownerCek).toEqual(prepared.contentKey);
        expect(aliceCek).toEqual(prepared.contentKey);
        expect(bobCek).toEqual(prepared.contentKey);
        expect(owner.fullIdentity.mlKemSecretKey).toEqual(ownerSecretBefore);
      } finally {
        ownerCek.fill(0);
        aliceCek.fill(0);
        bobCek.fill(0);
      }
    } finally {
      prepared.destroy();
    }
    expect(Array.from(prepared.contentKey).every((byte) => byte === 0)).toBe(true);
  });

  it("zeroizes transient random-source buffers after cloning generated material", async () => {
    const owner = makeIdentity("random-source-owner");
    const allocated: Uint8Array[] = [];
    let nextValue = 0x51;
    const randomBytes = (length: number): Uint8Array => {
      const bytes = new Uint8Array(length).fill(nextValue++);
      allocated.push(bytes);
      return bytes;
    };
    const testHandler = new MjkbV4RecipientKeyHandler({ randomBytes });
    const prepared = await testHandler.prepareShared({ owner: owner.publicIdentity });

    try {
      expect(allocated).toHaveLength(3);
      expect(allocated.every((bytes) => bytes.every((byte) => byte === 0))).toBe(true);
      expect(prepared.containerId.every((byte) => byte === 0x51)).toBe(true);
      expect(prepared.contentKey.every((byte) => byte === 0x52)).toBe(true);
    } finally {
      prepared.destroy();
    }
  });

  it("hides ML-KEM implicit-rejection and wrapper failures behind one decryption error", async () => {
    const owner = makeIdentity("implicit-rejection-owner");
    const prepared = await handler.prepareShared({ owner: owner.publicIdentity });
    const recipient = prepared.recipients[0]!;
    try {
      const tamperedWrapper = {
        ...prepared,
        recipients: [{
          ...recipient,
          wrapping: {
            ...recipient.wrapping,
            ciphertext: recipient.wrapping.ciphertext.slice(),
          },
        }],
      };
      tamperedWrapper.recipients[0]!.wrapping.ciphertext[0] ^= 0x01;

      const invalidEncapsulation = {
        ...prepared,
        recipients: [{
          ...recipient,
          encapsulation: recipient.encapsulation.slice(),
        }],
      };
      invalidEncapsulation.recipients[0]!.encapsulation[0] ^= 0x01;

      const wrapperError = await handler.unwrapRecipient(
        tamperedWrapper,
        owner.fullIdentity,
      ).then(() => null, (error: unknown) => error);
      const decapsulationError = await handler.unwrapRecipient(
        invalidEncapsulation,
        owner.fullIdentity,
      ).then(() => null, (error: unknown) => error);

      expect(wrapperError).toMatchObject({
        code: "DECRYPTION_FAILED",
        message: "Unable to unwrap the MJKB V4 content key for this identity",
      });
      expect(decapsulationError).toMatchObject({
        code: "DECRYPTION_FAILED",
        message: (wrapperError as Error).message,
      });
    } finally {
      prepared.destroy();
    }
  });

  it("rejects duplicate account identities and duplicate KEM public keys before wrapping", async () => {
    const owner = makeIdentity("owner");
    const another = makeIdentity("another");
    await expect(
      handler.prepareShared({ owner: owner.publicIdentity, recipients: [owner.recipient] }),
    ).rejects.toThrow(/Duplicate MJKB V4 recipient identity fingerprint/);

    const duplicateKem = {
      ...another.recipient,
      mlKemPublicKey: owner.publicIdentity.mlKemPublicKey,
    } as MajikFileRecipient;
    await expect(
      handler.prepareShared({ owner: owner.publicIdentity, recipients: [duplicateKem] }),
    ).rejects.toThrow(/Duplicate MJKB V4 recipient KEM public-key fingerprint/);
  });

  it("rejects a changed account public identity and a mismatched local KEM public key", async () => {
    const owner = makeIdentity("owner");
    const prepared = await handler.prepareShared({ owner: owner.publicIdentity });
    try {
      await expect(
        handler.unwrapRecipient(prepared, {
          ...owner.fullIdentity,
          publicKey: "did:majik:other",
        } as MajikFileIdentity),
      ).rejects.toMatchObject({ code: "DECRYPTION_FAILED" });

      const unrelated = makeIdentity("unrelated");
      await expect(
        handler.unwrapRecipient(prepared, {
          ...owner.fullIdentity,
          mlKemPublicKey: unrelated.fullIdentity.mlKemPublicKey,
        } as MajikFileIdentity),
      ).rejects.toMatchObject({ code: "DECRYPTION_FAILED" });
    } finally {
      prepared.destroy();
    }
  });

  it("rejects a tampered wrapper and a wrapper transplanted to another container ID", async () => {
    const owner = makeIdentity("owner");
    const prepared = await handler.prepareShared({ owner: owner.publicIdentity });
    const recipient = prepared.recipients[0]!;
    try {
      const tampered = {
        ...prepared,
        recipients: [{
          ...recipient,
          wrapping: {
            ...recipient.wrapping,
            ciphertext: recipient.wrapping.ciphertext.slice(),
          },
        }],
      };
      tampered.recipients[0]!.wrapping.ciphertext[0] ^= 0x01;
      await expect(
        handler.unwrapRecipient(tampered, owner.fullIdentity),
      ).rejects.toMatchObject({ code: "DECRYPTION_FAILED" });

      const transplanted = { ...prepared, containerId: prepared.containerId.slice() };
      transplanted.containerId[0] ^= 0x01;
      await expect(
        handler.unwrapRecipient(transplanted, owner.fullIdentity),
      ).rejects.toMatchObject({ code: "DECRYPTION_FAILED" });
    } finally {
      prepared.destroy();
    }
  });

  it("requires the owner explicitly and enforces the schema recipient bound", async () => {
    await expect(handler.prepareShared(undefined as never)).rejects.toThrow(
      /explicit owner identity/,
    );
    const owner = makeIdentity("owner");
    const recipients = Array.from({ length: 33 }, (_, index) => ({
      fingerprint: "account:recipient-" + index,
      publicKey: "did:majik:recipient-" + index,
      mlKemPublicKey: new Uint8Array(1184),
    } as unknown as MajikFileRecipient));
    await expect(
      handler.prepareShared({ owner: owner.publicIdentity, recipients }),
    ).rejects.toThrow(/between 1 and 33 participants/);
  });
});
