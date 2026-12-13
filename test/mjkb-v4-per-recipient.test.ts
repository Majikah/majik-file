import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { describe, expect, it } from "vitest";
import type {
  MajikFileEncryptionIdentity,
  MajikFileIdentity,
  MajikFileRecipient,
} from "../src/core/types.js";
import {
  decryptMjkbV4PerRecipientContainer,
  encryptMjkbV4PerRecipientDistribution,
  type MjkbV4PerRecipientOutput,
} from "../src/protocol/v4/container.js";
import {
  encodeMjkbV4Metadata,
  parseMjkbV4Metadata,
} from "../src/protocol/v4/header.js";

interface TestIdentity {
  readonly publicIdentity: MajikFileEncryptionIdentity;
  readonly recipient: MajikFileRecipient;
  readonly fullIdentity: MajikFileIdentity;
}

interface CollectedDestination {
  readonly destination: WritableStream<Uint8Array>;
  readonly result: () => Uint8Array;
  readonly wasAborted: () => boolean;
}

function makeIdentity(name: string): TestIdentity {
  const pair = ml_kem768.keygen();
  const publicIdentity = {
    fingerprint: "account:" + name,
    publicKey: "did:majik:" + name,
    mlKemPublicKey: pair.publicKey,
  } as unknown as MajikFileEncryptionIdentity;
  return {
    publicIdentity,
    recipient: publicIdentity as unknown as MajikFileRecipient,
    fullIdentity: {
      ...publicIdentity,
      mlKemSecretKey: pair.secretKey,
    } as unknown as MajikFileIdentity,
  };
}

function collectDestination(): CollectedDestination {
  const chunks: Uint8Array[] = [];
  let aborted = false;
  const destination = new WritableStream<Uint8Array>({
    write(chunk) {
      chunks.push(chunk.slice());
    },
    abort() {
      aborted = true;
      chunks.length = 0;
    },
  });
  return {
    destination,
    result() {
      const length = chunks.reduce((total, chunk) => total + chunk.byteLength, 0);
      const output = new Uint8Array(length);
      let offset = 0;
      for (const chunk of chunks) {
        output.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return output;
    },
    wasAborted() {
      return aborted;
    },
  };
}

function createStagingSink(): {
  readonly sink: {
    write(bytes: Uint8Array): void;
    commit(): void;
    abort(reason: unknown): void;
  };
  readonly bytes: () => Uint8Array;
  readonly state: () => { committed: boolean; aborted: boolean };
} {
  const chunks: Uint8Array[] = [];
  let committed = false;
  let aborted = false;
  return {
    sink: {
      write(bytes) {
        chunks.push(bytes.slice());
      },
      commit() {
        committed = true;
      },
      abort() {
        aborted = true;
        chunks.length = 0;
      },
    },
    bytes() {
      const length = chunks.reduce((total, chunk) => total + chunk.byteLength, 0);
      const output = new Uint8Array(length);
      let offset = 0;
      for (const chunk of chunks) {
        output.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return output;
    },
    state() {
      return { committed, aborted };
    },
  };
}

function makeSource(bytes: Uint8Array): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      const first = Math.min(bytes.byteLength, 16_381);
      controller.enqueue(bytes.subarray(0, first));
      if (first < bytes.byteLength) {
        controller.enqueue(bytes.subarray(first, Math.min(bytes.byteLength, first + 31_117)));
      }
      const second = Math.min(bytes.byteLength, first + 31_117);
      if (second < bytes.byteLength) controller.enqueue(bytes.subarray(second));
      controller.close();
    },
  });
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  let difference = 0;
  for (let index = 0; index < left.byteLength; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function concatBytes(left: Uint8Array, right: Uint8Array): Uint8Array {
  const result = new Uint8Array(left.byteLength + right.byteLength);
  result.set(left, 0);
  result.set(right, left.byteLength);
  return result;
}

function parsedPayload(output: MjkbV4PerRecipientOutput) {
  return parseMjkbV4Metadata(
    output.metadata.headerBytes,
    output.metadata.payloadBytes,
  ).payload;
}

describe("MJKB V4 per-recipient distribution", () => {
  it("creates independently decryptable one-recipient containers with isolated cryptographic material", async () => {
    const owner = makeIdentity("owner");
    const alice = makeIdentity("alice");
    const bob = makeIdentity("bob");
    const plaintext = Uint8Array.from(
      { length: 210_123 },
      (_, index) => (index * 29 + Math.floor(index / 13)) & 0xff,
    );
    const destinations = new Map<string, CollectedDestination>();
    const generated32ByteValues: Uint8Array[] = [];
    let randomCounter = 0;
    const randomBytes = (length: number): Uint8Array => {
      const seed = randomCounter++;
      const bytes = Uint8Array.from(
        { length },
        (_, index) => (seed * 47 + index * 13 + 1) & 0xff,
      );
      if (length === 32) generated32ByteValues.push(bytes.slice());
      return bytes;
    };

    const distribution = await encryptMjkbV4PerRecipientDistribution(
      {
        owner: owner.publicIdentity,
        recipients: [alice.recipient, bob.recipient],
        file: {
          name: "distribution.bin",
          mimeType: "application/octet-stream",
          originalSize: BigInt(plaintext.byteLength),
        },
      },
      {
        sourceFactory: () => makeSource(plaintext),
        destinationFactory(participant) {
          const collected = collectDestination();
          destinations.set(participant.identityFingerprint, collected);
          return collected.destination;
        },
        cleanupOutput(output) {
          destinations.delete(output.participant.identityFingerprint);
        },
        randomBytes,
        concurrency: 2,
      },
    );

    expect(distribution.outputs).toHaveLength(3);
    expect(distribution.originalBytes).toBe(BigInt(plaintext.byteLength));
    expect(distribution.contentDigest).toHaveLength(32);
    expect(generated32ByteValues).toHaveLength(3);
    expect(new Set(generated32ByteValues.map(hex)).size).toBe(3);

    const payloads = distribution.outputs.map(parsedPayload);
    expect(payloads.map((payload) => payload.mode)).toEqual([
      "per-recipient",
      "per-recipient",
      "per-recipient",
    ]);
    expect(payloads.every((payload) => payload.recipients.length === 1)).toBe(true);
    expect(payloads.map((payload) => payload.recipients[0]!.identityFingerprint)).toEqual([
      owner.publicIdentity.fingerprint,
      alice.publicIdentity.fingerprint,
      bob.publicIdentity.fingerprint,
    ]);

    expect(new Set(payloads.map((payload) => hex(payload.containerId))).size).toBe(3);
    expect(
      new Set(distribution.outputs.map((output) => hex(output.metadata.header.nonceBase))).size,
    ).toBe(3);
    expect(
      new Set(
        payloads.map((payload) => hex(payload.recipients[0]!.wrapping.nonce)),
      ).size,
    ).toBe(3);
    expect(
      new Set(
        payloads.map((payload) => hex(payload.recipients[0]!.encapsulation)),
      ).size,
    ).toBe(3);

    const containers = distribution.outputs.map((output) =>
      destinations.get(output.participant.identityFingerprint)!.result(),
    );
    expect(new Set(containers.map(hex)).size).toBe(3);

    for (const identity of [owner, alice, bob]) {
      const collected = destinations.get(identity.publicIdentity.fingerprint)!;
      const staging = createStagingSink();
      const decrypted = await decryptMjkbV4PerRecipientContainer(
        collected.result(),
        staging.sink,
        identity.fullIdentity,
      );
      expect(decrypted.metadata.payload.mode).toBe("per-recipient");
      expect(decrypted.metadata.payload.recipients).toHaveLength(1);
      expect(equalBytes(staging.bytes(), plaintext)).toBe(true);
      expect(staging.state()).toEqual({ committed: true, aborted: false });
    }

    const unauthorized = createStagingSink();
    await expect(
      decryptMjkbV4PerRecipientContainer(
        destinations.get(alice.publicIdentity.fingerprint)!.result(),
        unauthorized.sink,
        bob.fullIdentity,
      ),
    ).rejects.toThrow();
    expect(unauthorized.state()).toEqual({ committed: false, aborted: true });
  });

  it("rejects a recipient wrapper transplanted into another container", async () => {
    const owner = makeIdentity("transplant-owner");
    const alice = makeIdentity("transplant-alice");
    const plaintext = Uint8Array.from({ length: 4_321 }, (_, index) => index & 0xff);
    const destinations = new Map<string, CollectedDestination>();
    const distribution = await encryptMjkbV4PerRecipientDistribution(
      {
        owner: owner.publicIdentity,
        recipients: [alice.recipient],
        file: {
          name: null,
          mimeType: null,
          originalSize: BigInt(plaintext.byteLength),
        },
      },
      {
        sourceFactory: () => plaintext,
        destinationFactory(participant) {
          const collected = collectDestination();
          destinations.set(participant.identityFingerprint, collected);
          return collected.destination;
        },
        cleanupOutput() {},
      },
    );

    const ownerOutput = distribution.outputs[0]!;
    const aliceOutput = distribution.outputs[1]!;
    const ownerPayload = parsedPayload(ownerOutput);
    const alicePayload = parsedPayload(aliceOutput);
    const replacementMetadata = encodeMjkbV4Metadata(
      aliceOutput.metadata.header.nonceBase,
      {
        ...alicePayload,
        recipients: ownerPayload.recipients,
      },
    );
    const aliceContainer = destinations.get(alice.publicIdentity.fingerprint)!.result();
    const transplanted = concatBytes(
      replacementMetadata.bytes,
      aliceContainer.subarray(aliceOutput.metadata.bytes.byteLength),
    );
    const staging = createStagingSink();

    await expect(
      decryptMjkbV4PerRecipientContainer(
        transplanted,
        staging.sink,
        owner.fullIdentity,
      ),
    ).rejects.toThrow();
    expect(staging.state()).toEqual({ committed: false, aborted: true });
  });

  it("cleans completed outputs when a later participant source cannot be opened", async () => {
    const owner = makeIdentity("cleanup-owner");
    const alice = makeIdentity("cleanup-alice");
    const plaintext = Uint8Array.of(1, 2, 3, 4, 5);
    const destinations = new Map<string, CollectedDestination>();
    const cleaned: string[] = [];

    await expect(
      encryptMjkbV4PerRecipientDistribution(
        {
          owner: owner.publicIdentity,
          recipients: [alice.recipient],
          file: {
            name: null,
            mimeType: null,
            originalSize: BigInt(plaintext.byteLength),
          },
        },
        {
          sourceFactory(participant) {
            if (participant.index === 1) throw new Error("source unavailable");
            return plaintext;
          },
          destinationFactory(participant) {
            const collected = collectDestination();
            destinations.set(participant.identityFingerprint, collected);
            return collected.destination;
          },
          cleanupOutput(output) {
            cleaned.push(output.participant.identityFingerprint);
            destinations.delete(output.participant.identityFingerprint);
          },
        },
      ),
    ).rejects.toThrow("source unavailable");

    expect(cleaned).toEqual([owner.publicIdentity.fingerprint]);
    expect(destinations.has(owner.publicIdentity.fingerprint)).toBe(false);
  });

  it("rejects mismatched source factories and rolls back every completed output", async () => {
    const owner = makeIdentity("mismatch-owner");
    const alice = makeIdentity("mismatch-alice");
    const ownerBytes = Uint8Array.of(1, 2, 3, 4);
    const aliceBytes = Uint8Array.of(4, 3, 2, 1);
    const cleaned: string[] = [];

    await expect(
      encryptMjkbV4PerRecipientDistribution(
        {
          owner: owner.publicIdentity,
          recipients: [alice.recipient],
          file: {
            name: null,
            mimeType: null,
            originalSize: 4n,
          },
        },
        {
          sourceFactory(participant) {
            return participant.isOwner ? ownerBytes : aliceBytes;
          },
          destinationFactory() {
            return collectDestination().destination;
          },
          cleanupOutput(output) {
            cleaned.push(output.participant.identityFingerprint);
          },
          concurrency: 1,
        },
      ),
    ).rejects.toThrow("different plaintext bytes");
    expect(cleaned).toContain(owner.publicIdentity.fingerprint);
    expect(cleaned).toContain(alice.publicIdentity.fingerprint);
  });

  it("cancels active writers and validates the concurrency ceiling", async () => {
    const owner = makeIdentity("cancel-owner");
    const plaintext = new Uint8Array(2 * 1024 * 1024);
    const controller = new AbortController();
    let destinationAborted = false;

    await expect(
      encryptMjkbV4PerRecipientDistribution(
        {
          owner: owner.publicIdentity,
          file: {
            name: null,
            mimeType: null,
            originalSize: BigInt(plaintext.byteLength),
          },
        },
        {
          sourceFactory: () => plaintext,
          destinationFactory() {
            return new WritableStream<Uint8Array>({
              write() {},
              abort() {
                destinationAborted = true;
              },
            });
          },
          cleanupOutput() {},
          signal: controller.signal,
          onRecipientProgress(_participant, progress) {
            if (progress.originalBytes > 0n) {
              controller.abort(new Error("cancel requested"));
            }
          },
        },
      ),
    ).rejects.toThrow("cancel requested");
    expect(destinationAborted).toBe(true);

    await expect(
      encryptMjkbV4PerRecipientDistribution(
        {
          owner: owner.publicIdentity,
          file: { name: null, mimeType: null, originalSize: 0n },
        },
        {
          sourceFactory: () => new Uint8Array(0),
          destinationFactory: () => collectDestination().destination,
          cleanupOutput() {},
          concurrency: 5,
        },
      ),
    ).rejects.toThrow("concurrency");
  });

  it("includes the owner in the ten-participant distribution", async () => {
    const participants = Array.from({ length: 10 }, (_, index) =>
      makeIdentity("ten-" + index),
    );
    const plaintext = Uint8Array.of(7, 8, 9);
    const distribution = await encryptMjkbV4PerRecipientDistribution(
      {
        owner: participants[0]!.publicIdentity,
        recipients: participants.slice(1).map((participant) => participant.recipient),
        file: {
          name: null,
          mimeType: null,
          originalSize: BigInt(plaintext.byteLength),
        },
      },
      {
        sourceFactory: () => plaintext,
        destinationFactory: () => collectDestination().destination,
        cleanupOutput() {},
        concurrency: 4,
      },
    );

    expect(distribution.outputs).toHaveLength(10);
    expect(distribution.outputs[0]!.participant.isOwner).toBe(true);
    expect(distribution.outputs.slice(1).every((output) => !output.participant.isOwner)).toBe(
      true,
    );
    expect(
      distribution.outputs.every((output) => parsedPayload(output).recipients.length === 1),
    ).toBe(true);
  });
});
