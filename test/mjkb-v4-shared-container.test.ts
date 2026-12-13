import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { describe, expect, it } from "vitest";
import type {
  MajikFileEncryptionIdentity,
  MajikFileIdentity,
  MajikFileRecipient,
} from "../src/core/types.js";
import {
  decryptMjkbV4SharedContainer,
  encryptMjkbV4SharedContainer,
} from "../src/protocol/v4/container.js";

interface TestIdentity {
  readonly publicIdentity: MajikFileEncryptionIdentity;
  readonly recipient: MajikFileRecipient;
  readonly fullIdentity: MajikFileIdentity;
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

function collectDestination(): {
  readonly destination: WritableStream<Uint8Array>;
  readonly result: () => Uint8Array;
} {
  const chunks: Uint8Array[] = [];
  const destination = new WritableStream<Uint8Array>({
    write(chunk) {
      chunks.push(chunk.slice());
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

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  let difference = 0;
  for (let index = 0; index < left.byteLength; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

describe("MJKB V4 complete shared container", () => {
  it("encodes one shared ciphertext that owner and every authorized recipient can decrypt", async () => {
    const owner = makeIdentity("owner");
    const alice = makeIdentity("alice");
    const bob = makeIdentity("bob");
    const plaintext = new Uint8Array(180_000);
    for (let index = 0; index < plaintext.byteLength; index += 1) {
      plaintext[index] = (index * 19 + Math.floor(index / 11)) & 0xff;
    }

    const output = collectDestination();
    const encrypted = await encryptMjkbV4SharedContainer(
      plaintext,
      output.destination,
      {
        owner: owner.publicIdentity,
        recipients: [bob.recipient, alice.recipient],
        file: {
          name: "shared.bin",
          mimeType: "application/octet-stream",
          originalSize: BigInt(plaintext.byteLength),
        },
      },
      { compressionApplied: true },
    );
    const container = output.result();
    expect(container.subarray(0, 5)).toEqual(
      Uint8Array.of(0x4d, 0x4a, 0x4b, 0x42, 0x04),
    );
    expect(encrypted.originalBytes).toBe(BigInt(plaintext.byteLength));
    expect(encrypted.transformedStreamBytes).toBeGreaterThan(0n);
    expect(encrypted.metadata.payloadBytes.byteLength).toBeGreaterThan(0);

    for (const identity of [owner.fullIdentity, alice.fullIdentity, bob.fullIdentity]) {
      const staging = createStagingSink();
      const result = await decryptMjkbV4SharedContainer(
        container,
        staging.sink,
        identity,
      );
      expect(result.metadata.payload.mode).toBe("shared");
      expect(result.metadata.payload.recipients).toHaveLength(3);
      expect(equalBytes(staging.bytes(), plaintext)).toBe(true);
      expect(staging.state()).toEqual({ committed: true, aborted: false });
    }
  });

  it("rejects an unauthorized identity and aborts staged publication", async () => {
    const owner = makeIdentity("owner");
    const recipient = makeIdentity("recipient");
    const outsider = makeIdentity("outsider");
    const plaintext = Uint8Array.from({ length: 1024 }, (_, index) => index & 0xff);
    const output = collectDestination();

    await encryptMjkbV4SharedContainer(
      plaintext,
      output.destination,
      {
        owner: owner.publicIdentity,
        recipients: [recipient.recipient],
        file: { name: null, mimeType: null, originalSize: BigInt(plaintext.byteLength) },
      },
    );

    const staging = createStagingSink();
    await expect(
      decryptMjkbV4SharedContainer(output.result(), staging.sink, outsider.fullIdentity),
    ).rejects.toMatchObject({ code: "DECRYPTION_FAILED" });
    expect(staging.state()).toEqual({ committed: false, aborted: false });
    expect(staging.bytes()).toHaveLength(0);
  });

  it("aborts staged plaintext after an authenticated-stream tamper", async () => {
    const owner = makeIdentity("owner");
    const plaintext = Uint8Array.from({ length: 4096 }, (_, index) => (index * 7) & 0xff);
    const output = collectDestination();
    await encryptMjkbV4SharedContainer(
      plaintext,
      output.destination,
      {
        owner: owner.publicIdentity,
        file: { name: "tamper.bin", mimeType: null, originalSize: BigInt(plaintext.byteLength) },
      },
    );
    const tampered = output.result();
    tampered[tampered.byteLength - 1] ^= 0x01;
    const staging = createStagingSink();
    await expect(
      decryptMjkbV4SharedContainer(tampered, staging.sink, owner.fullIdentity),
    ).rejects.toThrow();
    expect(staging.state()).toEqual({ committed: false, aborted: true });
    expect(staging.bytes()).toHaveLength(0);
  });

  it("supports incremental source and destination streams instead of requiring a full container buffer", async () => {
    const owner = makeIdentity("owner");
    const plaintext = Uint8Array.from({ length: 12_345 }, (_, index) => (index * 3) & 0xff);
    const source = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(plaintext.subarray(0, 1234));
        controller.enqueue(plaintext.subarray(1234, 8901));
        controller.enqueue(plaintext.subarray(8901));
        controller.close();
      },
    });
    const output = collectDestination();
    await encryptMjkbV4SharedContainer(
      source,
      output.destination,
      {
        owner: owner.publicIdentity,
        file: { name: null, mimeType: null, originalSize: BigInt(plaintext.byteLength) },
      },
    );

    const container = output.result();
    const chunks = [
      container.subarray(0, 3),
      container.subarray(3, 19),
      container.subarray(19, 257),
      container.subarray(257),
    ];
    const streamedContainer = new ReadableStream<Uint8Array>({
      start(controller) {
        for (const chunk of chunks) controller.enqueue(chunk);
        controller.close();
      },
    });
    const staging = createStagingSink();
    await decryptMjkbV4SharedContainer(
      streamedContainer,
      staging.sink,
      owner.fullIdentity,
    );
    expect(equalBytes(staging.bytes(), plaintext)).toBe(true);
    expect(staging.state()).toEqual({ committed: true, aborted: false });
  });
});
