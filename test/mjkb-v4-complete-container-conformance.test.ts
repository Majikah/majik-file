import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { describe, expect, it } from "vitest";
import type { MajikFileIdentity } from "../src/core/types.js";
import { decryptMjkbV4SharedContainer } from "../src/protocol/v4/container.js";
import type { MjkbV4StagingSink } from "../src/protocol/v4/stream.js";

const vectors = JSON.parse(
  readFileSync(new URL("./fixtures/mjkb-v4/conformance-vectors.json", import.meta.url), "utf8"),
);
const vector = vectors.completeContainer;
const fromHex = (value: string) =>
  Uint8Array.from(value.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));
const toHex = (value: Uint8Array) =>
  Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join("");
const concat = (parts: readonly Uint8Array[]) => {
  const output = new Uint8Array(parts.reduce((total, part) => total + part.byteLength, 0));
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.byteLength;
  }
  return output;
};

function createStaging() {
  const chunks: Uint8Array[] = [];
  let committed = false;
  let aborted = false;
  const sink: MjkbV4StagingSink = {
    write(bytes) {
      chunks.push(bytes.slice());
    },
    commit() {
      committed = true;
    },
    abort() {
      chunks.length = 0;
      aborted = true;
    },
  };
  return {
    sink,
    bytes: () => concat(chunks),
    state: () => ({ committed, aborted }),
  };
}

function makeIdentity(kemKeypair: { publicKey: Uint8Array; secretKey: Uint8Array }): MajikFileIdentity {
  return {
    fingerprint: vector.identity.fingerprint,
    publicKey: vector.identity.publicKey,
    mlKemPublicKey: kemKeypair.publicKey,
    mlKemSecretKey: kemKeypair.secretKey,
  };
}

describe("complete shared MJKB V4 container conformance fixture", () => {
  it("decrypts the canonical full container using the deterministic valid ML-KEM identity", async () => {
    expect(vectors.fixtureVersion).toBe(3);
    expect(vector.format).toBe("majikah.mjkb-v4.complete-shared-container");
    expect(vector.testOnly).toBe(true);

    const kemKeypair = ml_kem768.keygen(fromHex(vector.identity.kemKeySeedHex));
    expect(toHex(kemKeypair.publicKey)).toBe(vector.identity.kemPublicKeyHex);
    const identity = makeIdentity(kemKeypair);
    const container = fromHex(vector.containerHex);
    const plaintext = fromHex(vector.plaintextHex);

    expect(container.byteLength).toBe(vector.containerByteLength);
    expect(
      createHash("sha256").update(container).digest("hex"),
    ).toBe(vector.containerSha256Hex);
    expect(toHex(container.subarray(0, 5))).toBe("4d4a4b4204");

    const staging = createStaging();
    const result = await decryptMjkbV4SharedContainer(container, staging.sink, identity);
    expect(result.metadata.payload.mode).toBe("shared");
    expect(result.metadata.payload.recipients).toHaveLength(1);
    expect(result.metadata.payload.file.originalSize).toBe(BigInt(plaintext.byteLength));
    expect(result.originalBytes).toBe(BigInt(plaintext.byteLength));
    expect(result.dataChunkCount).toBe(BigInt(vector.dataChunkCount));
    expect(toHex(result.contentDigest)).toBe(vector.contentDigestHex);
    expect(toHex(staging.bytes())).toBe(vector.plaintextHex);
    expect(staging.state()).toEqual({ committed: true, aborted: false });

    kemKeypair.secretKey.fill(0);
  });

  it("rejects wrapper, data-record, and final-manifest tampering without publishing plaintext", async () => {
    const container = fromHex(vector.containerHex);
    const kemKeypair = ml_kem768.keygen(fromHex(vector.identity.kemKeySeedHex));
    const identity = makeIdentity(kemKeypair);

    for (const field of [
      "wrapperCiphertext",
      "dataCiphertext",
      "manifestCiphertext",
    ] as const) {
      const offset = vector.offsets[field] as number;
      expect(offset).toBeGreaterThan(0);
      const tampered = container.slice();
      tampered[offset] ^= 0x01;

      const staging = createStaging();
      await expect(
        decryptMjkbV4SharedContainer(tampered, staging.sink, identity),
      ).rejects.toThrow();
      expect(staging.state()).toEqual({ committed: false, aborted: true });
      expect(staging.bytes()).toHaveLength(0);
    }

    const trailing = new Uint8Array(container.byteLength + 1);
    trailing.set(container);
    trailing[trailing.byteLength - 1] = 0x00;
    const trailingStage = createStaging();
    await expect(
      decryptMjkbV4SharedContainer(trailing, trailingStage.sink, identity),
    ).rejects.toThrow();
    expect(trailingStage.state()).toEqual({ committed: false, aborted: true });
    expect(trailingStage.bytes()).toHaveLength(0);

    kemKeypair.secretKey.fill(0);
  });

  it("rejects a mismatched local ML-KEM keypair for the same account identity", async () => {
    const seed = fromHex(vector.identity.kemKeySeedHex);
    seed[0] ^= 0x80;
    const wrongKeypair = ml_kem768.keygen(seed);
    const wrongIdentity = makeIdentity(wrongKeypair);
    const staging = createStaging();

    await expect(
      decryptMjkbV4SharedContainer(
        fromHex(vector.containerHex),
        staging.sink,
        wrongIdentity,
      ),
    ).rejects.toThrow();
    expect(staging.state()).toEqual({ committed: false, aborted: true });
    expect(staging.bytes()).toHaveLength(0);

    seed.fill(0);
    wrongKeypair.secretKey.fill(0);
  });
});
