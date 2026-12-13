import { beforeAll, describe, expect, it } from "vitest";
import { MajikFile } from "../src/majik-file";
import { getTestKey } from "./helpers/crypto";
import {
  buildLegacyV1Group,
  buildLegacyV1Single,
} from "./helpers/legacy-mjkb";
import type {
  MajikFileEncryptionIdentity,
  MajikFileIdentity,
  MajikFileRecipient,
} from "../src/core/types";
import {
  inspectMjkbWithProtocol,
} from "../src/protocol/protocol-dispatcher";
import {
  encryptMjkbV4SharedContainer,
} from "../src/protocol/v4/container";

interface TestUser {
  readonly identity: MajikFileIdentity;
  readonly encryptionIdentity: MajikFileEncryptionIdentity;
  readonly recipient: MajikFileRecipient;
}

function makeTestUser(key: Awaited<ReturnType<typeof getTestKey>>): TestUser {
  if (!key.mlKemSecretKey) throw new Error("Test key has no ML-KEM secret key");
  const identity: MajikFileIdentity = {
    publicKey: key.publicKeyBase64,
    fingerprint: key.fingerprint,
    mlKemPublicKey: key.mlKemPublicKey,
    mlKemSecretKey: key.mlKemSecretKey,
  };
  const encryptionIdentity: MajikFileEncryptionIdentity = {
    publicKey: key.publicKeyBase64,
    fingerprint: key.fingerprint,
    mlKemPublicKey: key.mlKemPublicKey,
  };
  return {
    identity,
    encryptionIdentity,
    recipient: {
      publicKey: key.publicKeyBase64,
      fingerprint: key.fingerprint,
      mlKemPublicKey: key.mlKemPublicKey,
    },
  };
}

function collectDestination(): {
  readonly destination: WritableStream<Uint8Array>;
  readonly bytes: () => Uint8Array;
} {
  const chunks: Uint8Array[] = [];
  return {
    destination: new WritableStream<Uint8Array>({
      write(chunk) {
        chunks.push(chunk.slice());
      },
    }),
    bytes() {
      const length = chunks.reduce((total, chunk) => total + chunk.byteLength, 0);
      const result = new Uint8Array(length);
      let offset = 0;
      for (const chunk of chunks) {
        result.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return result;
    },
  };
}

function appendMjksTrailer(binary: Uint8Array): Uint8Array {
  const signature = new TextEncoder().encode("{}");
  const output = new Uint8Array(binary.byteLength + signature.byteLength + 8);
  output.set(binary, 0);
  output.set(signature, binary.byteLength);
  const lengthOffset = binary.byteLength + signature.byteLength;
  output[lengthOffset] = 0;
  output[lengthOffset + 1] = 0;
  output[lengthOffset + 2] = 0;
  output[lengthOffset + 3] = signature.byteLength;
  output.set(Uint8Array.of(0x4d, 0x4a, 0x4b, 0x53), lengthOffset + 4);
  return output;
}

describe("version-neutral MJKB inspection", () => {
  let owner: TestUser;
  let recipient: TestUser;
  const plaintext = new TextEncoder().encode(
    "Metadata inspection does not require a private key. ".repeat(12),
  );

  beforeAll(async () => {
    const [ownerKey, recipientKey] = await Promise.all([
      getTestKey(),
      getTestKey(),
    ]);
    owner = makeTestUser(ownerKey);
    recipient = makeTestUser(recipientKey);
  }, 180_000);

  it("inspects V1 single-recipient metadata without a private key", async () => {
    const binary = await buildLegacyV1Single(
      owner.encryptionIdentity,
      plaintext,
      "inspection-v1.txt",
      "text/plain",
    );

    const inspected = inspectMjkbWithProtocol(binary);
    expect(inspected).toMatchObject({
      version: 1,
      payloadEncoding: "json",
      distributionMode: "single",
      file: {
        name: "inspection-v1.txt",
        mimeType: "text/plain",
        originalSize: null,
      },
      compression: {
        applied: null,
        algorithm: null,
      },
      cryptographicIntegrity: "not-verified",
    });
    expect(inspected.recipients).toHaveLength(1);
    expect(inspected.recipients[0]!.identityFingerprint).toBeNull();
    expect(inspected.encryptedBodyBytes).toBeGreaterThan(0);
  }, 120_000);

  it("reports known account fingerprints for V1 group recipients", async () => {
    const binary = await buildLegacyV1Group(
      owner.encryptionIdentity,
      [recipient.recipient],
      plaintext,
    );
    const inspected = await MajikFile.inspect(binary);

    expect(inspected.version).toBe(1);
    expect(inspected.distributionMode).toBe("group");
    expect(inspected.recipients.map((entry) => entry.identityFingerprint)).toEqual([
      owner.identity.fingerprint,
      recipient.identity.fingerprint,
    ]);
    expect(inspected.signatureAttached).toBe(false);
  }, 120_000);

  it("inspects V2 whole-buffer metadata and compression fields", async () => {
    const file = await MajikFile.createV2({
      data: plaintext,
      userId: "inspection-v2",
      identity: owner.identity,
      recipients: [recipient.recipient],
      originalName: "inspection-v2.txt",
      mimeType: "text/plain",
    });

    const inspected = await MajikFile.inspect(file.toBinaryBytes());
    expect(inspected.version).toBe(2);
    expect(inspected.payloadEncoding).toBe("json");
    expect(inspected.distributionMode).toBe("group");
    expect(inspected.recipients).toHaveLength(2);
    expect(typeof inspected.compression.applied).toBe("boolean");
    expect(inspected.compression.chunkSize).toBeNull();
    expect(inspected.file.originalSize).toBeNull();
  }, 120_000);

  it("inspects V3 streaming metadata without running the stream decryptor", async () => {
    const file = await MajikFile.createV3({
      data: plaintext,
      userId: "inspection-v3",
      identity: owner.identity,
      recipients: [recipient.recipient],
      originalName: "inspection-v3.txt",
      mimeType: "text/plain",
    });

    const inspected = await MajikFile.inspect(file.toBinaryBytes());
    expect(inspected.version).toBe(3);
    expect(inspected.distributionMode).toBe("group");
    expect(inspected.recipients).toHaveLength(2);
    expect(inspected.compression.chunkSize).toBeGreaterThan(0);
    expect(inspected.compression.streamSuite).toBeTruthy();
    expect(inspected.cryptographicIntegrity).toBe("not-verified");
  }, 120_000);

  it("inspects V4 CBOR metadata for shared mode and preserves the public KEM identity fields", async () => {
    const output = collectDestination();
    await encryptMjkbV4SharedContainer(
      plaintext,
      output.destination,
      {
        owner: owner.encryptionIdentity,
        recipients: [recipient.recipient],
        file: {
          name: "inspection-v4.bin",
          mimeType: "application/octet-stream",
          originalSize: BigInt(plaintext.byteLength),
        },
      },
    );

    const inspected = await MajikFile.inspect(new Blob([output.bytes()]));
    expect(inspected.version).toBe(4);
    expect(inspected.payloadEncoding).toBe("cbor");
    expect(inspected.distributionMode).toBe("shared");
    expect(inspected.file).toEqual({
      name: "inspection-v4.bin",
      mimeType: "application/octet-stream",
      originalSize: BigInt(plaintext.byteLength),
    });
    expect(inspected.recipients).toHaveLength(2);
    expect(inspected.recipients[0]!.identityPublicKey).toBeTruthy();
    expect(inspected.recipients[0]!.kemKeyId).toBe("pq:ml-kem-768");
    expect(inspected.recipients[0]!.kemKeyFingerprint).toHaveLength(32);
    expect(inspected.suiteId).toBeTruthy();
    expect(inspected.containerId).toHaveLength(16);
    expect(inspected.cryptographicIntegrity).toBe("not-verified");
  }, 120_000);

  it("recognizes an MJKS trailer without claiming to verify its signature", async () => {
    const file = await MajikFile.createV3({
      data: plaintext,
      userId: "inspection-signed",
      identity: owner.identity,
      originalName: "inspection-signed.txt",
      mimeType: "text/plain",
    });
    const signedBytes = appendMjksTrailer(file.toBinaryBytes());
    const inspected = await MajikFile.inspect(new Blob([signedBytes]));

    expect(inspected.version).toBe(3);
    expect(inspected.signatureAttached).toBe(true);
    expect(inspected.cryptographicIntegrity).toBe("not-verified");
  }, 120_000);

  it("rejects malformed MJKS trailer lengths and malformed V4 metadata", async () => {
    const file = await MajikFile.create({
      data: plaintext,
      userId: "inspection-malformed",
      identity: owner.identity,
      originalName: "inspection-malformed.txt",
      mimeType: "text/plain",
    });
    const binary = file.toBinaryBytes();
    const malformedTrailer = new Uint8Array(binary.byteLength + 8);
    malformedTrailer.set(binary);
    malformedTrailer[binary.byteLength] = 0xff;
    malformedTrailer[binary.byteLength + 1] = 0xff;
    malformedTrailer[binary.byteLength + 2] = 0xff;
    malformedTrailer[binary.byteLength + 3] = 0xff;
    malformedTrailer.set(
      Uint8Array.of(0x4d, 0x4a, 0x4b, 0x53),
      binary.byteLength + 4,
    );
    await expect(MajikFile.inspect(malformedTrailer)).rejects.toThrow(/MJKS trailer/);

    const invalidVersion = Uint8Array.of(0x4d, 0x4a, 0x4b, 0x42, 0x7f);
    expect(() => inspectMjkbWithProtocol(invalidVersion)).toThrow(/Unsupported/);
  }, 120_000);
});
