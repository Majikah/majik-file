import { beforeAll, describe, expect, it, vi } from "vitest";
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
import {
  decryptMjkbV4SharedContainer,
} from "../src/protocol/v4/container.js";
import { isRecoverableMemoryPressure } from "../src/protocol/migration/streaming.js";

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

function createDestination() {
  const chunks: Uint8Array[] = [];
  let committed = false;
  let aborted = false;
  return {
    sink: {
      write(bytes: Uint8Array) {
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
      const total = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
      const result = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        result.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return result;
    },
    state() {
      return { committed, aborted, writes: chunks.length };
    },
  };
}

function appendMjksSignature(binary: Uint8Array, signatureJson: Uint8Array): Uint8Array {
  const trailer = new Uint8Array(signatureJson.byteLength + 8);
  trailer.set(signatureJson);
  new DataView(trailer.buffer).setUint32(signatureJson.byteLength, signatureJson.byteLength, false);
  trailer.set(Uint8Array.of(0x4d, 0x4a, 0x4b, 0x53), signatureJson.byteLength + 4);
  const result = new Uint8Array(binary.byteLength + trailer.byteLength);
  result.set(binary);
  result.set(trailer, binary.byteLength);
  return result;
}

async function decryptMigratedV4(
  bytes: Uint8Array,
  identity: MajikFileIdentity,
  expected: Uint8Array,
): Promise<void> {
  const chunks: Uint8Array[] = [];
  let committed = false;
  let aborted = false;
  const result = await decryptMjkbV4SharedContainer(
    bytes,
    {
      write(chunk) { chunks.push(chunk.slice()); },
      commit() { committed = true; },
      abort() { aborted = true; chunks.length = 0; },
    },
    identity,
  );
  const total = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
  const plaintext = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    plaintext.set(chunk, offset);
    offset += chunk.byteLength;
  }
  expect(result.metadata.payload.mode).toBe("shared");
  expect(committed).toBe(true);
  expect(aborted).toBe(false);
  expect(plaintext).toEqual(expected);
}

const PLAINTEXT = new TextEncoder().encode(
  "Streaming migration must authenticate the source before destination commit. ".repeat(2000),
);
const NAME = "adaptive-migration.txt";
const MIME = "text/plain";

describe("adaptive V3-to-V4 migration", () => {
  let owner: TestUser;
  let recipient: TestUser;
  let v3Binary: Uint8Array;

  beforeAll(async () => {
    [owner, recipient] = await Promise.all([createTestUser(), createTestUser()]);
    const file = await MajikFile.createV3({
      data: PLAINTEXT,
      userId: "adaptive-migration",
      identity: owner.identity,
      originalName: NAME,
      mimeType: MIME,
    });
    v3Binary = file.toBinaryBytes().slice();
  }, 180_000);

  it("streams V3 directly to the transactional sink when the memory threshold is exceeded", async () => {
    const destination = createDestination();
    const result = await MajikFile.migrateToV4Adaptive(
      new Blob([v3Binary]),
      destination.sink,
      {
        sourceIdentity: owner.identity,
        targetIdentity: owner.encryptionIdentity,
        recipients: [recipient.recipient],
        maxInMemoryBytes: 1,
        compressionApplied: true,
      },
    );

    expect(result.strategy).toBe("streaming");
    expect(result.provenance).toMatchObject({
      sourceVersion: 3,
      targetVersion: 4,
      sourceArtifactSha256: sha256Hex(v3Binary),
      sourceContainerSha256: sha256Hex(v3Binary),
      sourcePlaintextSha256: sha256Hex(PLAINTEXT),
      sourceDecryption: "authenticated",
      sourceMetadataIntegrity: "bound-to-source-aead",
    });
    expect(destination.state().committed).toBe(true);
    expect(destination.state().aborted).toBe(false);
    const migrated = destination.bytes();
    expect(migrated[4]).toBe(4);
    expect(result.provenance.targetContainerSha256).toBe(sha256Hex(migrated));
    await decryptMigratedV4(migrated, owner.identity, PLAINTEXT);
    await decryptMigratedV4(migrated, recipient.identity, PLAINTEXT);
  }, 180_000);

  it("uses the in-memory path for small files and writes the V4 output transactionally", async () => {
    const destination = createDestination();
    const result = await MajikFile.migrateToV4Adaptive(
      new Blob([v3Binary]),
      destination.sink,
      {
        sourceIdentity: owner.identity,
        targetIdentity: owner.encryptionIdentity,
        maxInMemoryBytes: v3Binary.byteLength + 1024,
      },
    );

    expect(result.strategy).toBe("in-memory");
    expect(destination.state()).toMatchObject({ committed: true, aborted: false });
    expect(destination.state().writes).toBeGreaterThan(0);
    await decryptMigratedV4(destination.bytes(), owner.identity, PLAINTEXT);
  }, 180_000);

  it("retries a replayable V3 Blob through streaming after a recoverable allocation failure", async () => {
    const destination = createDestination();
    const migrateSpy = vi.spyOn(MajikFile, "migrateToV4");
    migrateSpy.mockRejectedValueOnce(
      new RangeError("Array buffer allocation failed"),
    );

    try {
      const result = await MajikFile.migrateToV4Adaptive(
        new Blob([v3Binary]),
        destination.sink,
        {
          sourceIdentity: owner.identity,
          targetIdentity: owner.encryptionIdentity,
          recipients: [recipient.recipient],
          maxInMemoryBytes: v3Binary.byteLength + 1024,
        },
      );

      expect(migrateSpy).toHaveBeenCalledTimes(1);
      expect(result.strategy).toBe("streaming-fallback");
      expect(destination.state().committed).toBe(true);
      expect(destination.state().aborted).toBe(false);
      await decryptMigratedV4(destination.bytes(), owner.identity, PLAINTEXT);
    } finally {
      migrateSpy.mockRestore();
    }
  }, 180_000);

  it("retains an old MJKS trailer as source-only evidence during streaming migration", async () => {
    const signature = await MajikSignature.v1.sign(v3Binary, owner.key, {
      contentType: "application/vnd.majikah.bundle",
    });
    const signatureBytes = new TextEncoder().encode(JSON.stringify(signature.toJSON()));
    const signedSource = appendMjksSignature(v3Binary, signatureBytes);
    const destination = createDestination();

    const result = await MajikFile.migrateToV4Adaptive(
      new Blob([signedSource]),
      destination.sink,
      {
        sourceIdentity: owner.identity,
        targetIdentity: owner.encryptionIdentity,
        maxInMemoryBytes: 1,
      },
    );

    expect(result.strategy).toBe("streaming");
    expect(result.provenance.sourceArtifactSha256).toBe(sha256Hex(signedSource));
    expect(result.provenance.sourceContainerSha256).toBe(sha256Hex(v3Binary));
    expect(result.provenance.sourceSignature.attached).toBe(true);
    expect(result.provenance.sourceSignature.rawBytes).toEqual(signatureBytes);
    expect(result.provenance.sourceSignature.parsed?.toJSON()).toEqual(signature.toJSON());
    expect(result.provenance.sourceSignature.verification).toBe("not-verified");
    expect(result.provenance.sourceSignature.scope).toBe("source-container-only");
    await expect(MajikFile.inspect(destination.bytes())).resolves.toMatchObject({
      version: 4,
      signatureAttached: false,
    });
  }, 180_000);

  it("aborts unpublished output when the V3 final manifest cannot authenticate", async () => {
    const corrupted = v3Binary.slice();
    corrupted[corrupted.byteLength - 1] ^= 0x01;
    const destination = createDestination();

    await expect(
      MajikFile.migrateToV4Adaptive(
        new Blob([corrupted]),
        destination.sink,
        {
          sourceIdentity: owner.identity,
          targetIdentity: owner.encryptionIdentity,
          maxInMemoryBytes: 1,
        },
      ),
    ).rejects.toThrow();

    expect(destination.state().committed).toBe(false);
    expect(destination.state().aborted).toBe(true);
    expect(destination.bytes()).toHaveLength(0);
  }, 180_000);

  it("recognizes an already-current V4 Blob before applying legacy header parsing", async () => {
    const migrated = await MajikFile.migrateToV4(v3Binary, {
      sourceIdentity: owner.identity,
      targetIdentity: owner.encryptionIdentity,
    });
    const destination = createDestination();

    await expect(
      MajikFile.migrateToV4Adaptive(
        new Blob([migrated.binary]),
        destination.sink,
        {
          sourceIdentity: owner.identity,
          targetIdentity: owner.encryptionIdentity,
        },
      ),
    ).rejects.toThrow(/already current/);
    expect(destination.state()).toEqual({
      committed: false,
      aborted: false,
      writes: 0,
    });
  }, 180_000);

  it("requires bounded in-memory migration for V1 and V2 instead of streaming whole-message GCM", async () => {
    const v1 = await buildLegacyV1Single(
      owner.encryptionIdentity,
      PLAINTEXT,
      NAME,
      MIME,
    );
    const v2 = await MajikFile.createV2({
      data: PLAINTEXT,
      userId: "adaptive-migration-legacy",
      identity: owner.identity,
      originalName: NAME,
      mimeType: MIME,
    });
    const legacySources = [
      { version: 1, binary: v1 },
      { version: 2, binary: v2.toBinaryBytes() },
    ] as const;

    for (const source of legacySources) {
      const destination = createDestination();
      await expect(
        MajikFile.migrateToV4Adaptive(
          new Blob([source.binary]),
          destination.sink,
          {
            sourceIdentity: owner.identity,
            targetIdentity: owner.encryptionIdentity,
            maxInMemoryBytes: 1,
          },
        ),
      ).rejects.toThrow(/V1\/V2 use whole-buffer AES-GCM/);

      expect(destination.state()).toEqual({
        committed: false,
        aborted: false,
        writes: 0,
      });
    }
  }, 180_000);

  it("keeps V1 and V2 migration working through the in-memory path", async () => {
    const v1 = await buildLegacyV1Single(
      owner.encryptionIdentity,
      PLAINTEXT,
      NAME,
      MIME,
    );
    const v2 = await MajikFile.createV2({
      data: PLAINTEXT,
      userId: "adaptive-migration-legacy-small",
      identity: owner.identity,
      originalName: NAME,
      mimeType: MIME,
    });
    const legacySources = [v1, v2.toBinaryBytes()];

    for (const binary of legacySources) {
      const destination = createDestination();
      const result = await MajikFile.migrateToV4Adaptive(
        new Blob([binary]),
        destination.sink,
        {
          sourceIdentity: owner.identity,
          targetIdentity: owner.encryptionIdentity,
          maxInMemoryBytes: binary.byteLength + 1,
        },
      );

      expect(result.strategy).toBe("in-memory");
      expect(destination.state().committed).toBe(true);
      expect(destination.state().aborted).toBe(false);
      await decryptMigratedV4(destination.bytes(), owner.identity, PLAINTEXT);
    }
  }, 180_000);

  it("classifies only explicit allocation failures and not arbitrary RangeErrors", () => {
    expect(isRecoverableMemoryPressure(new RangeError("Array buffer allocation failed"))).toBe(true);
    expect(isRecoverableMemoryPressure(Object.assign(new Error("allocation failed"), {
      code: "ERR_MEMORY_ALLOCATION_FAILED",
    }))).toBe(true);
    expect(isRecoverableMemoryPressure(new RangeError("Invalid chunk size"))).toBe(false);
    expect(isRecoverableMemoryPressure(new Error("out of memory"))).toBe(false);
  });
});
