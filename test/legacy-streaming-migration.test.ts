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
import {
  buildLegacyV1Group,
  buildLegacyV1Single,
} from "./helpers/legacy-mjkb.js";
import {
  decryptMjkbV4SharedContainer,
} from "../src/protocol/v4/container.js";

interface TestUser {
  readonly identity: MajikFileIdentity;
  readonly encryptionIdentity: MajikFileEncryptionIdentity;
  readonly recipient: MajikFileRecipient;
  readonly key: Awaited<ReturnType<typeof getTestKey>>;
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
    bytes(): Uint8Array {
      const length = chunks.reduce((total, chunk) => total + chunk.byteLength, 0);
      const result = new Uint8Array(length);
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

function rewriteV2OriginalName(binary: Uint8Array): { binary: Uint8Array; name: string } {
  const output = binary.slice();
  const payloadLength = new DataView(
    output.buffer,
    output.byteOffset + 17,
    4,
  ).getUint32(0, false);
  const payloadStart = 21;
  const payloadEnd = payloadStart + payloadLength;
  const payload = JSON.parse(
    new TextDecoder("utf-8", { fatal: true }).decode(
      output.subarray(payloadStart, payloadEnd),
    ),
  ) as Record<string, unknown>;

  if (typeof payload.n !== "string" || payload.n.length === 0) {
    throw new Error("Test V2 source has no filename metadata");
  }

  const name = "X" + payload.n.slice(1);
  payload.n = name;
  const encoded = new TextEncoder().encode(JSON.stringify(payload));
  if (encoded.byteLength !== payloadLength) {
    throw new Error("V2 metadata test rewrite must preserve the JSON payload length");
  }
  output.set(encoded, payloadStart);
  return { binary: output, name };
}

function appendMjksSignature(binary: Uint8Array, signatureJson: Uint8Array): Uint8Array {
  const trailer = new Uint8Array(signatureJson.byteLength + 8);
  trailer.set(signatureJson);
  new DataView(trailer.buffer).setUint32(signatureJson.byteLength, signatureJson.byteLength, false);
  trailer.set(Uint8Array.of(0x4d, 0x4a, 0x4b, 0x53), signatureJson.byteLength + 4);
  const output = new Uint8Array(binary.byteLength + trailer.byteLength);
  output.set(binary);
  output.set(trailer, binary.byteLength);
  return output;
}

async function assertV4Decrypts(
  bytes: Uint8Array,
  identity: MajikFileIdentity,
  expected: Uint8Array,
): Promise<void> {
  const destination = createDestination();
  const result = await decryptMjkbV4SharedContainer(bytes, destination.sink, identity);
  expect(result.metadata.payload.mode).toBe("shared");
  expect(destination.state().committed).toBe(true);
  expect(destination.state().aborted).toBe(false);
  expect(destination.bytes()).toEqual(expected);
}

const PLAINTEXT = new TextEncoder().encode(
  "Legacy single-message AES-GCM migration keeps the original authentication boundary. ".repeat(6000),
);
const ORIGINAL_NAME = "legacy-streaming-migration.txt";
const MIME_TYPE = "text/plain";

describe("streaming migration of legacy MJKB V1/V2 containers", () => {
  let owner: TestUser;
  let recipient: TestUser;
  let outsider: TestUser;
  let v1Single: Uint8Array;
  let v1Group: Uint8Array;
  let v2Single: Uint8Array;
  let v2Group: Uint8Array;
  let v2Uncompressed: Uint8Array;

  beforeAll(async () => {
    [owner, recipient, outsider] = await Promise.all([
      createTestUser(),
      createTestUser(),
      createTestUser(),
    ]);
    [v1Single, v1Group] = await Promise.all([
      buildLegacyV1Single(owner.encryptionIdentity, PLAINTEXT, ORIGINAL_NAME, MIME_TYPE),
      buildLegacyV1Group(
        owner.encryptionIdentity,
        [recipient.recipient],
        PLAINTEXT,
        ORIGINAL_NAME,
        MIME_TYPE,
      ),
    ]);
    const [compressed, group, uncompressed] = await Promise.all([
      MajikFile.createV2({
        data: PLAINTEXT,
        userId: "legacy-streaming-v2",
        identity: owner.identity,
        originalName: ORIGINAL_NAME,
        mimeType: MIME_TYPE,
      }),
      MajikFile.createV2({
        data: PLAINTEXT,
        userId: "legacy-streaming-v2-group",
        identity: owner.identity,
        recipients: [recipient.recipient],
        originalName: ORIGINAL_NAME,
        mimeType: MIME_TYPE,
      }),
      MajikFile.createV2({
        data: PLAINTEXT,
        userId: "legacy-streaming-v2-raw",
        identity: owner.identity,
        originalName: ORIGINAL_NAME,
        mimeType: "application/octet-stream",
      }),
    ]);
    v2Single = compressed.toBinaryBytes().slice();
    v2Group = group.toBinaryBytes().slice();
    v2Uncompressed = uncompressed.toBinaryBytes().slice();
  }, 300_000);

  async function migrate(
    source: Uint8Array,
    identity: MajikFileIdentity,
    target: TestUser = owner,
    extra: { maxBytes?: number; maxZstdWindowBytes?: number } = {},
  ) {
    const destination = createDestination();
    const result = await MajikFile.migrateToV4Adaptive(
      new Blob([source]),
      destination.sink,
      {
        sourceIdentity: identity,
        targetIdentity: target.encryptionIdentity,
        recipients: target === owner ? [recipient.recipient] : [],
        maxInMemoryBytes: 1,
        ...extra,
      },
    );
    expect(result.strategy).toBe("streaming");
    expect(destination.state().committed).toBe(true);
    expect(destination.state().aborted).toBe(false);
    const migrated = destination.bytes();
    expect(migrated[4]).toBe(4);
    expect(result.provenance).toMatchObject({
      sourceVersion: source[4],
      targetVersion: 4,
      sourcePlaintextSha256: sha256Hex(PLAINTEXT),
      sourceDecryption: "authenticated",
      sourceMetadataIntegrity: "not-bound-to-source-aead",
    });
    expect(result.provenance.targetContainerSha256).toBe(sha256Hex(migrated));
    return { result, destination, migrated };
  }

  it("streams compressed V1 single-recipient files using the legacy MIME compression rule", async () => {
    const { migrated, result } = await migrate(v1Single, owner.identity);
    expect(result.provenance.sourceVersion).toBe(1);
    expect(result.provenance.sourceArtifactSha256).toBe(sha256Hex(v1Single));
    await assertV4Decrypts(migrated, owner.identity, PLAINTEXT);
    await assertV4Decrypts(migrated, recipient.identity, PLAINTEXT);
  }, 240_000);

  it("streams V1 group files for an authorized legacy recipient into a new V4 recipient policy", async () => {
    const { migrated, result } = await migrate(v1Group, recipient.identity, recipient);
    expect(result.provenance.sourceVersion).toBe(1);
    await assertV4Decrypts(migrated, recipient.identity, PLAINTEXT);
    await expect(
      decryptMjkbV4SharedContainer(
        migrated,
        {
          write() {},
          commit() {},
          abort() {},
        },
        outsider.identity,
      ),
    ).rejects.toThrow();
  }, 240_000);

  it("streams compressed V2 single and group files while retaining recipient access", async () => {
    const single = await migrate(v2Single, owner.identity);
    const group = await migrate(v2Group, owner.identity);
    expect(single.result.provenance.sourceVersion).toBe(2);
    expect(group.result.provenance.sourceVersion).toBe(2);
    await assertV4Decrypts(single.migrated, owner.identity, PLAINTEXT);
    await assertV4Decrypts(group.migrated, recipient.identity, PLAINTEXT);
  }, 300_000);

  it("reports that V2 JSON metadata is not authenticated by the legacy GCM tag", async () => {
    const changed = rewriteV2OriginalName(v2Single);
    const destination = createDestination();
    const result = await MajikFile.migrateToV4Adaptive(
      new Blob([changed.binary]),
      destination.sink,
      {
        sourceIdentity: owner.identity,
        targetIdentity: owner.encryptionIdentity,
        maxInMemoryBytes: 1,
      },
    );

    expect(result.provenance.sourceDecryption).toBe("authenticated");
    expect(result.provenance.sourceMetadataIntegrity).toBe("not-bound-to-source-aead");
    expect(destination.state().committed).toBe(true);
    const migratedMetadata = await MajikFile.inspect(destination.bytes());
    expect(migratedMetadata.file.name).toBe(changed.name);
    await assertV4Decrypts(destination.bytes(), owner.identity, PLAINTEXT);
  }, 240_000);

  it("marks V1/V2 metadata as unauthenticated in the whole-buffer migration API too", async () => {
    const result = await MajikFile.migrateToV4(
      new Blob([v2Single]),
      {
        sourceIdentity: owner.identity,
        targetIdentity: owner.encryptionIdentity,
      },
    );
    expect(result.provenance.sourceMetadataIntegrity).toBe("not-bound-to-source-aead");
  }, 180_000);

  it("streams V2 data without compression when the legacy z flag is false", async () => {
    const { migrated } = await migrate(v2Uncompressed, owner.identity, owner);
    await assertV4Decrypts(migrated, owner.identity, PLAINTEXT);
  }, 240_000);

  it("does not write any V4 bytes when the legacy GCM tag is invalid", async () => {
    const corrupted = v2Single.slice();
    corrupted[corrupted.byteLength - 1] ^= 1;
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

    expect(destination.state()).toMatchObject({
      committed: false,
      aborted: true,
      writes: 0,
    });
    expect(destination.bytes()).toHaveLength(0);
  }, 180_000);

  it("aborts without committing when the decompressed plaintext limit is exceeded", async () => {
    const destination = createDestination();

    await expect(
      MajikFile.migrateToV4Adaptive(
        new Blob([v1Single]),
        destination.sink,
        {
          sourceIdentity: owner.identity,
          targetIdentity: owner.encryptionIdentity,
          maxInMemoryBytes: 1,
          maxBytes: 1024,
        },
      ),
    ).rejects.toThrow();

    expect(destination.state().committed).toBe(false);
    expect(destination.state().aborted).toBe(true);
    expect(destination.bytes()).toHaveLength(0);
  }, 180_000);

  it("rejects a Zstandard frame over the requested decoder window before V4 commit", async () => {
    const destination = createDestination();

    await expect(
      MajikFile.migrateToV4Adaptive(
        new Blob([v2Single]),
        destination.sink,
        {
          sourceIdentity: owner.identity,
          targetIdentity: owner.encryptionIdentity,
          maxInMemoryBytes: 1,
          maxZstdWindowBytes: 1,
        },
      ),
    ).rejects.toThrow();

    expect(destination.state().committed).toBe(false);
    expect(destination.state().aborted).toBe(true);
  }, 180_000);

  it("preserves signed-source bytes as unverified source-only evidence", async () => {
    const signature = await MajikSignature.v1.sign(v2Single, owner.key, {
      contentType: "application/vnd.majikah.bundle",
    });
    const rawSignature = new TextEncoder().encode(JSON.stringify(signature.toJSON()));
    const signed = appendMjksSignature(v2Single, rawSignature);
    const { result, migrated } = await migrate(signed, owner.identity);

    expect(result.provenance.sourceArtifactSha256).toBe(sha256Hex(signed));
    expect(result.provenance.sourceContainerSha256).toBe(sha256Hex(v2Single));
    expect(result.provenance.sourceSignature).toMatchObject({
      attached: true,
      verification: "not-verified",
      scope: "source-container-only",
    });
    expect(result.provenance.sourceSignature.rawBytes).toEqual(rawSignature);
    expect(result.provenance.sourceSignature.parsed?.toJSON()).toEqual(signature.toJSON());
    await expect(MajikFile.inspect(migrated)).resolves.toMatchObject({
      version: 4,
      signatureAttached: false,
    });
  }, 180_000);

  it("rejects a legacy source that is too short to contain a complete AES-GCM tag", async () => {
    const truncated = v2Single.slice(0, v2Single.byteLength - 20);
    const destination = createDestination();

    await expect(
      MajikFile.migrateToV4Adaptive(
        new Blob([truncated]),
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
  }, 180_000);
});
