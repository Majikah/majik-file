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
import { buildLegacyV1Group, buildLegacyV1Single } from "./helpers/legacy-mjkb.js";
import { encryptMjkbV4SharedContainer, decryptMjkbV4SharedContainer } from "../src/protocol/v4/container.js";

type LegacyVersion = 1 | 2 | 3;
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
    identity: { publicKey: key.publicKeyBase64, fingerprint: key.fingerprint, mlKemPublicKey: key.mlKemPublicKey, mlKemSecretKey: key.mlKemSecretKey },
    encryptionIdentity: { publicKey: key.publicKeyBase64, fingerprint: key.fingerprint, mlKemPublicKey: key.mlKemPublicKey },
    recipient: { publicKey: key.publicKeyBase64, fingerprint: key.fingerprint, mlKemPublicKey: key.mlKemPublicKey },
  };
}

function appendMjksSignature(binary: Uint8Array, signatureJson: Uint8Array): Uint8Array {
  const trailer = new Uint8Array(signatureJson.byteLength + 8);
  trailer.set(signatureJson);
  const offset = signatureJson.byteLength;
  new DataView(trailer.buffer).setUint32(offset, signatureJson.byteLength, false);
  trailer.set(Uint8Array.of(0x4d, 0x4a, 0x4b, 0x53), offset + 4);
  const output = new Uint8Array(binary.byteLength + trailer.byteLength);
  output.set(binary);
  output.set(trailer, binary.byteLength);
  return output;
}

function createStagingSink() {
  const chunks: Uint8Array[] = [];
  let committed = false;
  let aborted = false;
  return {
    sink: {
      write(bytes: Uint8Array) { chunks.push(bytes.slice()); },
      commit() { committed = true; },
      abort() { aborted = true; chunks.length = 0; },
    },
    bytes() {
      const length = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
      const bytes = new Uint8Array(length);
      let offset = 0;
      for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
      return bytes;
    },
    state() { return { committed, aborted }; },
  };
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  let difference = 0;
  for (let index = 0; index < left.byteLength; index++) difference |= left[index]! ^ right[index]!;
  return difference === 0;
}

const PLAINTEXT = new TextEncoder().encode("Authenticated automatic MJKB V4 migration test data. ".repeat(90));
const ORIGINAL_NAME = "source-legacy.txt";
const MIME_TYPE = "text/plain";

describe("automatic predecessor migration to MJKB V4", () => {
  let owner: TestUser;
  let recipient: TestUser;
  let outsider: TestUser;
  let legacySources: Record<LegacyVersion, Uint8Array>;

  beforeAll(async () => {
    [owner, recipient, outsider] = await Promise.all([createTestUser(), createTestUser(), createTestUser()]);
    const v1 = await buildLegacyV1Single(owner.encryptionIdentity, PLAINTEXT, ORIGINAL_NAME, MIME_TYPE);
    const v2 = await MajikFile.createV2({ data: PLAINTEXT, userId: "v4-migration-test", identity: owner.identity, originalName: ORIGINAL_NAME, mimeType: MIME_TYPE });
    const v3 = await MajikFile.createV3({ data: PLAINTEXT, userId: "v4-migration-test", identity: owner.identity, originalName: ORIGINAL_NAME, mimeType: MIME_TYPE });
    legacySources = { 1: v1, 2: v2.toBinaryBytes().slice(), 3: v3.toBinaryBytes().slice() };
  }, 300_000);

  it(
    "automatically reconstructs a parsed legacy record as a V4-backed MajikFile",
    async () => {
      const legacyFile = await MajikFile.createV3({
        data: PLAINTEXT,
        userId: "v4-auto-reconstruction",
        identity: owner.identity,
        originalName: ORIGINAL_NAME,
        mimeType: MIME_TYPE,
      });
      const migrationOptions = {
        sourceIdentity: owner.identity,
        targetIdentity: owner.encryptionIdentity,
        recipients: [recipient.recipient],
      };

      const restored = await MajikFile.fromJSONAndMigrateToV4(
        legacyFile.toJSON(),
        legacyFile.toMJKB(),
        migrationOptions,
      );
      expect(restored.provenance?.sourceVersion).toBe(3);
      expect(restored.file.toBinaryBytes()[4]).toBe(4);
      expect(restored.file.isGroup).toBe(true);
      expect(restored.file.isSigned).toBe(false);
      await expect(
        MajikFile.decrypt(restored.file.toBinaryBytes(), recipient.identity),
      ).resolves.toEqual(PLAINTEXT);

      const restoredFromBlob = await MajikFile.fromJSONWithBlob(
        legacyFile.toJSON(),
        new Blob([legacyFile.toBinaryBytes()]),
        migrationOptions,
      );
      expect(restoredFromBlob.toBinaryBytes()[4]).toBe(4);

      const v4Restored = await MajikFile.fromJSONAndMigrateToV4(
        restored.file.toJSON(),
        restored.file.toBinaryBytes(),
        migrationOptions,
      );
      expect(v4Restored.provenance).toBeNull();
      expect(v4Restored.file.toBinaryBytes()[4]).toBe(4);
    },
    300_000,
  );

  async function expectMigratedV4(version: LegacyVersion, source: Uint8Array): Promise<void> {
    const migrated = await MajikFile.migrateToV4(source, {
      sourceIdentity: owner.identity,
      targetIdentity: owner.encryptionIdentity,
      recipients: [recipient.recipient],
      compressionApplied: true,
    });
    expect(migrated.binary[4]).toBe(4);
    expect(MajikFile.isValidMJKB(migrated.binary)).toBe(true);
    const inspected = await MajikFile.inspect(migrated.binary);
    expect(inspected).toMatchObject({
      version: 4, payloadEncoding: "cbor", distributionMode: "shared",
      file: { name: ORIGINAL_NAME, mimeType: MIME_TYPE, originalSize: BigInt(PLAINTEXT.byteLength) },
      cryptographicIntegrity: "not-verified",
    });
    expect(migrated.provenance).toMatchObject({
      sourceVersion: version, targetVersion: 4,
      sourceArtifactSha256: sha256Hex(source), sourceContainerSha256: sha256Hex(source),
      sourcePlaintextSha256: sha256Hex(PLAINTEXT), targetContainerSha256: sha256Hex(migrated.binary),
      sourceDecryption: "authenticated",
      sourceSignature: { attached: false, rawBytes: null, parsed: null, verification: "not-verified", scope: "source-container-only" },
    });
    for (const identity of [owner.identity, recipient.identity]) {
      const staging = createStagingSink();
      const decrypted = await decryptMjkbV4SharedContainer(migrated.binary, staging.sink, identity);
      expect(decrypted.metadata.payload.mode).toBe("shared");
      expect(staging.state()).toEqual({ committed: true, aborted: false });
      expect(equalBytes(staging.bytes(), PLAINTEXT)).toBe(true);
    }
  }

  it.each([1, 2, 3] as const)("automatically detects V%i and migrates it directly to authenticated V4", async (version) => {
    await expectMigratedV4(version, legacySources[version]);
  }, 180_000);

  it("allows an authorized recipient of a legacy group file to migrate into a new V4 owner/recipient set", async () => {
    const source = await buildLegacyV1Group(owner.encryptionIdentity, [recipient.recipient], PLAINTEXT, ORIGINAL_NAME, MIME_TYPE);
    const migrated = await MajikFile.migrateToV4(source, {
      sourceIdentity: recipient.identity,
      targetIdentity: recipient.encryptionIdentity,
      recipients: [owner.recipient],
    });
    const inspected = await MajikFile.inspect(migrated.binary);
    expect(inspected.version).toBe(4);
    expect(inspected.recipients.map((entry) => entry.identityFingerprint)).toContain(recipient.identity.fingerprint);
    expect(inspected.recipients.map((entry) => entry.identityFingerprint)).toContain(owner.identity.fingerprint);
    const staging = createStagingSink();
    await decryptMjkbV4SharedContainer(migrated.binary, staging.sink, recipient.identity);
    expect(equalBytes(staging.bytes(), PLAINTEXT)).toBe(true);
  }, 180_000);

  it("preserves exact source MJKS signature bytes without attaching or re-scoping them to V4", async () => {
    const source = legacySources[1]!;
    const signature = await MajikSignature.v1.sign(source, owner.key, { contentType: "application/vnd.majikah.bundle" });
    const signatureBytes = new TextEncoder().encode(JSON.stringify(signature.toJSON()));
    const signedSource = appendMjksSignature(source, signatureBytes);
    const migrated = await MajikFile.migrateToV4(signedSource, { sourceIdentity: owner.identity, targetIdentity: owner.encryptionIdentity });
    expect(migrated.provenance.sourceArtifactSha256).toBe(sha256Hex(signedSource));
    expect(migrated.provenance.sourceContainerSha256).toBe(sha256Hex(source));
    expect(migrated.provenance.sourceSignature.attached).toBe(true);
    expect(migrated.provenance.sourceSignature.rawBytes).toEqual(signatureBytes);
    expect(migrated.provenance.sourceSignature.parsed?.toJSON()).toEqual(signature.toJSON());
    expect(migrated.provenance.sourceSignature.verification).toBe("not-verified");
    expect(migrated.provenance.sourceSignature.scope).toBe("source-container-only");
    await expect(MajikFile.inspect(migrated.binary)).resolves.toMatchObject({ version: 4, signatureAttached: false });
  }, 180_000);

  it("rejects wrong keys, modified predecessor data, and V4 inputs", async () => {
    const v1 = legacySources[1]!;
    await expect(MajikFile.migrateToV4(v1, { sourceIdentity: outsider.identity, targetIdentity: owner.encryptionIdentity })).rejects.toThrow();
    const corrupted = v1.slice();
    corrupted[corrupted.byteLength - 1] ^= 0x01;
    await expect(MajikFile.migrateToV4(corrupted, { sourceIdentity: owner.identity, targetIdentity: owner.encryptionIdentity })).rejects.toThrow();
    const output: Uint8Array[] = [];
    const destination = new WritableStream<Uint8Array>({ write(chunk) { output.push(chunk.slice()); } });
    await encryptMjkbV4SharedContainer(PLAINTEXT, destination, {
      owner: owner.encryptionIdentity,
      file: { name: ORIGINAL_NAME, mimeType: MIME_TYPE, originalSize: BigInt(PLAINTEXT.byteLength) },
    });
    const size = output.reduce((sum, chunk) => sum + chunk.byteLength, 0);
    const current = new Uint8Array(size);
    let offset = 0;
    for (const chunk of output) { current.set(chunk, offset); offset += chunk.byteLength; }
    await expect(MajikFile.migrateToV4(current, { sourceIdentity: owner.identity, targetIdentity: owner.encryptionIdentity })).rejects.toThrow(/already current/);
  }, 180_000);
});
