import { beforeAll, describe, expect, it } from "vitest";
import type {
  MajikFileEncryptionIdentity,
  MajikFileIdentity,
  MajikFileRecipient,
} from "../src/core/types.js";
import { MajikFile } from "../src/majik-file.js";
import { getTestKey } from "./helpers/crypto.js";
import {
  buildLegacyV1Group,
  buildLegacyV1Single,
} from "./helpers/legacy-mjkb.js";
import { parseMjkbWithProtocol } from "../src/protocol/protocol-dispatcher.js";
import {
  decryptMjkbV4SharedContainer,
  encryptMjkbV4SharedContainer,
} from "../src/protocol/v4/container.js";

type FormatVersion = 1 | 2 | 3 | 4;

interface TestUser {
  readonly identity: MajikFileIdentity;
  readonly encryptionIdentity: MajikFileEncryptionIdentity;
  readonly recipient: MajikFileRecipient;
}

interface FormatFixtures {
  readonly single: Uint8Array;
  readonly group: Uint8Array;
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
      const result = new Uint8Array(length);
      let offset = 0;
      for (const chunk of chunks) {
        result.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return result;
    },
    state() {
      return { committed, aborted };
    },
  };
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  let difference = 0;
  for (let index = 0; index < left.byteLength; index++) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

const PLAINTEXT = new TextEncoder().encode(
  "MJKB successor-reader compatibility matrix. ".repeat(32),
);
const ORIGINAL_NAME = "compatibility-matrix.txt";
const MIME_TYPE = "text/plain";

const READER_COMPATIBILITY = [
  { readerVersion: 1, readableVersions: [1] },
  { readerVersion: 2, readableVersions: [1, 2] },
  { readerVersion: 3, readableVersions: [1, 2, 3] },
  { readerVersion: 4, readableVersions: [1, 2, 3, 4] },
] as const;

describe("cumulative MJKB predecessor compatibility matrix", () => {
  let owner: TestUser;
  let recipient: TestUser;
  let fixtures: Record<FormatVersion, FormatFixtures>;

  beforeAll(async () => {
    const [ownerKey, recipientKey] = await Promise.all([
      getTestKey(),
      getTestKey(),
    ]);
    owner = makeTestUser(ownerKey);
    recipient = makeTestUser(recipientKey);

    const v1Single = await buildLegacyV1Single(
      owner.encryptionIdentity,
      PLAINTEXT,
      ORIGINAL_NAME,
      MIME_TYPE,
    );
    const v1Group = await buildLegacyV1Group(
      owner.encryptionIdentity,
      [recipient.recipient],
      PLAINTEXT,
      ORIGINAL_NAME,
      MIME_TYPE,
    );

    const v2Single = await MajikFile.createV2({
      data: PLAINTEXT,
      userId: "compatibility-matrix",
      identity: owner.identity,
      originalName: ORIGINAL_NAME,
      mimeType: MIME_TYPE,
    });
    const v2Group = await MajikFile.createV2({
      data: PLAINTEXT,
      userId: "compatibility-matrix",
      identity: owner.identity,
      recipients: [recipient.recipient],
      originalName: ORIGINAL_NAME,
      mimeType: MIME_TYPE,
    });

    const v3Single = await MajikFile.createV3({
      data: PLAINTEXT,
      userId: "compatibility-matrix",
      identity: owner.identity,
      originalName: ORIGINAL_NAME,
      mimeType: MIME_TYPE,
    });
    const v3Group = await MajikFile.createV3({
      data: PLAINTEXT,
      userId: "compatibility-matrix",
      identity: owner.identity,
      recipients: [recipient.recipient],
      originalName: ORIGINAL_NAME,
      mimeType: MIME_TYPE,
    });

    async function buildV4(recipients: MajikFileRecipient[]): Promise<Uint8Array> {
      const output = collectDestination();
      await encryptMjkbV4SharedContainer(
        PLAINTEXT,
        output.destination,
        {
          owner: owner.encryptionIdentity,
          recipients,
          file: {
            name: ORIGINAL_NAME,
            mimeType: MIME_TYPE,
            originalSize: BigInt(PLAINTEXT.byteLength),
          },
        },
      );
      return output.bytes();
    }

    fixtures = {
      1: { single: v1Single, group: v1Group },
      2: { single: v2Single.toBinaryBytes(), group: v2Group.toBinaryBytes() },
      3: { single: v3Single.toBinaryBytes(), group: v3Group.toBinaryBytes() },
      4: {
        single: await buildV4([]),
        group: await buildV4([recipient.recipient]),
      },
    };
  }, 300_000);

  async function assertSingleReadable(
    version: FormatVersion,
    binary: Uint8Array,
    identity: MajikFileIdentity,
  ): Promise<void> {
    expect(MajikFile.isValidMJKB(binary)).toBe(true);
    const inspected = await MajikFile.inspect(binary);
    expect(inspected.version).toBe(version);
    expect(inspected.file.name).toBe(ORIGINAL_NAME);
    expect(inspected.file.mimeType).toBe(MIME_TYPE);
    expect(inspected.cryptographicIntegrity).toBe("not-verified");

    if (version === 4) {
      expect(inspected.payloadEncoding).toBe("cbor");
      const staging = createStagingSink();
      const result = await decryptMjkbV4SharedContainer(
        binary,
        staging.sink,
        identity,
      );
      expect(result.metadata.payload.mode).toBe("shared");
      expect(staging.state()).toEqual({ committed: true, aborted: false });
      expect(equalBytes(staging.bytes(), PLAINTEXT)).toBe(true);
      return;
    }

    expect(inspected.payloadEncoding).toBe("json");
    const parsed = parseMjkbWithProtocol(binary);
    expect(parsed.version).toBe(version);
    await expect(MajikFile.decrypt(binary, identity)).resolves.toEqual(PLAINTEXT);
  }

  for (const profile of READER_COMPATIBILITY) {
    it(
      `V${profile.readerVersion} reader contract retains V${profile.readableVersions.join(", V")} support`,
      async () => {
        for (const version of profile.readableVersions) {
          expect(version).toBeLessThanOrEqual(profile.readerVersion);
          await assertSingleReadable(
            version as FormatVersion,
            fixtures[version as FormatVersion].single,
            owner.identity,
          );
        }
      },
      300_000,
    );
  }

  it(
    "the current V4 reader decrypts V1, V2, V3, and V4 group containers for every intended recipient",
    async () => {
      for (const version of [1, 2, 3, 4] as const) {
        const binary = fixtures[version].group;
        const inspected = await MajikFile.inspect(binary);
        expect(inspected.version).toBe(version);
        expect(MajikFile.isValidMJKB(binary)).toBe(true);

        if (version === 4) {
          expect(inspected.distributionMode).toBe("shared");
          for (const identity of [owner.identity, recipient.identity]) {
            const staging = createStagingSink();
            await decryptMjkbV4SharedContainer(binary, staging.sink, identity);
            expect(staging.state()).toEqual({ committed: true, aborted: false });
            expect(equalBytes(staging.bytes(), PLAINTEXT)).toBe(true);
          }
        } else {
          expect(inspected.distributionMode).toBe("group");
          expect(parseMjkbWithProtocol(binary).version).toBe(version);
          for (const identity of [owner.identity, recipient.identity]) {
            await expect(MajikFile.decrypt(binary, identity)).resolves.toEqual(PLAINTEXT);
          }
        }
      }
    },
    300_000,
  );
});
