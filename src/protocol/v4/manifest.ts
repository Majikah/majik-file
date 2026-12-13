import { MajikFileError } from "../../core/error.js";
import {
  decodeDeterministicCbor,
  encodeDeterministicCbor,
  type DeterministicCborValue,
} from "../../core/cbor/deterministic-cbor.js";

export const MJKB_V4_MANIFEST_SCHEMA = 1 as const;
export const MJKB_V4_MAX_MANIFEST_PLAINTEXT_BYTES = 4_096;
const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;

export interface MjkbV4Manifest {
  readonly schemaVersion: typeof MJKB_V4_MANIFEST_SCHEMA;
  readonly dataChunkCount: bigint;
  readonly originalSize: bigint;
  readonly transformedStreamSize: bigint;
  readonly contentDigest: Uint8Array;
}

function fail(message: string): never {
  throw MajikFileError.formatError("Invalid MJKB V4 encrypted manifest: " + message);
}

function asUint64(value: unknown, label: string): bigint {
  if (typeof value === "bigint" && value >= 0n && value <= MAX_UINT64) {
    return value;
  }
  if (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0
  ) {
    return BigInt(value);
  }
  return fail(label + " must be an unsigned 64-bit integer");
}

function assertDigest(value: unknown): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array) || value.byteLength !== 32) {
    fail("content digest must be exactly 32 bytes");
  }
}

function assertManifest(value: MjkbV4Manifest): void {
  if (!value || typeof value !== "object") {
    fail("manifest must be an object");
  }
  if (value.schemaVersion !== MJKB_V4_MANIFEST_SCHEMA) {
    fail("unsupported schema version");
  }
  const chunkCount = asUint64(value.dataChunkCount, "dataChunkCount");
  if (chunkCount > 0xffff_ffffn) {
    fail("dataChunkCount exceeds the protocol maximum of 2^32-1");
  }
  asUint64(value.originalSize, "originalSize");
  asUint64(value.transformedStreamSize, "transformedStreamSize");
  assertDigest(value.contentDigest);
}

/** Encode the exact five-entry deterministic-CBOR MJKB V4 final manifest. */
export function encodeMjkbV4Manifest(value: MjkbV4Manifest): Uint8Array {
  assertManifest(value);
  const wire = new Map<number, DeterministicCborValue>([
    [0, value.schemaVersion],
    [1, asUint64(value.dataChunkCount, "dataChunkCount")],
    [2, asUint64(value.originalSize, "originalSize")],
    [3, asUint64(value.transformedStreamSize, "transformedStreamSize")],
    [4, value.contentDigest],
  ]);
  const encoded = encodeDeterministicCbor(wire, {
    maxBytes: MJKB_V4_MAX_MANIFEST_PLAINTEXT_BYTES,
    maxDepth: 2,
    maxItems: 16,
  });
  if (
    encoded.byteLength === 0 ||
    encoded.byteLength > MJKB_V4_MAX_MANIFEST_PLAINTEXT_BYTES
  ) {
    fail("manifest plaintext exceeds the protocol limit");
  }
  return encoded;
}

/** Strictly decode one canonical five-entry schema-1 manifest. */
export function decodeMjkbV4Manifest(bytes: Uint8Array): MjkbV4Manifest {
  if (
    !(bytes instanceof Uint8Array) ||
    bytes.byteLength === 0 ||
    bytes.byteLength > MJKB_V4_MAX_MANIFEST_PLAINTEXT_BYTES
  ) {
    fail("manifest plaintext length is invalid");
  }

  const decoded = decodeDeterministicCbor(bytes, {
    maxBytes: MJKB_V4_MAX_MANIFEST_PLAINTEXT_BYTES,
    maxDepth: 2,
    maxItems: 16,
  });
  if (!(decoded instanceof Map) || decoded.size !== 5) {
    fail("manifest must be a map with exactly five entries");
  }
  for (const key of [0, 1, 2, 3, 4]) {
    if (!decoded.has(key)) fail("manifest is missing map key " + key);
  }

  const schemaVersion = asUint64(decoded.get(0), "schemaVersion");
  if (schemaVersion !== BigInt(MJKB_V4_MANIFEST_SCHEMA)) {
    fail("unsupported schema version");
  }
  const contentDigest = decoded.get(4);
  assertDigest(contentDigest);

  const dataChunkCount = asUint64(decoded.get(1), "dataChunkCount");
  if (dataChunkCount > 0xffff_ffffn) {
    fail("dataChunkCount exceeds the protocol maximum of 2^32-1");
  }

  return Object.freeze({
    schemaVersion: MJKB_V4_MANIFEST_SCHEMA,
    dataChunkCount,
    originalSize: asUint64(decoded.get(2), "originalSize"),
    transformedStreamSize: asUint64(
      decoded.get(3),
      "transformedStreamSize",
    ),
    contentDigest: contentDigest.slice(),
  });
}
