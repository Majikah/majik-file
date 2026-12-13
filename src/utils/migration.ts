/**
 * Convenience wrappers for predecessor-to-V4 migration.
 *
 * These helpers accept MajikKey instances as well as the explicit identity
 * objects and normalize them once before delegating to MajikFile's canonical
 * migration implementations.
 */
import { MajikFile } from "../majik-file.js";
import type {
  MajikFileAdaptiveV4MigrationOptions,
  MajikFileAdaptiveV4MigrationResult,
  MajikFileV4MigrationOptions,
  MajikFileV4MigrationResult,
  MajikFileV4ReconstructionResult,
} from "../majik-file.js";
import type { MajikFileV4MigrationSink } from "../protocol/migration/streaming.js";
import type { MajikFileJSON } from "../core/types.js";
import type {
  MajikFileDecryptionIdentity,
  MajikFileEncryptionIdentity,
  MajikFileRecipient,
} from "../core/types.js";
import {
  normalizeMajikFileDecryptionIdentity,
  normalizeMajikFileEncryptionIdentity,
  normalizeMajikFileRecipient,
} from "./identity.js";

/** Migration options with source/target accounts already converted to identities. */
export type NormalizedMajikFileV4MigrationOptions<T extends MajikFileV4MigrationOptions = MajikFileV4MigrationOptions> =
  Omit<T, "sourceIdentity" | "targetIdentity" | "recipients"> & {
    readonly sourceIdentity: MajikFileDecryptionIdentity;
    readonly targetIdentity: MajikFileEncryptionIdentity;
    readonly recipients?: MajikFileRecipient[];
  };

/**
 * Normalize the source, target, and optional recipient keys for a V4
 * migration. Source MajikKey accounts must be unlocked; target/recipient
 * accounts may remain locked.
 */
export function normalizeMajikFileV4MigrationOptions<
  T extends MajikFileV4MigrationOptions,
>(
  options: T,
): NormalizedMajikFileV4MigrationOptions<T> {
  if (!options || typeof options !== "object") {
    throw new TypeError("V4 migration options are required");
  }
  return {
    ...options,
    sourceIdentity: normalizeMajikFileDecryptionIdentity(options.sourceIdentity),
    targetIdentity: normalizeMajikFileEncryptionIdentity(options.targetIdentity),
    ...(options.recipients === undefined
      ? {}
      : { recipients: options.recipients.map((recipient, index) =>
          normalizeMajikFileRecipient(recipient, `recipients[${index}]`),
        ) }),
  };
}

/**
 * Authenticate and migrate an MJKB V1–V3 artifact to V4.
 *
 * The source and target may be passed as MajikKey instances directly:
 *
 * ```ts
 * const migrated = await migrateMajikFileToV4(binary, {
 *   sourceIdentity: sourceKey,
 *   targetIdentity: targetKey,
 * });
 * ```
 */
export function migrateMajikFileToV4(
  source: Blob | Uint8Array | ArrayBuffer,
  options: MajikFileV4MigrationOptions,
): Promise<MajikFileV4MigrationResult> {
  return MajikFile.migrateToV4(
    source,
    normalizeMajikFileV4MigrationOptions(options),
  );
}

/**
 * Migrate a replayable Blob into a transactional destination using Majik
 * File's adaptive in-memory/streaming strategy.
 *
 * The destination must not publish staged plaintext or ciphertext until its
 * commit method is called by the migration implementation.
 */
export function migrateMajikFileToV4Adaptive(
  source: Blob,
  destination: MajikFileV4MigrationSink,
  options: MajikFileAdaptiveV4MigrationOptions,
): Promise<MajikFileAdaptiveV4MigrationResult> {
  return MajikFile.migrateToV4Adaptive(
    source,
    destination,
    normalizeMajikFileV4MigrationOptions(options),
  );
}

/**
 * Restore a metadata record while migrating its V1–V3 binary into a new V4
 * container. The returned provenance documents the source-only migration
 * evidence and any historical signature remains unverified.
 */
export function reconstructMajikFileAsV4(
  json: MajikFileJSON,
  source: Blob | Uint8Array | ArrayBuffer,
  options: MajikFileV4MigrationOptions,
): Promise<MajikFileV4ReconstructionResult> {
  return MajikFile.fromJSONAndMigrateToV4(
    json,
    source,
    normalizeMajikFileV4MigrationOptions(options),
  );
}
