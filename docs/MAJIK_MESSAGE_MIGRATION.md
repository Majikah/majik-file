# Majik Message and MajikMessageFile Migration Notes

**Scope:** downstream applications that persist or exchange Majik File / Majik Message attachments. This document gives consumer guidance; it does not change the Majik Message database schema, object-storage layout, API, or delivery protocol.

## What changes with MJKB V4

New calls to **MajikFile.create()** write MJKB V4 by default. The binary format is selected by the MJKB header version byte. It is independent of the persisted JSON record's **schema_version**: do not use the row schema version to guess which binary parser should run.

The current reader still supports MJKB V1, V2, V3, and V4. Existing V1–V3 files are not rewritten on read. Migration is an explicit decrypt-and-re-encrypt operation.

V4 uses deterministic-CBOR metadata, ML-KEM-768 recipient CEK wrappers, HKDF-SHA-256, AES-256-GCM authenticated records, and an encrypted final manifest. Applications should use the package's facade or composite **MJKBV4** APIs; do not hand-assemble production containers from low-level framing helpers.

## Consumer rollout

1. **Upgrade and lock dependencies.** Update **@majikah/majik-file** and the lockfile in the message service, upload client, download client, and any worker that inspects or decrypts attachments. Confirm the deployed runtime meets Node.js 22.12+ where Node is used.
2. **Keep binary and record versioning separate.** Persist the encrypted MJKB bytes and the MajikFile / MajikMessageFile JSON record as separate artifacts as before. Use the actual binary header for protocol dispatch; keep **schema_version** for the JSON record shape only.
3. **Verify writer overrides.** New writes should use **MajikFile.create()** / the V4 composite writer. Remove any explicit V2/V3 compatibility writer selection unless an old consumer specifically requires it. A wrapper or subclass that bypasses the base factory should be checked for its own format selection.
4. **Keep private keys local.** Encryption needs only public identity material. Decryption requires the recipient's unlocked local ML-KEM secret key. Never place a MajikKey secret key or normalized decryption identity in message metadata, object metadata, logs, or remote requests.
5. **Set download resource limits.** The in-memory **MajikFile.decrypt()** facade applies a 100 MiB default V4 plaintext limit. Configure **maxBytes** for your application's actual memory policy. For large attachments, use **MJKBV4.decryptMjkbV4SharedContainer()** or **decryptMjkbV4PerRecipientContainer()** with a transactional staging sink, and always supply an application-specific **maxBytes** (plus an optional **maxExpansionRatio**). Do not publish staged plaintext before **commit()**.
6. **Keep storage updates transactional.** When migrating an attachment, write the new V4 object to a new unpublished key, verify the migration result and stored byte count, then atomically update the message/file record to point to the new object. Retain the old object until the application-level rollback/retention policy permits deletion. This package does not perform that storage transaction for you.
7. **Re-sign migrated binaries where required.** A signature attached to a V1–V3 source is preserved in migration provenance as unverified, source-container-only evidence. It is not a signature over the new V4 binary. Re-issue the appropriate signature over the new artifact when the application requires signed V4 attachments.

## Migration APIs

For a small predecessor file already materialized in memory:

~~~ts
import { migrateMajikFileToV4 } from "@majikah/majik-file/utils";

const migrated = await migrateMajikFileToV4(sourceBinary, {
  sourceIdentity: unlockedSourceKey,
  targetIdentity: newOwnerKey,
  recipients: newRecipientKeys,
});

await saveNewBinaryAndRecord(migrated.binary, migrated.provenance);
~~~

For replayable Blob input and storage-backed transactional output, use **migrateMajikFileToV4Adaptive()**. The target identity and additional recipients may be supplied as MajikKey instances or their public identity forms. The source identity must have its ML-KEM secret key available.

Migration is V1–V3 to V4 only. V4 is already current. Migration authenticates/decrypts the predecessor using its version-specific reader before creating the new container. V1/V2 source JSON metadata is not authenticated by its AES-GCM body tag; consumers should validate legacy filename, MIME type, and recipient information against trusted application records before reusing them.

## Compatibility expectations

| Consumer behavior | Expected result |
|---|---|
| Read an existing V1/V2/V3 attachment | Continue using the version-specific compatibility reader. |
| Write a new attachment with **MajikFile.create()** | Writes V4. |
| Keep a JSON record schema at its existing version | Does not change the binary format version. |
| Read V4 but cannot yet write V4 | Use the V4 reader; do not downgrade the file by editing its version byte. |
| Require V3 for a deployed legacy client | Use the explicit V3 compatibility writer only for that compatibility path. |
| Migrate a source with an attached MJKS signature | Treat the source signature as unverified evidence; sign the new bytes separately if needed. |

## Rollout verification

Before enabling V4 writes for a message flow, run the downstream application's tests against:
- its existing V1/V2/V3 fixtures and any provenance-backed historical files;
- V4 self-recipient and multi-recipient round trips;
- interrupted upload/download, truncated files, tampered wrappers/records/manifests, and failed staging commits;
- the app's configured **maxBytes**, storage quota, attachment policy, and rollback behavior;
- recipient keys supplied as locked public-only MajikKey instances for encryption and unlocked keys for decryption.

The Rust companion implements V4 readers and writers. Its CI exercises bidirectional TypeScript/Rust CLI cross-decryption for shared and per-recipient containers with compressed and uncompressed inputs, and both repositories consume the shared V4 fixture corpus. These checks cover the cases represented in the shared corpus and current CLI tests; they are not exhaustive negative-input conformance or an independent cryptographic audit. A Rust-only consumer should run the interoperability checks for the exact SDK revision it deploys and maintain its own resource limits and transactional storage policy.
