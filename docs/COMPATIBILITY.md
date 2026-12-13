# MJKB Compatibility and Migration

## Reader and writer matrix

The current TypeScript SDK reads MJKB V1, V2, V3, and V4. New containers are written as V4 by MajikFile.create().

| Format | Current writer | Current reader | Encoding / encryption model |
|---|---|---|---|
| V1 | None | Yes | Legacy JSON metadata; single-message AES-GCM body |
| V2 | MajikFile.createV2() | Yes | Legacy JSON metadata; whole-buffer AES-GCM; custom legacy codecs supported |
| V3 | MajikFile.createV3() | Yes | JSON payload with authenticated chunk-stream framing |
| V4 | MajikFile.create() | Yes | Deterministic-CBOR metadata; recipient CEK wrappers; authenticated chunk records and final manifest |

The version byte selects the reader. A declared V4 container is not retried as a legacy format after a V4 parse or authentication failure.

## Generated tests versus historical fixtures

The repository's compatibility suite constructs V1/V2/V3/V4 protocol vectors at test runtime using the production version-specific writers and the dedicated V1 wire-format builder. These tests exercise real KEM, AEAD, compression, framing, and migration paths. They are **generated compatibility vectors**, not archived files from released SDK/application builds.

There are currently no provenance-backed historical MJKB binary artifacts checked into the fixture corpus. A Rust AES-256-GCM primitive known-answer vector is an algorithm-level test, not a historical MJKB container fixture.

The tests exercise, among other paths:

- V1 single-recipient and group payloads.
- V2 single-recipient and group payloads, with compressed and uncompressed variants.
- V3 authenticated chunk-stream containers.
- V4 shared containers, recipient isolation, structural inspection, authenticated decrypt, and final-manifest handling.
- Cumulative V1–V4 inspection/decryption through the current facade.
- Legacy payload bounds, malformed UTF-8, canonical base64, exact ML-KEM/key-mask lengths, duplicate recipients, and historical group-cardinality limits.
- Migration success, failed source authentication, source signature provenance, staging rollback, cancellation, and resource-bound behavior.

Runtime-generated vectors prove the current implementation paths against test-generated protocol instances. They do not prove behavior of archived historical package builds.

## Legacy metadata authentication

### V1 and V2

V1/V2 use AES-GCM without supplying the outer JSON payload as associated data. The tag authenticates the encrypted body, not the metadata. A successful GCM finalization does not establish authenticity of:

- Filename, MIME type, or other descriptive metadata.
- Recipient list and recipient-related JSON values.
- V1 MIME-derived compression behavior.
- V2's explicit compression flag (z) or optional codec identifier (ca).

Changing these metadata values can alter or prevent plaintext reconstruction even if the encrypted body and tag are unchanged. Treat all V1/V2 JSON metadata as untrusted input. Migration provenance reports sourceMetadataIntegrity as not-bound-to-source-aead for these formats.

### V3 and V4

V3 binds its payload hash into the authenticated record/manifest transcript; the compatibility migration path marks its source metadata as bound to the source AEAD.

V4 uses a deterministic-CBOR metadata digest in the authenticated stream transcript, authenticated recipient CEK wrappers, authenticated data records, and a mandatory final manifest. Its reader stages plaintext and publishes only after all final checks succeed.

## Migration behavior

Migration is a decrypt-and-re-encrypt operation, not a metadata rewrite.

- MajikFile.migrateToV4() accepts V1/V2/V3, selects the declared-version reader, authenticates/decrypts the source, and produces a new V4 shared container.
- The source decrypting identity and the new V4 target owner/recipient set are separate inputs.
- V4 inputs are rejected by migrateToV4() because they are already current.
- fromJSONAndMigrateToV4() reconstructs a record/binary pair as a V4-backed instance and returns provenance.
- fromJSONWithBlob() offers a Blob convenience path. Supply migration options to automatically rebuild predecessor binaries.
- migrateToV4Adaptive() accepts replayable Blob input and a transactional destination. It chooses in-memory or streaming migration, with a bounded-memory strategy for larger files.

An attached source MJKS signature is preserved in provenance as unverified, source-container-only evidence. It is not attached to or represented as a signature over the new V4 bytes.

### V1/V2 whole-buffer migration

V1/V2 use one whole-message AES-GCM ciphertext and one final authentication tag; they are not independently authenticated chunk formats. The legacy Rust/WASM streaming decryptor and its two-pass migration path have been removed. V1/V2 decryption and migration now use the existing TypeScript whole-buffer AES-GCM implementation.

The adaptive migration API routes V1/V2 through its bounded in-memory path. A V1/V2 Blob larger than `maxInMemoryBytes` is rejected with guidance to raise the explicit threshold or use `migrateToV4()` with sufficient memory. It does not attempt a streaming fallback after an allocation failure. This keeps the single-message authentication boundary explicit and avoids retaining a separate custom streaming GCM implementation.

### V3 streaming migration

V3 can use its authenticated record reader and final manifest during streaming migration. Staged V4 output is committed only after source completion, target completion, and plaintext size/digest equality.

## Historical fixture contribution rules

The test/fixtures/mjkb/ directory is reserved for immutable, provenance-backed binaries. Add a fixture only with a companion manifest entry that records:

- Fixture ID and protocol version.
- Exact generating SDK/package version and source commit when available.
- Whether it came from an official released application or SDK.
- SHA-256 digest and exact byte length.
- Filename, MIME type, and compression behavior.
- Recipient count and test identity identifiers.
- A separate test-only decrypt identity artifact.
- Successful decryption before accepting the fixture.

Never fabricate a historical fixture by changing the version byte of a newer file. Never regenerate a frozen fixture during tests. Do not store production private keys, real user data, or personal files in the corpus. When provenance to a released build is unavailable, label the artifact as a generated protocol test vector.


## Downstream Majik Message consumers

For Majik Message and MajikMessageFile integration guidance—including binary-versus-record versioning, transactional attachment migration, signature renewal, and download resource ceilings—see [MAJIK_MESSAGE_MIGRATION.md](./MAJIK_MESSAGE_MIGRATION.md).
