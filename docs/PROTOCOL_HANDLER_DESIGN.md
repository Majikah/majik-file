# MJKB Protocol Handler Architecture

The TypeScript SDK supports MJKB V1–V4. The public `MajikFile` facade writes
V4 by default, decrypts V1–V4, and keeps V2/V3 writers available only through
explicit compatibility methods.

## Dispatch contract

The dispatcher validates the `MJKB` magic and reads the declared version byte.
V1, V2, and V3 are routed through their isolated JSON protocol handlers. V4
uses the fixed-header and deterministic-CBOR parser, then the authenticated
V4 container reader. The V4 reader verifies recipient wrapper authentication,
every chunk record, the final encrypted manifest, content digest, byte counts,
and exact EOF before committing its staging sink.

A parse, key, authentication, decompression, digest, or trailing-data failure
is terminal. No failure causes a retry with another protocol version. A
declared V4 container is never decoded through the legacy JSON codec.

## Version ownership

- **V1** is read-only. It keeps the historical `c` field and MIME-based
  compression inference, plus the existing recipient-key recovery behavior.
- **V2** retains whole-buffer AES-GCM, the explicit `z` compression flag,
  optional `ca` codec identifier, and the explicit `createV2()` compatibility
  writer.
- **V3** retains JSON metadata, chunked streaming AES-GCM records, per-record
  authentication, and the authenticated final manifest. `createV3()` is an
  explicit compatibility writer.
- **V4** uses deterministic-CBOR schema 1, explicit crypto suite identifiers,
  per-recipient authenticated CEK wrappers, authenticated chunk records, and
  a mandatory final manifest. It is the default `MajikFile.create()` format.

V1 and V2 share a legacy whole-buffer decryption helper because their
cryptographic body and recipient key recovery are compatible. Their
version-specific handlers still validate the declared version. V3 retains its
dedicated streaming reader. V4 is parsed/decrypted by its separate CBOR and
container code; it does not reuse the legacy JSON decoder.

## Public facade and migration

- `MajikFile.create()` writes a shared-mode V4 container.
- `MajikFile.createV2()` and `MajikFile.createV3()` are explicit compatibility
  writers. The V4 suite uses the fixed Zstandard profile; custom
  `CompressionCodec` adapters remain available through the explicit V2 path.
- `MajikFile.decrypt()` supports V1–V4. V4 plaintext is staged privately in
  memory and returned only after final-manifest verification succeeds.
- `MajikFile.inspect()` reads public structure and metadata without a key; it
  does not authenticate ciphertext or final manifests.
- `MajikFile.migrateToV4()` authenticates a V1/V2/V3 source and writes a new V4
  shared container. Provenance records source and target hashes. Legacy MJKS
  signature bytes remain source-only, unverified evidence.
- `MajikFile.fromJSONAndMigrateToV4()` and
  `MajikFile.fromJSONWithBlob(..., migrationOptions)` reconstruct a legacy
  record and binary as a V4-backed instance when source decrypting credentials
  and a new target owner/recipient policy are provided.
- Synchronous, keyless `MajikFile.fromJSON()` remains metadata restoration
  only. It cannot decrypt/re-encrypt predecessor bytes without credentials,
  so it preserves an attached binary as-is.

For large sources and external storage, use the explicit V4 streaming APIs or
`MajikFile.migrateToV4Adaptive()` with a transactional destination. The
binary-returning `MajikFile.create()` instance API continues to materialize
its final encrypted binary in memory.

## Security and compatibility boundaries

V1/V2 AES-GCM tags authenticate ciphertext only; their outer JSON metadata is
not bound as AAD. V1 MIME type and V2 `z`/`ca` fields influence
decompression, so successful body authentication does not prove those fields
are original. Migration provenance reports this distinction. V3 payload
metadata is bound into authenticated stream transcripts.

The repository uses runtime-generated V1/V2/V3 compatibility vectors because
provenance-backed binaries from released builds are not currently available.
Those vectors are not historical fixtures. Independent cryptographic review
of Rust/WASM legacy GCM and the full V4 protocol remains outstanding, as does
TypeScript/Rust byte-for-byte interoperability. Enabling V4 as the TypeScript
facade default does not complete those release gates.
