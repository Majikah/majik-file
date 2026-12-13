# Runtime MJKB Compatibility Matrix

The repository does not currently contain provenance-backed binary files exported by older Majik File releases. The compatibility suite therefore generates mock predecessor containers at test time by reusing the format-specific writers and the V1 legacy wire-format builder.

These are **runtime-generated protocol compatibility vectors**, not frozen historical files. The test builders use real ML-KEM, AES-GCM, Zstandard, and the actual V2/V3/V4 encoders. No version byte is changed to impersonate another format.

## Cumulative reader contract

| Reader generation | Required readable formats | Exercised paths |
|---|---|---|
| V1 | V1 | V1 parser, V1 whole-buffer decryptor |
| V2 | V1, V2 | retained V1 reader + V2 parser/decryptor |
| V3 | V1, V2, V3 | retained V1/V2 readers + V3 stream reader |
| V4 | V1, V2, V3, V4 | all legacy handlers + V4 CBOR inspector and explicit authenticated container reader |

The matrix tests the cumulative compatibility contract against the version-specific production handlers retained in the current checkout. It is not a historical execution of archived V1/V2/V3 package builds. The V4 row is the key regression gate: the current V4-capable checkout must inspect and decrypt every predecessor format. The earlier reader-generation rows are explicit contract assertions over the predecessor set, not execution of old SDK binaries.

## Runtime fixture construction

- V1 single/group: `test/helpers/legacy-mjkb.ts` writes the documented V1 JSON layout and performs real ML-KEM/AES-GCM/Zstandard operations, including the historical V1 group-key recovery construction.
- V2 single/group: `MajikFile.createV2()` generates the whole-buffer compatibility format.
- V3 single/group: `MajikFile.createV3()` generates the explicit V3 compatibility format.
- V4 single/shared-group: `MajikFile.create()` generates deterministic-CBOR metadata and an authenticated record/manifest stream with the owner as a recipient; low-level stream APIs remain available for storage adapters.

## What each test proves

- `MajikFile.inspect()` identifies V1–V4 metadata without a private key.
- `MajikFile.isValidMJKB()` performs structural validation for V1–V4.
- V1–V3 pass through their declared-version parser and `MajikFile.decrypt()`, which authenticates and decrypts with the matching legacy/version-specific handler.
- V4 uses `MajikFile.inspect()` for structural metadata and `MajikFile.decrypt()` for authenticated decryption through the V4 container reader and transactional in-memory staging sink. The low-level `decryptMjkbV4SharedContainer()` API remains available for streaming/storage callers.
- The current reader decrypts V1/V2/V3/V4 group containers for the owner and named recipient through the public facade (V4 also has direct low-level namespace tests).
- V1/V2/V3 migration tests authenticate/decrypt each source before writing V4 and retain optional source-signature evidence without representing it as a signature over the new output.

## Automatic migration target

The preferred upgrade target is V4. `MajikFile.migrateToV4()` detects V1/V2/V3, uses the declared source version's reader, then encrypts directly into a V4 shared container. It does not first normalize through V3. V4 inputs are already current and are rejected by this migration API. The source file is not overwritten.

The convenience `MajikFile.migrateToV4()` API decrypts legacy sources into memory before writing V4. For replayable Blob input and a transactional destination, use `MajikFile.migrateToV4Adaptive()` to select in-memory or streaming migration.

## Adaptive streaming migration coverage

The V3 adaptive suite uses a replayable Blob and verifies the authenticated chunk/manifest decrypt-to-encrypt bridge, source/target digest equality, optional MJKS provenance, and transactional commit/abort. The V1/V2 suite uses runtime-generated legacy single/group containers and verifies that the original whole-message GCM authentication boundary is preserved across arbitrary stream chunk splits.

V1/V2 migration takes two passes because their binary headers do not contain a trusted plaintext length. Pass one validates the final AES-GCM tag and the optional single Zstandard frame while calculating size and SHA-256 without retaining plaintext. Pass two performs the same checks while streaming into V4; the source digest/size must match the first pass and V4's plaintext digest before commit. Corrupt tags, truncated ciphertext, excess plaintext, excessive Zstandard windows, and decompressor failures abort the staged destination. Provisional bytes from the incremental GCM update method never go to a published plaintext sink.

Legacy metadata integrity differs by version. V1/V2 use AES-GCM without AAD, so their JSON metadata (including filename, MIME type, compression flag/algorithm, and recipient metadata) is not authenticated by the ciphertext tag. The migration provenance reports `sourceMetadataIntegrity: "not-bound-to-source-aead"` even when the encrypted body authenticates. V3 binds its payload hash into authenticated record/manifest AAD and reports `sourceMetadataIntegrity: "bound-to-source-aead"`.

The Rust streaming AES/GCM implementation has a fixed AES-256-GCM known-answer test and deterministic randomized differential tests against the separate RustCrypto aes-gcm 0.10.3 one-shot implementation. Differential cases cover variable payload sizes and arbitrary input chunk boundaries. It also rejects modified ciphertext/tags, truncated tags, wrong keys, invalid key/nonce lengths, and use after finalization. A WASM-facade regression test verifies that borrowed key/nonce input buffers are zeroized during construction. PR #20 adds a cargo-fuzz target and a scheduled/PR-triggered fuzz workflow. The configured 60-second PR fuzz run completed without a crash artifact; this limited run is not evidence of a completed external audit or absence of bugs. TypeScript integration tests exercise V1/V2 single and group recipient recovery, compressed and uncompressed V2, V1 MIME-based compression inference, source signature provenance, and destination rollback. These are generated compatibility vectors, not frozen historical release artifacts.

## Frozen historical corpus remains a separate requirement

The `test/fixtures/mjkb/` directory remains reserved for immutable, provenance-backed binaries. A future artifact must include the generating SDK version/source commit, exact binary SHA-256 and byte length, public metadata, recipient test identities, and a separate test-only decrypt identity. A runtime-generated vector must never be relabelled as a historical fixture.


## PR #21 — adversarial legacy payload parsing

The common V1/V2 decoder now applies the same 1 MiB JSON payload ceiling used by Blob migration before parsing, rejects invalid UTF-8, and validates exact single-recipient versus group-recipient structure. ML-KEM ciphertext fields must be canonical base64 for exactly 1,088 bytes; group encrypted-AES-key masks must be canonical base64 for exactly 32 bytes. Group entry count is limited to the owner plus 32 recipients, duplicate fingerprints are rejected, and legacy metadata/fingerprint/algorithm text is bounded.

The key resolver repeats the recipient key-material checks so direct callers cannot bypass the parser by constructing a typed payload manually. Adversarial tests cover oversized declared lengths, malformed UTF-8, ambiguous recipient shape, malformed base64/lengths, oversized and duplicate group entries, invalid metadata types, unpaired surrogates, and defensive resolver behavior.

These checks validate structure and resource bounds only. They do not authenticate V1/V2 JSON metadata or resolve the legacy compression ambiguity described above.


The legacy reader bound is intentionally separate from the current write policy. The historical V1 specification permits up to 100 additional recipients; V1/V2 parsing and inspection therefore accept up to 101 group-key entries including the owner. The current creation policy may remain lower without making older, spec-conforming files unreadable. PR #21 tests both acceptance at the historical ceiling and rejection above it.


## PR #22 — V4 default and credential-backed record reconstruction

New `MajikFile.create()` calls produce MJKB V4; predecessor fixture builders
must explicitly call `createV3()` or `createV2()`. `MajikFile.decrypt()`
authenticates V4 records and the final manifest before returning plaintext.

`MajikFile.fromJSONAndMigrateToV4(json, source, options)` rebuilds legacy
V1/V2/V3 record+binary pairs as new V4-backed `MajikFile` instances and returns
migration provenance. `fromJSONWithBlob(json, blob, migrationOptions)` provides
the Blob convenience path. A V4 source is fully authenticated before it is
returned with null migration provenance. Synchronous, keyless `fromJSON()`
remains metadata-only: it cannot reconstruct encrypted bytes without the
source private identity and target public recipient policy.

The facade's binary-returning writer collects the final V4 bytes in memory to
preserve the existing `MajikFile` instance contract. Callers needing direct
bounded-memory storage writes should use the explicit `MJKBV4` stream APIs.
`createV2()` and `createV3()` exist for compatibility only.
