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
- V3 single/group: `MajikFile.create()` generates the current stable streaming format.
- V4 single/shared-group: `encryptMjkbV4SharedContainer()` creates deterministic-CBOR metadata and an authenticated record/manifest stream with the owner as a recipient.

## What each test proves

- `MajikFile.inspect()` identifies V1–V4 metadata without a private key.
- `MajikFile.isValidMJKB()` performs structural validation for V1–V4.
- V1–V3 pass through the declared-version parser and `MajikFile.decrypt()`, which authenticates and decrypts with the matching legacy/version-specific handler.
- V4 uses `MajikFile.inspect()` for metadata and `decryptMjkbV4SharedContainer()` for authenticated decryption into a transactional staging sink. V4 is intentionally not routed through the legacy `MajikFile.decrypt()` facade yet.
- The current reader decrypts V1/V2/V3/V4 group containers for the owner and named recipient.
- V1/V2/V3 migration tests authenticate/decrypt each source before writing V4 and retain optional source-signature evidence without representing it as a signature over the new output.

## Automatic migration target

The preferred upgrade target is V4. `MajikFile.migrateToV4()` detects V1/V2/V3, uses the declared source version's reader, then encrypts directly into a V4 shared container. It does not first normalize through V3. V4 inputs are already current and are rejected by this migration API. The source file is not overwritten.

The current migration API decrypts legacy sources into memory before writing V4. A future storage-oriented streaming overload is still required for very large historical containers and for workflows that must avoid holding the full plaintext/container in memory.

## Frozen historical corpus remains a separate requirement

The `test/fixtures/mjkb/` directory remains reserved for immutable, provenance-backed binaries. A future artifact must include the generating SDK version/source commit, exact binary SHA-256 and byte length, public metadata, recipient test identities, and a separate test-only decrypt identity. A runtime-generated vector must never be relabelled as a historical fixture.
