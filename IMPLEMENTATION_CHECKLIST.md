# Majik File V2 / MJKB V4 — Implementation Checklist

**Last updated:** 2026-12-13  
**Master plan:** [MASTERPLAN.md](./MASTERPLAN.md)  
**V4 draft:** [docs/MJKB_V4_PROPOSAL.md](./docs/MJKB_V4_PROPOSAL.md)

This is the living task tracker for the Majik File protocol upgrade. Every PR must update the relevant checkboxes and the PR history below. A task is not complete until its tests and documentation gates pass.

Legend: [x] complete, [ ] not complete, [-] deliberately deferred or blocked.

## Phase 0 — Planning and repository baseline

### Architecture baseline
- [x] Inspect current TypeScript repository structure and default branch.
- [x] Record current MJKB V1/V2/V3/V4 behavior, current V4 write default, and explicit V2/V3 compatibility writers.
- [x] Identify existing streaming encryption and compression implementation.
- [x] Record legacy XOR-based group CEK wrapping as V1–V3-only compatibility behavior.
- [x] Identify Majik Key and Majik Signature reference APIs.
- [x] Record Rust port parity requirement.
- [x] Create and maintain MASTERPLAN.md.
- [x] Create and maintain this checklist.
- [x] Add a V4 draft specification with explicit planned/not-implemented status.
- [x] Label the existing MJKB_SPEC.md as a V1 historical specification.
- [x] Add a PR template that requires plan/checklist/spec maintenance.

### Dependency baseline
- [x] Update @majikah/majik-key to ^1.4.0.
- [x] Update @majikah/majik-signature to ^2.2.0.
- [x] Update @noble/post-quantum to ^0.8.0.
- [x] Update @stablelib/sha256 to ^2.0.3.
- [x] Update @types/node to ^26.6.12.
- [x] Confirm TypeScript ^7.0.2 and Vitest ^5.1.2 were already at the current stable versions in the Majik manifests inspected for this PR.
- [x] Retain @stablelib/aes ^2.0.1 and @stablelib/gcm ^2.0.1; no newer compatible releases were identified in the inspected upstream manifests.
- [-] Reconcile the NPM release line for @structured-world/structured-zstd before changing the existing ^0.4.4 requirement. Public metadata and the upstream source repository did not provide a sufficiently consistent newer release to justify changing it.
- [x] Synchronize package-lock.json with updated direct dependencies and the dependency closure used by current Majik Key / Signature releases.
- [x] Update CI to Node 22 and 24 because Majik Signature 2.2.0 declares Node >=22.12.0.
- [x] Preserve existing Majik File signature behavior through the explicit Majik Signature V1 handler.
- [x] Confirm full CI typecheck, tests, and build on Node 22 and 24 before merging.
- [x] Confirm CodeQL and Socket security checks passed on the merge commit.
- [x] Confirm lockfile installation through clean npm ci on both Node matrix jobs.

## Phase 1 — Legacy compatibility fixtures and contract approval

### Compatibility baseline and handler contracts (PR #4)
- [x] Add runtime-generated V1 single-recipient reader coverage using real ML-KEM, AES-GCM, and Zstandard operations.
- [x] Add runtime-generated V1 group-recipient reader coverage for owner, named recipient, and outsider rejection.
- [x] Add V2 group-recipient compatibility-writer/reader round-trip coverage.
- [x] Confirm existing V3 streaming tests cover single-recipient and group-recipient paths.
- [x] Add KEMHandler contract using Majik Key KeyId and key-purpose semantics.
- [x] Add EncryptionHandler contract with mandatory associated data and explicit authentication failure behavior.
- [x] Add KeyDerivationHandler contract with explicit salt, info, and output length.
- [x] Approve reuse of Majik Signature HashHandler/MajikHash and the existing CompressionCodec contract.
- [x] Add the V4 CryptoSuite descriptor contract; runtime registry remains a later implementation phase.
- [x] Correct account fingerprint documentation and define a separate V4 KEM-key fingerprint field.
- [x] Add a V4 cryptographic security review checklist.
- [x] Add a fixture corpus policy and provenance ledger; no historical binary is claimed as checked in.

- [ ] Collect real historical V1 MJKB fixtures from released builds or known production samples.
- [ ] Collect real historical V2 MJKB fixtures.
- [ ] Collect real historical V3 single-recipient fixtures.
- [ ] Collect real historical V3 group-recipient fixtures.
- [ ] Record provenance and generating SDK version for every fixture.
- [ ] Verify each fixture can be parsed and decrypted with its intended identity.
- [ ] Add wrong-key, truncated payload, malformed length, and tampered ciphertext fixtures.
- [ ] Verify V1 compression inference against historical samples.
- [ ] Verify V2 whole-buffer AES-GCM compatibility.
- [ ] Verify V3 chunk AAD, ordering, nonce schedule, manifest, and trailing-data rejection.
- [ ] Freeze fixtures so future refactors do not regenerate them from the code under test.
- [x] Approve KEMHandler contract and algorithm identifier rules.
- [x] Approve EncryptionHandler contract and authenticated-data requirements.
- [x] Approve KeyDerivationHandler contract and HKDF context format.
- [x] Approve hash/compression handler integration.
- [x] Approve CryptoSuite descriptor and unsupported-algorithm policy; registry implementation is Phase 3.
- [x] Approve recipient identity and KEM-key fingerprint model.
- [x] Define the V4 header, payload bounds, chunk stream, and final manifest in docs/MJKB_V4_WIRE_SPEC.md (PR #7 merged).
- [x] Create a security review checklist for the V4 key schedule.

## Phase 2 — Protocol scaffolding

### Versioned handlers and dispatcher (PR #5)
- [x] Introduce the ProtocolHandler contract with parse and decrypt operations.
- [x] Introduce an explicit version-byte dispatcher for V1, V2, and V3.
- [x] Add a version-scoped V1 structural/decryption handler while retaining the shared binary-header codec.
- [x] Add a version-scoped V2 structural/decryption handler while retaining the explicit compatibility writer.
- [x] Add a version-scoped V3 parser and streaming-decryption handler.
- [x] Preserve the explicit V2 compatibility writer.
- [x] Add V1/V2/V3 protocol namespaces and public dispatcher exports.
- [x] Ensure unknown versions and malformed magic fail closed.
- [x] Ensure a handler's parse or authentication failure never triggers another version handler.
- [x] Route runtime-generated V1/V2/V3 compatibility cases through the dispatcher.
- [ ] Run provenance-backed frozen V1/V2/V3 historical fixtures through the dispatcher; these binaries have not yet been supplied.

## Phase 3 — Crypto handler registry

### Concrete adapters and runtime registries (PR #6 — merged at ab908e93)
- [x] Implement KEMHandler interface and immutable registry.
- [x] Validate KEM handlers against Majik Key purpose, implemented flag, and allowed maturity status.
- [x] Implement ML-KEM-768 adapter backed by Majik Key 1.4.0 primitives.
- [x] Validate ML-KEM-768 public-key, secret-key, encapsulation, and shared-secret sizes.
- [x] Preserve variable shared-secret lengths in the KEM contract; the V4 protocol delegates key sizing to the selected KDF.
- [x] Implement AES-256-GCM EncryptionHandler with mandatory associated data.
- [x] Declare and validate explicit 32-byte key, 12-byte nonce, and 16-byte tag metadata.
- [x] Ensure AEAD authentication failure returns null and AES/GCM state is cleaned up.
- [x] Implement HKDF-SHA-256 using Noble Hashes 2.5.0.
- [x] Validate HKDF input/output bounds and zeroize the extracted PRK.
- [x] Add distinct V4 context labels for content-key and recipient-wrap-key derivation; exact transcript encoding remains Phase 4.
- [x] Reuse Majik Signature MajikHash and HASH_HANDLER_REGISTRY.
- [x] Reuse CompressionCodec with an immutable Zstandard codec registry.
- [x] Implement immutable AEAD and KDF registries.
- [x] Implement CryptoSuiteRegistry with fail-closed validation of KEM, KDF, AEAD, hash, compression, and explicit stream-profile references.
- [x] Register a provisional default V4 suite descriptor; it does not enable V4 writes.
- [x] Add RFC 5869 known-answer, KEM encapsulation/decapsulation, AEAD known-answer/AAD/tamper, registry-validation, and suite-validation tests.
- [ ] Add more ML-KEM parameter-set adapters only when their Majik Key key-generation and persisted-key lifecycle are supported and tested.
- [x] Define final KDF transcript bytes, recipient AAD, and stream profile in docs/MJKB_V4_WIRE_SPEC.md (PR #7).
- [ ] Prove transcript bytes with executable TypeScript vectors and identical Rust vectors in Phase 4.

## Phase 4 — MJKB V4 CBOR and shared encryption

### Normative wire contract (PR #7)

- [x] Fix the 21-byte V4 header and explicit big-endian payload length.
- [x] Define deterministic CBOR payload schema 1, exact map keys, and strict parser limits.
- [x] Define the suite identifiers and initial ML-KEM-768 / HKDF-SHA-256 / AES-256-GCM / SHA-256 / Zstandard mapping.
- [x] Define account identity versus KEM public-key fingerprint semantics.
- [x] Define exact KEM fingerprint, HKDF salt/info, wrapper AAD, metadata digest, chunk AAD, and manifest AAD transcripts.
- [x] Define CEK lifecycle, recipient wrapping, nonce schedule, record framing, and final manifest.
- [x] Review and merge the normative wire specification PR (#7).
- [x] Add executable TypeScript known-answer vectors for deterministic CBOR and cryptographic transcripts (PRs #8 and #9).
- [ ] Add matching Rust vectors and prove byte-for-byte CBOR/transcript parity.

### Cryptographic transcript primitives (PR #9)

- [x] Implement domain-separated KEM public-key fingerprint derivation.
- [x] Implement exact recipient HKDF salt and info transcript and a 32-byte HKDF-SHA-256 derivation helper.
- [x] Implement exact authenticated CEK-wrapper AAD.
- [x] Implement exact metadata digest validation and derivation.
- [x] Implement exact data-chunk and final-manifest AAD.
- [x] Implement nonce derivation with the protocol's maximum record counter.
- [x] Add fixed known-answer vectors for every transcript and nonce boundary.
- [ ] Generate the same transcript vectors in Rust and prove byte-for-byte parity.

### Envelope header and record framing (PR #10)

- [x] Encode and parse the fixed 21-byte V4 header with bounded big-endian payload length.
- [x] Encode and parse the complete header plus deterministic-CBOR schema-1 metadata block.
- [x] Encode and parse 13-byte data/manifest record headers and complete individual records.
- [x] Enforce ciphertext length bounds, consecutive data counters, full-sized non-final chunks, and manifest counter/cardinality rules.
- [x] Require a mandatory final manifest, including zero-chunk empty-file framing; reject post-manifest records and EOF before the manifest.
- [x] Authenticate/decrypt V4 data records using the selected suite AEAD, nonce schedule, and exact chunk AAD (PR #11; uncompressed profile).
- [x] Encrypt/decrypt the five-entry deterministic-CBOR final manifest and verify chunk count, sizes, and SHA-256 digest (PR #11).
- [x] Require exact EOF after the manifest and abort staged output on authentication, format, size, digest, or cancellation failure (PR #11).
- [x] Add streaming Zstandard compression/decompression, one-frame validation, and strict decompression limits (PR #12).
- [ ] Add equivalent Rust header, record, manifest, and stream validation with shared vectors.

### TypeScript CBOR and shared-mode implementation

- [x] Implement the restricted deterministic-CBOR encoder/decoder for unsigned integers, byte/text strings, arrays, integer-keyed maps, booleans, and null.
- [x] Reject non-shortest values, unordered/duplicate map keys, invalid UTF-8, indefinite lengths, tags, negative integers, floats, unsupported simple values, and trailing bytes.
- [x] Enforce payload byte, nesting-depth, and total-item limits.
- [x] Implement MJKB V4 schema-1 payload encode/decode validation and exact field/recipient constraints.
- [x] Add fixed canonical CBOR primitive vectors and payload round-trip/negative tests.
- [ ] Add independent full-payload and cryptographic transcript vectors, then matching Rust vectors.
- [x] Encode cryptographic fields as native CBOR byte strings in the explicit V4 shared-container writer.
- [x] Enforce caller-configured input/output limits and exact source/decrypted sizes in the uncompressed V4 stream engine (PR #11).
- [x] Enforce bounded decompression output and expansion limits in the V4 reader using the exact declared original-size bound, a default 128 MiB window ceiling, and optional caller expansion/output limits (PR #12).
- [x] Implement the fixed 21-byte V4 header encoder/parser and strict metadata-block codec (PR #10).
- [x] Implement the 13-byte record-header codec, complete-record framing helpers, and ordered record-sequence validator (PR #10).
- [x] Resolve the exact suite identifier through CryptoSuiteRegistry and reject unknown or mismatched stream/hash/AEAD components (PR #11).
- [x] Implement recipient KEM encapsulation through the selected suite KEM handler.
- [x] Derive recipient-specific wrapping keys with the suite KDF and frozen HKDF transcript.
- [x] Replace V4 XOR wrapping with independently authenticated AES-256-GCM CEK wrappers.
- [x] Bind recipient identity, KEM ID, KEM key fingerprint, suite, encapsulation digest, and container ID into wrapper AAD.
- [x] Implement one fresh shared-mode CEK and one fresh container ID.
- [x] Require the owner as an explicit shared-mode recipient; reject duplicate identity and KEM-key fingerprints.
- [x] Sort shared-mode recipient entries by raw UTF-8 identity-fingerprint bytes.
- [x] Implement recipient CEK recovery with account identity and locally recomputed KEM public-key fingerprint checks.
- [x] Collapse recipient selection, decapsulation, and wrapper authentication failures to one decryption error.
- [x] Best-effort wipe KEM shared secrets and derived wrapping keys; expose explicit caller-owned CEK destruction.
- [x] Implement chunked AES-256-GCM V4 encryption for the uncompressed stream profile (PR #11).
- [x] Implement authenticated V4 decryption for the uncompressed stream profile (PR #11).
- [x] Implement the mandatory encrypted deterministic-CBOR final manifest and verify its counts, sizes, and content digest (PR #11).
- [x] Add streaming Zstandard compression/decompression to the V4 writer/reader (PR #12; one standard frame, no dictionaries/skippable/concatenated/trailing data).
- [x] Reject duplicate/reordered/truncated/trailing records through the V4 sequence validator and exact-EOF reader.
- [x] Add uncompressed V4 stream round-trip, empty-file, multi-chunk, tamper, wrong-CEK, truncation, counter-gap, trailing-byte, and output-limit tests (PR #11).
- [x] Add compressed V4 empty, compressible, multi-record, checksum, single-frame, dictionary/skippable, window-limit, truncation, and expansion-limit tests (PR #12).
- [x] Add end-to-end V4 owner-only shared-container tests.
- [x] Add V4 shared-recipient tests with owner plus multiple recipients.
- [x] Verify one shared ciphertext is decryptable by every authorized recipient.
- [x] Verify identity mismatches, local KEM-key mismatches, and altered wrappers cannot recover the CEK.

### Shared-mode recipient key orchestration (PR #13)

- [x] Add a suite-selected recipient key handler using the immutable KEM, KDF, and AEAD registries.
- [x] Generate one fresh 32-byte CEK and one random 16-byte container ID for a shared distribution.
- [x] Require the owner as an explicit participant and enforce the 33-entry schema limit.
- [x] Reject duplicate account fingerprints and duplicate KEM public-key fingerprints.
- [x] Sort recipient entries by raw UTF-8 account-fingerprint bytes.
- [x] Encapsulate separately for each participant and wrap the same CEK using the frozen HKDF and wrapper AAD transcripts.
- [x] Verify account identity and recomputed local KEM public-key fingerprint before decapsulation.
- [x] Collapse recipient lookup, KEM decapsulation, and wrapper authentication failures to one error.
- [x] Best-effort wipe KEM shared secrets and derived wrapping keys; make returned CEK destruction explicit.
- [x] Test owner plus multiple-recipient CEK recovery, duplicate rejection, key/identity mismatch, tampering, transplantation, recipient bounds, and CEK destruction.
- [x] Compose the recipient envelope into the deterministic-CBOR payload, fixed V4 header, and authenticated stream writer (PR #14).
- [x] Add a streaming shared-container reader that unwraps the selected CEK before authenticated stream decryption and replays the bounded metadata prefix (PR #14).
- [x] Add end-to-end shared-ciphertext decryption tests for the owner and every authorized recipient (PR #14).
- [x] Verify recipient selection/unwrap failures abort the staging transaction without publishing plaintext (PR #14).
- [x] Verify tampered stream data/manifest aborts the staging transaction (PR #14).
- [ ] Add matching shared-container fixtures and byte-for-byte cross-language TypeScript/Rust tests.


### Shared-mode complete container composition (PR #14)

- [x] Add `encryptMjkbV4SharedContainer()` to combine recipient wrapping, schema-1 payload encoding, the 21-byte header, and the authenticated record/manifest stream.
- [x] Generate a separate fresh 12-byte content-stream nonce base; the container ID and wrapping nonces remain independently generated.
- [x] Use the same shared CEK for every wrapper and the single content stream.
- [x] Add `decryptMjkbV4SharedContainer()` to parse bounded metadata, select/unwrap the local recipient key, and replay the exact bytes into the authenticated stream reader.
- [x] Best-effort wipe the recovered CEK after stream completion/failure.
- [x] Abort the staging sink on recipient selection/unwrap failure; leave post-delegation abort handling to the stream reader without duplicate abort calls.
- [x] Support byte arrays, ArrayBuffers, ReadableStreams, and AsyncIterables as stream sources.
- [x] Test owner-only and owner-plus-multiple-recipient encryption, same-ciphertext recovery, compressed round-trip, unauthorized identity rejection, tampering, staging abort, and chunked source streaming.
- [ ] Integrate the low-level V4 APIs into the stable MajikFile facade after Rust parity and independent review.
- [ ] Add shared TypeScript/Rust fixtures and prove byte-identical metadata and end-to-end container behavior.


## Phase 5 — Per-recipient distribution

- [x] Define typed distribution request and response contracts (PR #15).
- [x] Include owner as an explicit participant and produce the owner's output (PR #15).
- [x] Keep account identity and KEM public-key fingerprints distinct through the recipient key handler.
- [x] Generate a separately random CEK for each participant (PR #15).
- [x] Perform a separate KEM encapsulation and authenticated CEK wrap for each participant (PR #15).
- [x] Encrypt a separate container and authenticated content stream for each participant (PR #15).
- [x] Ensure each container contains exactly its intended recipient entry (PR #15).
- [ ] Write an optional standalone distribution-manifest artifact; the typed result currently provides output-to-recipient mapping.
- [x] Preserve only public recipient identity metadata; do not include private material (PR #15).
- [x] Add bounded-concurrency multi-writer streaming (default 1, maximum 4) (PR #15).
- [ ] Add a bounded spool/tee path to process and compress a source once; the initial implementation reopens the source per recipient to avoid whole-file buffering.
- [x] Add ten-recipient cardinality test, including the owner (PR #15).
- [x] Prove each recipient can decrypt only their own output (PR #15).
- [x] Prove CEK generation is independent and outputs have distinct container IDs, nonce bases, wrappers, encapsulations, and ciphertexts (PR #15 tests).
- [x] Add cancellation and partial-output rollback tests; require a cleanup callback for completed outputs (PR #15).

### TypeScript per-recipient implementation (PR #15)

- encryptMjkbV4PerRecipientDistribution() accepts owner/recipient identities plus source and destination factories. Each non-byte source must be a fresh ReadableStream or AsyncIterable. A reusable Uint8Array or ArrayBuffer may be returned repeatedly.
- Each output is a schema-1 V4 payload with mode per-recipient and exactly one recipient wrapper. Its CEK, container ID, encapsulation, wrapper nonce, stream nonce base, record stream, and encrypted manifest are generated independently.
- The implementation verifies that every source factory invocation produced the same plaintext SHA-256 digest, keeps results in owner-first input order, and limits active outputs to four.
- Active stream writes abort on cancellation or failure. Because a completed WritableStream artifact cannot be retracted generically, callers must supply cleanupOutput to roll back completed outputs. A distinct on-disk distribution manifest is not yet generated.
- Matching Rust support, cross-language fixtures, public-facade integration, historical compatibility fixtures, and independent review remain open.

## Phase 6 — Migration and public API

- [x] Implement version-neutral parse/inspection model for MJKB V1–V4 (PR #16).
- [x] Implement `MajikFile.inspect()` without requiring private keys (PR #16).
- [x] Add cumulative V1/V2/V3/V4 predecessor-reader compatibility matrix using runtime-generated containers (PR #17).
- [x] Ensure V4 structural validation recognises V4 header/CBOR metadata through `MajikFile.isValidMJKB()` (PR #17).
- [x] Implement automatic V1/V2/V3 detection and authenticated decrypt-and-re-encrypt migration directly into V4 shared containers (PR #17).
- [x] Require successful predecessor authentication/decryption and decompression before V4 encryption starts (PR #17).
- [x] Preserve source artifact, source container, plaintext, and target V4 container SHA-256 hashes (PR #17).
- [x] Preserve exact old MJKS signature bytes and parsed evidence as source-only, unverified provenance; never attach it to the V4 target (PR #17).
- [x] Add transactional adaptive Blob-to-storage V3 streaming migration directly into V4, with replayable memory-pressure fallback and verify-before-commit semantics (PR #18).
- [x] Implement and automate bounded V1/V2 two-pass streaming migration (PR #19): Rust AES-256 block cipher, original single-message authentication boundary, transactional V4 rollback, and WASM key/nonce input-copy zeroization.
- [ ] Independently review the new Rust/WASM AES-GCM/GHASH implementation and provisional-plaintext lifecycle; automated tests and dependency selection are not an independent audit.

- [ ] Add optional re-signing of migrated containers.
- [ ] Add createDistribution() shared and per-recipient modes.
- [ ] Keep create() stable for one-file shared mode.
- [x] Make V4 the default writer in the TypeScript `MajikFile` facade; retain explicit `createV2()` and `createV3()` compatibility writers (PR #22).
- [ ] Add version-specific package exports.
- [ ] Add V2 Majik Signature adapter and explicit async verification design.
- [x] Document read-only inspection and its unauthenticated boundary (PR #16).
- [x] Document the runtime compatibility matrix and automatic V1/V2/V3-to-V4 migration semantics (PR #17).

### PR #20 — legacy streaming migration security hardening

- Replace the hand-written GHASH field multiplication with RustCrypto GHASH 0.6.0; its `zeroize` feature forwards to the underlying POLYVAL state.
- Keep the stream framing/tag-retention logic explicit and preserve one whole-message GCM authentication boundary for V1/V2.
- Add AES-256-GCM fixed known-answer coverage and deterministic randomized differential tests against the separate AES-GCM 0.10.3 one-shot implementation across arbitrary chunk boundaries.
- [x] Add a libFuzzer target for arbitrary message bytes, chunk schedules, and ciphertext/tag mutations, with scheduled and PR-triggered CI execution.
- [x] Add `sourceMetadataIntegrity` to migration provenance. V1/V2 report `not-bound-to-source-aead` because their legacy JSON payload is not passed as GCM AAD; V3 reports `bound-to-source-aead` because its payload hash is included in authenticated stream transcripts.
- [x] Test that editing a V2 filename without changing the ciphertext/tag still authenticates the body, and that provenance explicitly reports metadata as unbound. Test V3 provenance reports metadata as AEAD-bound.
- [ ] Keep external independent cryptographic review and provenance-backed historical V1/V2 fixtures as release gates.

**Validation evidence:**
- Exact final PR head `afd8d7ccc4e57c649a3a8ce1f69994fb2da5d973`: Node 22 and Node 24 Rust tests, TypeScript type-check, lint, migration/integration tests, and build passed.
- The same final head passed CodeQL JavaScript/TypeScript and Actions, Socket Security Pull Request Alerts and Project Report, and the scheduled `cargo-fuzz` legacy GCM target's configured 60-second run with no crash artifact.
- PR #20 was merged as `5bf9f946f678d9f589f044b1337c1a5fc38e4de1`. This automated evidence does not satisfy the independent review gate.

### PR #21 — bounded V1/V2 legacy payload parsing

- [x] Apply the existing 1 MiB legacy JSON ceiling consistently in the shared decoder before JSON parsing, including whole-buffer read/decrypt entry points.
- [x] Decode payload JSON with fatal UTF-8 handling.
- [x] Require exactly one V1/V2 recipient representation and validate single/group key entries before cryptographic key recovery.
- [x] Require canonical base64 ML-KEM ciphertexts of exactly 1,088 bytes and encrypted AES-key masks of exactly 32 bytes.
- [x] Preserve the historical V1/V2 read ceiling of 100 additional recipients (101 entries including owner), separately from the current new-file creation limit; reject counts above the historical ceiling, duplicate fingerprints, and unbounded legacy text/algorithm fields.
- [x] Revalidate key material inside the public resolver so callers cannot bypass the parser's checks by constructing a typed payload manually.
- [x] Add adversarial parser/resolver tests for over-limit JSON, invalid UTF-8, ambiguous recipient shape, malformed key material, historical maximum recipient count, duplicate/excess recipients, and malformed V1/V2 metadata.
- [ ] Obtain independent cryptographic review using [the Legacy V1/V2 AES-GCM Streaming Migration Review Guide](./docs/LEGACY_STREAMING_GCM_REVIEW_GUIDE.md).
- [ ] Obtain provenance-backed historical V1/V2 binary fixtures; runtime-generated compatibility containers are not substitutes.

**Validation evidence (implementation commit `661924dce61db3e74ea06433096973001870f99d`):**
- Node 22 and Node 24: Rust streaming GCM tests, TypeScript type-check, lint, 17 test files / 251 tests (including 29 legacy payload hardening cases), and build all passed.
- CodeQL JavaScript/TypeScript and Actions passed with no new alerts.
- Socket Security Project Report passed; PR Alerts completed as skipped because the change introduced no dependency diff.
- This evidence is automated validation, not an independent cryptographic review.

### PR #22 — V4 default writer and automatic reconstruction

- [x] Make `MJKB_VERSION` identify the latest V4 wire format while retaining a separate V1/V2/V3 legacy JSON version list.
- [x] Route all default `MajikFile.create()` calls through the V4 deterministic-CBOR shared-container writer.
- [x] Preserve `createV2()` and add `createV3()` as explicit legacy compatibility writers.
- [x] Keep custom `CompressionCodec` implementations off the fixed V4 suite; retain their V2 compatibility path and reject them clearly on V4/V3 paths.
- [x] Route `MajikFile.decrypt()` through the authenticated V4 reader for shared and per-recipient V4 containers while preserving V1–V3 dispatch behavior.
- [x] Stage in-memory V4 plaintext privately and return it only after final manifest, content digest, byte count, and exact EOF checks succeed.
- [x] Make structural group detection and `canDecryptMJKB()` version-neutral for V4 recipient metadata.
- [x] Add `fromJSONAndMigrateToV4()` and `fromJSONWithBlob(..., migrationOptions)` to reconstruct V1/V2/V3 binaries as new V4-backed records with source provenance.
- [x] Authenticate already-V4 input through the final manifest before returning it from the reconstruction helper.
- [x] Keep keyless/synchronous `fromJSON()` metadata-only; it cannot re-encrypt predecessor bytes without a source private identity and target public recipient policy.
- [x] Add regression tests for V4-default creation, explicit V3 compatibility writing, facade V4 decryption, and authenticated legacy-record reconstruction.
- [ ] Complete TypeScript/Rust byte-for-byte parity, provenance-backed historical V1–V3 fixtures, and independent cryptographic review before stable release.

**Validation evidence on implementation head `6a0964efc38aaf6f7aa747c0f4d720ddc7ae94d2`:**
- Node 22 and Node 24: Rust legacy GCM core tests, TypeScript type-check, lint, 17 test files / 254 tests (including 29 legacy-payload hardening cases), and package build all passed.
- CodeQL JavaScript/TypeScript, Rust, and Actions analyses passed; the aggregate CodeQL check reported no new alerts in code changed by this PR.
- Socket Security Project Report passed; Pull Request Alerts were skipped because the change introduced no dependency diff.
- The implementation is TypeScript facade integration and does not claim Rust V4 wire interoperability or independent cryptographic review.
### PR #19 — two-pass V1/V2 streaming migration

- `MajikFile.migrateToV4Adaptive()` now routes large V1/V2 Blobs to a version-compatible streaming decryptor rather than rejecting them.
- Legacy V1/V2 ciphertext remains one AES-256-GCM message. The Rust/WASM implementation uses AES/CTR/GHASH, retains the final 16-byte tag and final partial block, and compares the computed tag in constant time.
- `update_into()` plaintext is provisional until finalization. The migration never publishes it directly; pass one verifies and hashes without retaining plaintext, and pass two sends it only to the V4 encryptor behind an unpublished sink.
- V4 metadata uses the exact plaintext size from pass one. Pass two must independently authenticate/decompress and match the size and SHA-256 from pass one and V4's content digest before commit.
- Built-in Zstandard streaming uses single-frame/window validation and byte limits; uncompressed V1/V2 are also supported. Custom compression adapters are not a streaming feature of this increment.
- Tests cover AES-GCM known-answer interoperability, chunk boundaries, tampered ciphertext/tag, truncation, single/group recipient recovery, V1/V2 compressed and uncompressed cases, size/window limits, signed-source provenance, and transactional abort.
- Independent security review and provenance-backed historical V1/V2 binaries remain release gates; this implementation is not an audited replacement for the legacy reader.

### PR #18 — adaptive transactional streaming migration

- `MajikFile.migrateToV4Adaptive(sourceBlob, destinationSink, options)` accepts replayable Blob input and an unpublished destination with write/commit/abort.
- A 32 MiB default source-size threshold sends larger V3 files directly through `decryptReaderToWriter()` and `encryptMjkbV4SharedContainer()`; the pipeline is backpressured through a TransformStream bridge.
- V3 final-manifest original size is used provisionally for the V4 metadata header; the V3 reader must authenticate the final manifest and prove the actual output size before the V4 destination can commit.
- V3 source and V4 target plaintext SHA-256 values are compared. Artifact/container/target hashes and exact optional MJKS signature bytes remain in provenance.
- Smaller inputs use the existing in-memory migration path first. Only explicitly classified, recoverable typed-array/ArrayBuffer allocation failures trigger a streaming retry, and only for V3 with the replayable original Blob.
- V1/V2 files above the configured threshold are rejected; their current whole-buffer AES-GCM and decompression paths do not become streamable merely by catching an allocation failure.
- Fatal process/heap OOM is not guaranteed to be catchable. The source-size threshold is proactive routing, not a strict memory ceiling or decompression expansion limit.
- Tests cover small in-memory routing, large V3 streaming, signed-source provenance, authenticated target decryption, rollback on source-manifest authentication failure, V1/V2 size rejection, and memory-error classification.

### PR #17 — cumulative compatibility matrix and automatic V4 migration

- The generated matrix uses the existing V1 mock legacy builder, `MajikFile.createV2()`, `MajikFile.create()`, and the explicit V4 shared-container writer.
- V1–V3 are parsed and decrypted through the legacy/version-specific handlers; V4 is inspected with the version-neutral parser and decrypted through the authenticated V4 container reader used by `MajikFile.decrypt()`.
- The V4 compatibility row proves the current reader handles every predecessor. Group fixtures also prove the owner and named recipient can decrypt V1, V2, V3, and V4 shared containers.
- Runtime vectors are not historical release artifacts; the provenance-backed fixture corpus remains open.
- `MajikFile.migrateToV4()` detects V1/V2/V3, authenticates/decrypts the exact source version, then writes one V4 shared container directly (no intermediate V3).
- Migration supports a distinct source decrypting identity and new V4 owner/recipient policy.
- Provenance records SHA-256 of the exact source artifact, source MJKB body, plaintext, and new V4 container. An old MJKS trailer is returned verbatim as unverified source-container-only evidence and is never attached to the target.
- V4 inputs are already current and are rejected by the migration API rather than re-encrypted. Migration never overwrites the source.
- A transactional streaming-to-storage migration overload for the high-level `MajikFile` instance factory remains future work; V4 default writer selection and authenticated facade decryption are completed by PR #22.

### PR #16 — read-only metadata inspection

- `inspectMjkbWithProtocol()` parses the declared V1–V4 version and returns a common inspection result. The V1–V3 JSON dispatcher remains isolated from V4 CBOR; `MajikFile.decrypt()` routes V4 to the authenticated container reader.
- `MajikFile.inspect()` accepts Blob, Uint8Array, or ArrayBuffer and recognizes a structurally sized optional MJKS trailer without claiming signature verification.
- Missing legacy metadata is represented as null: V1 compression remains contextual, legacy single-recipient identity is not encoded, and V1–V3 original size is not stored in the binary payload.
- V4 parsing validates the fixed header and deterministic-CBOR metadata, but does not authenticate encrypted records or the final manifest.

## Phase 7 — Commander CLI

- [ ] Add Commander as a dependency at the latest compatible stable version.
- [ ] Add executable mjfile.
- [ ] Add cli-core I/O, key loading, operations, errors, prompts, and output modules.
- [ ] Implement encrypt with shared and per-recipient modes.
- [ ] Implement decrypt for V1–V4.
- [ ] Implement inspect.
- [ ] Implement validate.
- [ ] Implement migrate.
- [ ] Implement algorithms.
- [ ] Add interactive passphrase prompt.
- [ ] Add safe environment/stdin passphrase input.
- [ ] Add machine-readable JSON output.
- [ ] Keep binary stdout separate from diagnostics.
- [ ] Add overwrite and safe-path controls.
- [ ] Add stable exit codes.
- [ ] Add Commander/Vitest CLI tests.
- [ ] Add CLI usage documentation and package bin entry.

## Phase 8 — Rust parity

- [ ] Approve TypeScript/Rust common specification.
- [ ] Implement matching Rust KEM handler abstraction.
- [ ] Implement matching Rust encryption and KDF handler abstractions.
- [ ] Implement deterministic CBOR V4 encoding/decoding.
- [ ] Implement shared-recipient V4 encryption/decryption.
- [ ] Implement per-recipient V4 encryption/decryption.
- [ ] Consume the same binary fixtures and test vectors.
- [ ] Compare TypeScript-encoded containers in Rust.
- [ ] Compare Rust-encoded containers in TypeScript.
- [ ] Match malformed-input and authentication-failure behavior.
- [ ] Update Rust README, API docs, and release notes.
- [ ] Confirm cross-language parity in CI.

## Phase 9 — Hardening and release rehearsal

- [ ] Complete cryptographic design review.
- [ ] Review KEM decapsulation failure handling.
- [ ] Review HKDF context and domain separation.
- [ ] Review CEK wrapping and all AAD bindings.
- [ ] Review nonce uniqueness and stream counter exhaustion.
- [ ] Review memory zeroization and temporary key lifetime.
- [ ] Review CBOR parser limits and malformed inputs.
- [ ] Review compression bomb and output-size limits.
- [ ] Review recipient-count and payload-size limits.
- [ ] Benchmark small files and large streamed files.
- [ ] Benchmark 1, 10, and maximum supported recipient counts.
- [ ] Run full tests on supported Node versions.
- [ ] Run browser/build checks where applicable.
- [ ] Run TypeScript/Rust cross-compatibility suite.
- [ ] Update README, protocol docs, API docs, and security notes.
- [ ] Prepare migration notes for Majik Message / Majik Message File consumers.
- [ ] Complete version and release checklist.

## Phase 10 — Release

- [ ] Finalize package version 2.0.0.
- [ ] Finalize Rust crate version 2.0.0.
- [ ] Confirm V4 is the default writer.
- [ ] Confirm V1–V3 remain readable/decryptable.
- [ ] Confirm CLI package entry works from npm.
- [ ] Confirm CI and release workflows pass.
- [ ] Publish TypeScript package.
- [ ] Publish Rust crate.
- [ ] Publish release notes and migration guide.
- [ ] Update downstream Majik ecosystem dependencies.
- [ ] Mark the master plan release milestone complete.

## Per-PR maintenance checklist

Copy this into every implementation PR and update it before merge:

- [x] Update this checklist for completed and newly discovered work.
- [x] Update MASTERPLAN.md for the version-neutral inspection model.
- [x] Review the frozen MJKB V4 wire specification; no wire-format change is required.
- [x] Add V1/V2/V3/V4 inspection, malformed-input, and optional-MJKS-trailer tests.
- [x] No cross-language fixture changes are required for this read-only TypeScript inspection API; Rust inspection parity remains open.
- [x] No dependency changes were required.
- [x] Confirm Node 22/24 typecheck, lint, tests, build, CodeQL JS/TS + Actions, and Socket Security checks before marking ready.
- [x] Update README, implementation checklist, master plan, and inspection security boundary.
- [x] Record PR #16 and its validation status in the PR history below.

## PR history

| PR | Date | Summary | Status |
|---|---|---|---|
| [PR #3](https://github.com/Majikah/majik-file/pull/3) | 2026-12-13 | Architecture baseline, dependency alignment, explicit Signature V1 compatibility, CI runtime alignment, living plan/checklist, and V4 proposal | Merged — all required CI and security checks passed |
| [PR #4](https://github.com/Majikah/majik-file/pull/4) | 2026-12-13 | KEMHandler, EncryptionHandler, KeyDerivationHandler and CryptoSuiteV4 contracts; V1/V2 compatibility tests; fixture provenance policy and V4 security review checklist | Merged — Node 22/24 CI, CodeQL, and Socket checks passed; historical fixtures remain outstanding |
| [PR #5](https://github.com/Majikah/majik-file/pull/5) | 2026-12-13 | Explicit V1/V2/V3 protocol handlers and dispatcher; facade delegation; version-routing, unknown-version, and no-fallback tests | Merged — Node 22/24 typecheck, lint, 86 tests, and build passed; CodeQL analyses passed; historical fixtures remain outstanding |
| [PR #6](https://github.com/Majikah/majik-file/pull/6) | 2026-12-13 | ML-KEM-768, AES-256-GCM and HKDF-SHA-256 adapters; immutable KEM/AEAD/KDF/compression/suite registries; MajikHash reuse; known-answer and tamper tests | Merged |
| [PR #7](https://github.com/Majikah/majik-file/pull/7) | 2026-12-13 | Frozen MJKB V4 wire specification: deterministic CBOR schema 1, header, transcripts, record framing, chunk rules, and encrypted final manifest | Merged |
| [PR #8](https://github.com/Majikah/majik-file/pull/8) | 2026-12-13 | Restricted deterministic-CBOR codec and strict schema-1 payload encoder/decoder with canonicality and negative tests | Merged |
| [PR #9](https://github.com/Majikah/majik-file/pull/9) | 2026-12-13 | V4 cryptographic transcript helpers and fixed known-answer vectors for KEM fingerprint, HKDF, wrapper AAD, metadata digest, chunk/manifest AAD, and nonce derivation | Merged — main CI passed |
| [PR #10](https://github.com/Majikah/majik-file/pull/10) | 2026-12-13 | V4 21-byte envelope header and CBOR metadata codec; 13-byte record framing, complete-record parser, and strict record-sequence validator | Merged — Node 22/24 CI, 146 tests, and build passed; JavaScript/TypeScript CodeQL was still running at the last observed status |
| [PR #11](https://github.com/Majikah/majik-file/pull/11) | 2026-12-13 | Authenticated uncompressed V4 chunk stream, encrypted deterministic-CBOR final manifest, exact EOF/digest/size verification, and transactional staging sink | Merged — Node 22/24 CI and both CodeQL analyses passed |
| [PR #12](https://github.com/Majikah/majik-file/pull/12) | 2026-12-13 | Incremental Zstandard V4 compression/decompression, one-frame and window validation, checksum verification, and bounded plaintext publication | Merged — Node 22/24 CI and both CodeQL analyses passed |

| [PR #13](https://github.com/Majikah/majik-file/pull/13) | 2026-12-13 | Shared-mode recipient key orchestration, authenticated CEK wrapping, local identity/KEM-key checks, explicit CEK lifecycle, and tests | Merged — Node 22/24 typecheck, lint, tests, build, and both CodeQL analyses passed |

| [PR #14](https://github.com/Majikah/majik-file/pull/14) | 2026-12-13 | Complete low-level shared-container writer/reader composing recipient wrappers, deterministic CBOR/header, authenticated stream, and multi-recipient tests | Merged |
| [PR #15](https://github.com/Majikah/majik-file/pull/15) | 2026-12-13 | Independent MJKB V4 per-recipient containers, typed owner-inclusive distribution, bounded streaming, digest consistency, cancellation, and rollback | Merged |
| [PR #16](https://github.com/Majikah/majik-file/pull/16) | 2026-12-13 | Read-only version-neutral MJKB V1–V4 inspection and `MajikFile.inspect()` with optional MJKS trailer detection | Merged — Node 22/24 CI, CodeQL JavaScript/TypeScript + Actions, and Socket Security passed |
| [PR #17](https://github.com/Majikah/majik-file/pull/17) | 2026-12-13 | Automatic authenticated V1/V2/V3-to-V4 migration, source-only MJKS provenance, V4 structural validation, and cumulative runtime-generated predecessor compatibility matrix | Merged |
| [PR #18](https://github.com/Majikah/majik-file/pull/18) | 2026-12-13 | Adaptive transactional Blob migration with V3 streaming, narrowly classified memory-pressure fallback, source provenance, and verify-before-commit semantics | Merged |
| [PR #19](https://github.com/Majikah/majik-file/pull/19) | 2026-12-13 | Rust/WASM streaming AES-256-GCM legacy decryptor, key-copy zeroization, and two-pass transactional V1/V2-to-V4 streaming migration | Merged — Node 22/24 Rust tests, typecheck, lint, integration tests and build; CodeQL JavaScript/TypeScript + Actions; Socket checks passed on `8646d430` |
| [PR #20](https://github.com/Majikah/majik-file/pull/20) | 2026-12-13 | RustCrypto GHASH replacement, GCM KAT/differential tests, streaming fuzz harness, and explicit legacy metadata-integrity provenance | Merged — Node 22/24, CodeQL, Socket, and 60-second cargo-fuzz passed on final head `afd8d7c`; merge commit `5bf9f94` |
| [PR #21](https://github.com/Majikah/majik-file/pull/21) | 2026-12-13 | Bound and strictly validate V1/V2 JSON payloads, canonical recipient key material, and direct resolver inputs; preserve the historical 101-entry read ceiling; add adversarial tests and external-review guide | Merged — merge commit `fad21bd`; Node 22/24, CodeQL, and Socket checks passed |
| [PR #22](https://github.com/Majikah/majik-file/pull/22) | 2026-12-13 | V4 default writer, authenticated V1–V4 facade decryption, and credential-backed legacy-record reconstruction | Node 22/24 (17 files, 254 tests), CodeQL JS/TS + Rust + Actions, and Socket checks passed on `6a0964e` |
