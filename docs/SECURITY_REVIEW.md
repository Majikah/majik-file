# Security Review and Release Gates

**Current implementation status (2026-12-13):** The TypeScript facade writes MJKB V4 by default and reads V1–V4. V4 shared-container creation, authenticated decryption, and transactional staging are implemented in TypeScript. V1/V2 legacy AES-GCM streaming migration and V3 migration are implemented. Rust V4 interoperability and independent cryptographic review remain open.

This document is a review checklist and reviewer handoff, not an audit report, certification, or statement that the implementation is vulnerability-free. Automated CI, known-answer tests, differential tests, fuzz smoke runs, and internal code review are useful evidence but do not replace independent review.

The normative protocol is specified in [MJKB_V4_WIRE_SPEC.md](./MJKB_V4_WIRE_SPEC.md). Legacy read and migration constraints are documented in [COMPATIBILITY.md](./COMPATIBILITY.md).

## Current implementation boundary

- TypeScript writes new V4 containers by default through MajikFile.create().
- The facade authenticates the V4 recipient CEK wrapper, each data record, the final manifest, plaintext digest, byte counts, decompression result, and exact EOF before returning plaintext.
- V4 decryption through the class facade stages the complete plaintext in memory. Bounded-memory callers must use MJKBV4 streaming APIs with an unpublished transactional sink.
- V4 shared mode has one content stream and a recipient-specific authenticated CEK wrapper for every explicit participant.
- The MJKBV4 namespace also provides per-recipient distribution APIs that produce isolated containers; these are advanced low-level APIs.
- V1–V3 remain version-specific compatibility paths. Legacy V1/V2 JSON metadata is not authenticated by the source GCM tag.
- JavaScript-side secret zeroization is best-effort. Do not describe garbage-collected JavaScript copies as guaranteed erased.
- Rust currently contains the legacy streaming GCM core. It does not yet provide a Rust V4 encoder/decoder or establish TypeScript/Rust V4 interoperability.

## Phase 9 hardening review status (2026-12-13)

This section records an internal implementation review and automated regression coverage. It is not an independent cryptographic audit, certification, or assurance that the implementation is vulnerability-free.

### Implementation evidence now present

- [x] ML-KEM implicit-rejection and CEK-wrapper authentication failures converge on the same generic V4 decryption error; regression tests exercise both paths.
- [x] Production recipient-wrap HKDF info and wrapper AAD use byte-exact, versioned transcript functions. Frozen tests cover the salt, info, derived wrapping key, wrapper AAD, metadata digest, chunk AAD, and manifest AAD.
- [x] Each container receives a fresh random CEK and stream nonce base. Each recipient receives an independent KEM encapsulation and wrapper nonce. Record nonces are derived injectively from the 96-bit stream nonce base and 64-bit encoded record counter within that CEK.
- [x] The final-manifest counter is reserved. The reader rejects invalid sequence, counter exhaustion, truncation, a missing manifest, and trailing bytes.
- [x] Recipient shared secrets and wrapping keys are cleared in finally blocks; HKDF PRKs and AES/GCM implementation state are cleaned; prepared CEKs have an explicit destroy lifecycle. The source CSPRNG allocation is cleared after the handler clones it.
- [x] Deterministic-CBOR parsing bounds encoded payload bytes, nesting, item counts, strings, schema fields, and recipient count. Header/payload lengths are checked before parsing.
- [x] Zstandard frame tracking rejects dictionaries, skippable frames, concatenated frames, trailing bytes, malformed/reserved headers, and windows above the configured ceiling. The default window ceiling is 128 MiB.
- [x] V4 in-memory `MajikFile.decrypt()` applies a default 100 MiB plaintext ceiling and accepts explicit `maxBytes`, transformed-byte, window, and expansion-ratio controls.
- [x] V4 streaming readers accept `maxBytes`, `maxTransformedBytes`, `maxZstdWindowBytes`, and optional `maxExpansionRatio`. The caller must set an application-appropriate absolute output ceiling for untrusted input.
- [x] Staged plaintext is committed only after the authenticated final manifest, digest/length checks, decompression finalization, and exact EOF; failure aborts staging.
- [x] The CI workflow is configured to test Node 22/24, Rust legacy-GCM tests, TypeScript/build, package entrypoints/contents, and diagnostic V4 benchmark cases for 1, 10, and 33 participants.

JavaScript zeroization remains best-effort. Runtime-managed copies and garbage-collected values cannot be guaranteed erased. Benchmarks and CI are implementation evidence, not a security measurement or independent review.

### Remaining release blockers

- [ ] No independent cryptographic review has been completed.
- [ ] Rust V4 CBOR, key wrapping, record/container encoder/decoder, and cross-language conformance have not been implemented. The Rust workspace currently covers the legacy streaming GCM component only.
- [ ] No browser-specific package entrypoint or supported browser matrix is defined; Node ESM import smoke tests do not establish browser compatibility.
- [ ] Direct streaming consumers and the CLI still need an explicit, application-specific output-size policy; the library cannot infer the correct storage quota for every deployment.
- [ ] No provenance-backed historical V1/V2/V3 container fixtures from released builds are available in the fixture corpus.
- [ ] Sustained, coverage-guided TypeScript fuzzing of CBOR/header/record/Zstandard parsing remains open. Deterministic malformed-input tests are not a substitute.

The release exit criteria are tracked in [MJKB_V4_RELEASE_CHECKLIST.md](./MJKB_V4_RELEASE_CHECKLIST.md). Do not describe internal review, CI, KATs, differential tests, or benchmark results as an external audit or release certification.

## Independent review checklist

The items below are review questions. Checked implementation items in the protocol/compatibility history are not evidence of an independent audit.

## Protocol selection and downgrade resistance

- [ ] The format version is read from the fixed header before payload dispatch.
- [ ] A declared V4 file is never retried as V1, V2, or V3 after parse, suite, or authentication failure.
- [ ] Unsupported critical fields, suite IDs, KEM IDs, AEAD IDs, KDF IDs, hash IDs, and stream IDs fail closed.
- [ ] The protocol version, suite ID, algorithm IDs, and stream profile are authenticated as AAD or bound by an authenticated payload digest.
- [ ] No implicit algorithm negotiation or fallback occurs during decryption.

## KEM and recipient key binding

- [x] Every KEM KeyId resolves to a Majik Key registry record with KEM purpose and allowed implementation status.
- [x] The selected KEM public key is validated for the selected handler.
- [x] Account identity fingerprint and KEM public-key fingerprint are separate fields.
- [x] KEM fingerprint input includes a fixed domain prefix, canonical KEM KeyId, and raw public-key bytes.
- [x] Recipient entries bind account identity, selected KEM KeyId, KEM fingerprint, encapsulation, suite, and container ID.
- [ ] KEM encapsulation and shared-secret buffers are not retained longer than necessary.
- [x] A KEM with implicit rejection cannot cause plaintext release without successful CEK unwrap and content authentication.

## KDF and key wrapping

- [x] KEM shared-secret bytes are never used directly as an AES key.
- [x] HKDF salt and info encodings are byte-exact, versioned, and covered by test vectors.
- [x] Recipient wrapping keys are domain-separated from every other derived key.
- [x] Wrapping-key derivation binds protocol version, suite, container ID, recipient identity, KEM KeyId, KEM-key fingerprint, and encapsulation/digest.
- [x] Wrapped CEKs use an authenticated encryption construction.
- [x] Recipient wrapping AAD binds the same recipient and suite context.
- [x] A wrapped CEK cannot be moved to another recipient, container, suite, or KEM encapsulation.
- [x] CEKs, wrapping keys, and KEM shared secrets are best-effort zeroized after use.

## AEAD and streaming

- [ ] AEAD key, nonce, and tag sizes are declared and validated.
- [ ] Associated data is mandatory at the handler boundary (empty bytes when logically absent).
- [ ] Nonce uniqueness is guaranteed per key for all chunks and recipients.
- [ ] Chunk counter width, overflow, nonce construction, and empty-file behavior are specified.
- [ ] Chunk AAD binds the protocol/suite, container, metadata digest, chunk index, and relevant lengths.
- [ ] Reordered, duplicated, truncated, replaced, and trailing chunk records fail.
- [ ] A mandatory final manifest authenticates successful stream completion and final totals.
- [ ] Decryption does not report success until the final manifest authenticates.
- [ ] No unauthenticated plaintext is exposed.

## Shared and per-recipient isolation

- [x] Shared mode has one CEK/content stream and an independent authenticated wrapper per recipient.
- [x] The shared-container reader selects and unwraps the local CEK before starting stream decryption.
- [x] All authorized shared recipients recover the same CEK from the same container in TypeScript tests.
- [x] Recipient selection or wrapper failure aborts staging without publishing plaintext.
- [x] Stream/manifest authentication failure aborts staging without publishing plaintext.
- [x] Per-recipient mode generates a new CEK, container ID, stream nonce base, KEM encapsulation, wrapped CEK, and ciphertext stream for each output in TypeScript tests.
- [x] A per-recipient container contains only its intended recipient entry.
- [x] The owner is an explicit participant and receives their own per-recipient output.
- [x] One recipient's private key cannot decrypt another recipient's file; wrapper transplantation is rejected.
- [ ] A separate distribution-manifest artifact is not implemented; the TypeScript result currently maps each completed output to public recipient identity metadata.

## CBOR and resource limits

- [ ] Deterministic CBOR rules are normative and byte-identical in TypeScript and Rust.
- [ ] Duplicate keys, indefinite-length values, invalid UTF-8, malformed byte strings, and trailing data are rejected.
- [ ] Payload, map, array, byte-string, nesting, recipient, chunk, and manifest limits are explicit.
- [ ] Decompression output limits and expansion-ratio protections are enforced.
- [ ] Parser limits are applied before large allocations.

## Legacy compatibility and migration

- [ ] V1, V2, and V3 readers remain isolated and covered by provenance-backed frozen artifacts; runtime-generated compatibility vectors are not a substitute.
- [x] Runtime-generated V1/V2/V3/V4 single- and group-container tests exercise cumulative reader support (PR #17).
- [x] Legacy XOR key recovery remains confined to V1/V2/V3 read-only compatibility paths.
- [x] V1/V2/V3 migration requires successful version-specific authenticated decryption/decompression before V4 output creation (PR #17).
- [x] Original MJKS signature bytes remain source-only, unverified evidence and are not attached to migrated output (PR #17).
- [x] V3 stream migration authenticates the source final manifest and verifies source/target plaintext digest equality before committing staged V4 output (PR #18).
- [x] V1/V2 two-pass migration validates the original single-message GCM tag in both passes, compares exact plaintext size/digest, bounds built-in Zstandard streaming, and aborts staged V4 output on failure (PR #19 automated tests).
- [x] Migration provenance distinguishes encrypted-body authentication from source metadata integrity: V1/V2 JSON metadata is not bound to GCM; V3 payload metadata is transcript-bound (PR #20 regression tests).
- [x] V1/V2 JSON payloads are bounded to 1 MiB before parsing, use fatal UTF-8, and enforce canonical fixed-length ML-KEM/encrypted-key fields plus group-recipient bounds and duplicate checks (PR #21).
- [x] The streaming GCM implementation uses RustCrypto GHASH 0.6.0 with underlying POLYVAL zeroization enabled; AES-256-GCM KAT and differential tests passed on Node 22/24 CI (PR #20).
- [x] The bounded legacy GCM fuzz target completed its configured 60-second run on the PR #20 head without a crash artifact. This is fuzz evidence, not a substitute for sustained fuzzing or independent review.
- [x] Rust/WASM constructor zeroizes copied key/nonce slices; migration reuses only the separately held, finally-zeroized JS key for the second pass (PR #19 automated test).
- [ ] Independently review the Rust/WASM AES-CTR/GHASH stream sequencing, provisional-plaintext lifecycle, and two-pass transactional migration before release. RustCrypto GHASH reduces custom crypto code but does not constitute an independent audit.
- [x] The V4-backed JSON/binary reconstruction path authenticates recipient wrapping, chunk records, final manifest, plaintext digest, and exact EOF before returning an already-V4 file (PR #22).
- [x] Keep legacy V1/V2/V3 readers in their existing JSON handlers, and route only declared V4 containers to the CBOR/container reader (PR #22).

## Interoperability and review evidence

- [ ] TypeScript and Rust share deterministic CBOR and cryptographic vectors.
- [ ] Both languages pass shared-mode and per-recipient round trips.
- [ ] Both languages reject the same malformed/tampered inputs.
- [ ] Every enabled production suite has documented review and known-answer tests.
- [ ] The final design receives an independent cryptographic review before stable 2.0.0 release. V4 is now the TypeScript facade's default writer; enabling it in the facade is not evidence that its security review or Rust parity gates are complete.



## Legacy V1/V2 AES-GCM streaming migration review

## 1. Review scope

The review should cover the complete V1/V2 legacy read and migration path, not only the Rust GHASH primitive:

| Area | Primary implementation | Existing evidence |
|---|---|---|
| V1/V2 JSON parsing and recipient-key material | `src/core/mjkb-codec.ts`, `src/protocol/protocol-dispatcher.ts` | `test/legacy-payload-hardening.test.ts`, `test/legacy-compatibility.test.ts` |
| Streaming AES-256-GCM state machine | `rust/legacy-gcm/src/lib.rs` | KAT, deterministic differential cases, Rust unit tests |
| WASM lifecycle and byte ownership | `src/core/crypto/legacy-gcm-stream.ts`, `rust/legacy-gcm/src/lib.rs` | WASM wrapper tests and migration integration tests |
| Two-pass migration transaction | `src/protocol/migration/streaming.ts` | `test/legacy-streaming-migration.test.ts` |
| Zstandard frame/window and output handling | `src/protocol/v4/zstd-frame-tracker.ts`, `src/protocol/migration/streaming.ts` | malformed-frame, window, output-limit and rollback tests |
| Fuzz harness and execution | `rust/legacy-gcm/fuzz/fuzz_targets/legacy_gcm_stream.rs`, `.github/workflows/security-fuzz.yml` | scheduled / pull-request fuzz job |

The implementation combines the legacy format's single-message AES-256-GCM construction with a streaming implementation. The wire format is not changed: there is one ciphertext body and one final 16-byte tag. Stream chunks are only an I/O mechanism; they are not independent authenticated messages.

## 2. Threat model and trust boundaries

Assume the attacker can supply or modify a V1/V2 container, including its clear JSON payload, ciphertext, final tag, lengths, and stream chunk boundaries observed by the runtime. Also consider truncation, byte insertion, oversized or malformed fields, cancellation, decompression bombs, and storage write/commit/abort failures.

The V1/V2 GCM construction authenticates the encrypted body only. These versions do not supply the outer JSON payload as GCM AAD. Therefore:

- V1 filename, MIME type, context, recipient list and ML-KEM encapsulation metadata are not authenticated by the GCM tag.
- V1 decompression behavior is inferred from the unauthenticated MIME type via the legacy MIME policy.
- V2's explicit compression flag `z` and optional compression algorithm `ca` are also outside GCM authentication; changing them can change or prevent plaintext reconstruction even when the encrypted body/tag are unchanged.
- A successful GCM finalization proves the ciphertext body is valid under the recovered key and nonce. It does **not** prove that legacy JSON metadata is original or trustworthy.
- Migration provenance exposes this as `sourceMetadataIntegrity: "not-bound-to-source-aead"`. That marker does not verify an attached MJKS signature. The old signature bytes remain source-only evidence and are not verified or attached to the target.

Review whether the current migration API communicates this limitation adequately to callers, especially when legacy metadata controls decompression. Consider whether an explicit source-compression override or an opt-in policy is required before a future release. Do not infer a mitigation from the provenance marker alone.

For V3, the payload hash participates in the authenticated record/manifest transcript, so its source metadata integrity classification differs. That separate path is not the main subject of this guide.

## 3. Cryptographic review questions

### AES-256-GCM construction

- Verify the GCM counter/J0 construction for the supported 96-bit nonce and the exact inc32 progression.
- Verify GHASH input ordering, block padding, ciphertext bit-length encoding, tag mask, and final 16-byte tag comparison against the GCM specification.
- Check partial final blocks and every possible alignment between update calls, including empty updates and one-byte boundaries.
- Verify the implementation enforces the standard GCM ciphertext length/counter limit without integer truncation or wraparound.
- Verify tag comparison is constant-time for the compared tag bytes.
- Confirm the GHASH dependency/version/features and the claimed constant-time and zeroization properties from the dependency source and build configuration. The wrapper and state machine remain project-owned code.
- Confirm the known-answer and differential tests are independent enough to detect implementation mistakes rather than sharing the same faulty logic.

### Streaming state and provisional plaintext

- Trace every buffer retaining key, nonce, hash state, counter, partial ciphertext, partial plaintext, and tag bytes.
- Confirm finalization is one-shot, update-after-finalize is rejected, repeated finalization is rejected, and all error paths release Rust/WASM state.
- The Rust/WASM update API can produce provisional plaintext before final tag verification. Confirm no public API or caller can mistake it for authenticated plaintext.
- Confirm yielded JavaScript byte views are not zeroized before the consumer has finished using them, and are zeroized promptly afterward.
- Confirm partial plaintext is withheld on failed finalization and no final partial block is copied into a consumer-owned buffer before tag success.
- Review whether zeroization guarantees are accurately described: WASM/Rust-owned memory can be explicitly wiped; JavaScript runtime copies and garbage-collected values offer best-effort rather than absolute erasure.

### Two-pass migration transaction

- Confirm pass one verifies the complete GCM message and decompression frame before target encryption begins.
- Confirm pass two independently verifies the same GCM message, then compares exact plaintext byte count and SHA-256 digest with pass one and with the V4 stream result.
- Confirm no staged bytes can be published before all source authentication, decompression, digest and manifest checks succeed.
- Exercise destination write, commit and abort failures, including rollback failure. Confirm no failure is hidden and no destination is accidentally committed.
- Review cancellation during source reads, decompression, V4 encryption and sink writes. Check reader cancellation, writer closure and resource release.
- Confirm the source is replayable and immutable for both passes. Blob input is immutable by platform contract; do not silently generalize that assumption to future mutable stream sources.

### Zstandard and resource controls

- Validate single-frame enforcement, frame descriptor parsing, block type/size limits, window ceiling, optional checksum handling and trailing-byte rejection.
- Confirm the decoder itself validates frame checksum and malformed block streams; the frame tracker is only structural validation.
- Confirm transformed-byte and decompressed-byte caps are enforced before forwarding data, and that the caller's lower window limits are applied consistently on both passes.
- Confirm a failed/truncated frame cannot cause destination commit or plaintext publication.

### Legacy metadata and key parsing

- Preserve the historical V1 group format's maximum of 100 additional recipients (101 entries including owner) when reading V1/V2. Do not accidentally apply the current new-file creation limit to legacy readers.
- Confirm all V1/V2 JSON fields are treated as untrusted input, not authenticated claims.
- Verify the 1 MiB JSON limit is applied before JSON parsing in every entry point.
- Verify ML-KEM ciphertexts and wrapped AES-key masks are canonical base64 and exact protocol lengths before decapsulation/XOR.
- Verify group-recipient count, entry shape, fingerprint bounds and duplicate handling are enforced before selecting a key.
- Confirm malformed metadata cannot trigger excessive allocations, ambiguous recipient selection, algorithm fallback, or unauthenticated decompression assumptions.

## 4. Test and evidence inventory

The review should independently inspect and, where practical, rerun:

- AES-256-GCM fixed known-answer vector.
- Deterministic randomized differential tests against the separate one-shot `aes-gcm 0.10.3` implementation.
- Rust unit tests for chunk splits, malformed updates, failed authentication and output lifecycle.
- The cargo-fuzz target with retained seed corpus and a sustained run materially longer than the initial 60-second CI smoke run.
- Node 22 and Node 24 typecheck, lint, full tests, Rust/WASM build and package build.
- CodeQL JavaScript/TypeScript and Actions analysis, and dependency/security automation.
- Legacy V1/V2 single/group compatibility and migration transaction tests.
- Historical V1/V2 artifacts from released builds, if they become available. Runtime-generated test containers and primitive KATs are not historical compatibility fixtures.

The PR #20 60-second fuzz result is a bounded CI smoke run, not evidence of sustained fuzz coverage. No historical V1/V2 release binaries are currently in the repository's fixture corpus.

## 5. Required reviewer output

The review is complete only when an independent reviewer provides:

1. Exact repository commit SHA and reviewed file/dependency versions.
2. Protocol assumptions and threat model confirmed or corrected.
3. Findings with severity, affected paths, exploit preconditions, impact and actionable remediation.
4. Explicit assessment of GCM correctness, provisional plaintext handling, two-pass integrity, decompression limits and transaction semantics.
5. Any test/fuzz harness changes or reproducer artifacts needed to support findings.
6. Retest evidence for all fixes and a clear residual-risk statement.
7. A release recommendation that explicitly addresses the unauthenticated V1/V2 metadata limitation and unavailable historical fixtures.

Do not mark the independent-review gate complete based on internal code review, automated CI, RustCrypto dependency selection, KATs, differential tests or fuzz smoke runs alone.


## Required independent reviewer output

A completed review should identify the exact repository commit, toolchain, dependencies, and files examined; confirm or correct the threat model; report findings with severity, preconditions, impact, and remediation; independently assess GCM correctness, provisional-plaintext handling, two-pass migration, decompression limits, staging transactions, V4 key schedules, nonce construction, CBOR parsing, recipient isolation, record sequencing, and finalization; and provide retest evidence plus a residual-risk statement.

The review must explicitly address unauthenticated V1/V2 metadata and the absence of provenance-backed historical fixtures. Internal review, CodeQL, KATs, differential tests, dependency security reports, or a bounded fuzz smoke run must not be represented as an independent cryptographic audit.
