# Security Review and Release Gates

**Current implementation status (2026-12-25):** The TypeScript facade writes MJKB V4 by default and reads V1–V4. V4 shared-container creation, authenticated decryption, and transactional staging are implemented in TypeScript. V1/V2 legacy AES-GCM decryption and migration use the TypeScript whole-buffer path; V3 migration remains streaming. The Rust companion implements V4, and CI exercises bidirectional TypeScript/Rust CLI cross-decryption for shared and per-recipient containers with compressed and uncompressed content. This is limited interoperability evidence, not exhaustive malformed-input parity or an independent cryptographic review.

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
- V1/V2 are single-message AES-GCM formats and use bounded in-memory compatibility migration. No Rust/WASM legacy GCM component is part of the TypeScript package build or runtime.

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
- [x] The CI workflow tests Node 22/24, TypeScript/build, package entrypoints/CLI contents, and diagnostic V4 benchmark cases for 1, 10, and 33 participants without requiring a Rust toolchain or wasm-pack.

JavaScript zeroization remains best-effort. Runtime-managed copies and garbage-collected values cannot be guaranteed erased. Benchmarks and CI are implementation evidence, not a security measurement or independent review.

### Remaining release blockers

- [ ] No independent cryptographic review has been completed.
- [ ] Cross-language coverage is not exhaustive. Both SDKs consume the shared V4 fixture corpus and CI exercises bidirectional shared/per-recipient CLI decryption with compressed and uncompressed inputs, but broader malformed-input parity and exhaustive negative conformance remain open. The legacy Rust/WASM GCM streaming component was removed; the TypeScript package does not depend on it.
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
- [x] Migration provenance distinguishes encrypted-body authentication from source metadata integrity: V1/V2 JSON metadata is not bound to GCM; V3 payload metadata is transcript-bound (PR #20 regression tests).
- [x] V1/V2 JSON payloads are bounded to 1 MiB before parsing, use fatal UTF-8, and enforce canonical fixed-length ML-KEM/encrypted-key fields plus group-recipient bounds and duplicate checks (PR #21).
- [x] The V4-backed JSON/binary reconstruction path authenticates recipient wrapping, chunk records, final manifest, plaintext digest, and exact EOF before returning an already-V4 file (PR #22).
- [x] Keep legacy V1/V2/V3 readers in their existing JSON handlers, and route only declared V4 containers to the CBOR/container reader (PR #22).

## Interoperability and review evidence

- [ ] TypeScript and Rust share deterministic CBOR and cryptographic vectors.
- [ ] Both languages pass shared-mode and per-recipient round trips.
- [ ] Both languages reject the same malformed/tampered inputs.
- [ ] Every enabled production suite has documented review and known-answer tests.
- [ ] The final design receives an independent cryptographic review before stable 2.0.0 release. V4 is now the TypeScript facade's default writer; enabling it in the facade is not evidence that its security review or Rust parity gates are complete.



## Legacy V1/V2 whole-buffer compatibility boundary

V1/V2 use a single AES-256-GCM ciphertext and a final authentication tag. The JSON payload is not supplied as GCM associated data, so successful body authentication does not authenticate the filename, MIME type, recipient metadata, or compression fields.

The TypeScript reader validates and bounds legacy payload structure before key recovery. V1/V2 migration uses the whole-buffer AES-GCM decryptor and is limited by the configured in-memory resource ceiling. The previous Rust/WASM incremental GCM implementation and its two-pass migration path have been removed. No provisional plaintext streaming API is exposed for V1/V2.

V3 is different: it has independently authenticated records and an authenticated final manifest, so V3-to-V4 migration can retain the bounded-memory streaming path. Continue to review the distinct V1/V2 metadata trust boundary and V3 record/manifest integrity behavior separately.

## Required independent reviewer output

A completed review should identify the exact repository commit, toolchain, dependencies, and files examined; confirm or correct the threat model; report findings with severity, preconditions, impact, and remediation; independently assess legacy V1/V2 whole-buffer GCM authentication, V3 stream record/manifest handling, decompression limits, staging transactions, V4 key schedules, nonce construction, CBOR parsing, recipient isolation, record sequencing, and finalization; and provide retest evidence plus a residual-risk statement.

The review must explicitly address unauthenticated V1/V2 metadata and the absence of provenance-backed historical fixtures. Internal review, CodeQL, KATs, differential tests, dependency security reports, or a bounded fuzz smoke run must not be represented as an independent cryptographic audit.
