# Legacy V1/V2 AES-GCM Streaming Migration — Independent Review Guide

**Review status:** Not independently reviewed  
**Release status:** V4 remains disabled as the default writer  
**Current baseline:** PR #20 merge commit `5bf9f946f678d9f589f044b1337c1a5fc38e4de1`  
**Related:** [MJKB V4 security review checklist](./MJKB_V4_SECURITY_REVIEW.md), [MJKB wire specification](../MJKB_SPEC.md)

This document is a reviewer handoff, not an audit report or security certification. It identifies the implementation boundary, assumptions, evidence, and questions that an independent cryptographic reviewer should assess against a pinned commit. The reviewer must record the exact commit SHA, toolchain, dependencies, findings, severity, and retest evidence.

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
