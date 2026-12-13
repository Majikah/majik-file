# MJKB V4 Cryptographic Security Review Checklist

**Status:** TypeScript shared and per-recipient container composition is implemented; Rust parity and independent cryptographic review remain open  
**Last updated:** 2026-12-13  
**Related:** [MASTERPLAN.md](../MASTERPLAN.md), [MJKB V4 proposal](./MJKB_V4_PROPOSAL.md)

This checklist is a review gate, not a security certification. Each item must be answered against the final wire specification and concrete implementation.

The proposed byte-level contract is recorded in [MJKB_V4_WIRE_SPEC.md](./MJKB_V4_WIRE_SPEC.md) (PR #7). The checkboxes below remain open until executable tests and independent review demonstrate the required properties; specification text alone does not satisfy them.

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

### PR #13 implementation evidence and remaining boundary

The shared-mode TypeScript key layer now performs recipient fingerprinting, account/KEM identity binding, HKDF derivation, and authenticated CEK wrapping with positive and tamper/identity-mismatch tests. The owner is included explicitly. The returned CEK is caller-owned and exposes an explicit destroy() operation; shared secrets and derived wrapping keys are wiped in finally blocks on a best-effort JavaScript-runtime basis.

These implementation checkmarks are not an independent cryptographic audit or proof of cross-language interoperability. Full CBOR/header/stream composition, end-to-end ciphertext access by multiple recipients, matching Rust vectors, per-recipient isolation, historical compatibility fixtures, and independent review remain open.

### PR #14 evidence and outstanding review

The TypeScript implementation now has an explicit complete shared-container writer and reader. Tests exercise one ciphertext shared by owner and multiple recipients, compressed streaming round-trip, owner-only mode, unauthorized identity rejection, stream tampering, staging-abort behavior, and chunked ReadableStream input. The reader stages plaintext and delegates final publication exclusively to the existing authenticated stream reader.

These tests and implementation review are not an independent cryptographic audit. Cross-language vectors/container fixtures, Rust end-to-end implementation, historical V1–V3 fixture coverage, per-recipient distribution isolation, and independent cryptographic review remain release gates. V4 is enabled as the TypeScript facade's default writer; this does not satisfy the independent-review or cross-language release gates.


### PR #15 per-recipient distribution evidence and remaining boundary

The TypeScript distribution API creates one standalone schema-1 V4 container per participant, owner included. Every container contains exactly one recipient entry. Each output is prepared through a fresh recipient-key operation, which generates an independent CEK, container ID, KEM encapsulation, wrapping nonce, and authenticated CEK wrapper; the container writer separately generates the content-stream nonce base and encrypts a fresh content stream and manifest. Tests inspect these fields, capture the generated 32-byte CEKs from a test-only CSPRNG, and verify distinct output bytes.

The tests cover owner-first cardinality for ten participants, authorized per-recipient decryption, rejection of another recipient's identity, wrapper transplantation between containers, digest mismatch between source-factory invocations, cancellation, concurrency bounds, and rollback of already-completed outputs. The source factory is reopened for every recipient and the implementation compares the resulting plaintext digest; it does not buffer complete inputs or outputs. Durable-storage integrations must implement the required cleanup callback.

This evidence is TypeScript-only and is not an independent cryptographic audit. A separate distribution-manifest file, bounded source spool/tee optimization, Rust implementation and cross-language vectors, historical V1–V3 fixtures, public-facade integration is now completed by PR #22; Rust parity and independent cryptographic review remain open.


### PR #16 — read-only inspection boundary

The version-neutral TypeScript inspection API parses public V1–V3 JSON payload metadata and V4 fixed-header/deterministic-CBOR metadata without a private key. It reports unknown legacy fields as unavailable rather than inferring them. V4 inspection confirms a non-empty encrypted body but does not authenticate record ciphertexts or the final encrypted manifest. A detected MJKS trailer is reported as attached only; signature authenticity is not checked. This is metadata inspection evidence, not a cryptographic validation or security audit.


### PR #17 migration and compatibility boundary

The migration API auto-detects V1, V2, or V3 and writes a V4 shared container directly. It separates the source decrypting identity from the destination V4 owner/recipient identity set and creates no target until the matching legacy authentication/decompression succeeds. The returned provenance includes hashes of the exact source artifact, source MJKB body, plaintext, and destination V4 container. Optional MJKS evidence is copied verbatim and marked unverified/source-container-only. This does not complete the independent review or frozen-fixture requirements; V4 files above the legacy in-memory decrypt boundary still need a transactional streaming migration/storage overload.


### PR #18 adaptive migration boundary

The adaptive migration API accepts only replayable Blob sources so a bounded memory-pressure retry can reopen the exact source. V3 can stream because its reader authenticates records incrementally and authenticates the final manifest before the stream closes. Its declared original byte count is read provisionally from the fixed-length final trailer to build V4 metadata, then checked against the fully authenticated V3 result. V4 writes to an unpublished transactional sink; commit occurs only after both readers/writers succeed and their plaintext digests match. A failed V3 final-manifest authentication aborts the staged V4 bytes.

The 32 MiB default threshold is a routing heuristic, not a strict peak-heap bound. Only known catchable allocation errors trigger fallback; fatal runtime OOM can terminate execution. PR #19 adds a separate V1/V2 path: the whole legacy AES-GCM message is authenticated over two passes, not split into separate per-chunk GCM messages. The Rust/WASM update API emits provisional plaintext before the tag is known; pass one only hashes/counts it, while pass two feeds it into V4 encryption behind an unpublished sink. Commit follows both tag checks, Zstandard completion, first/second-pass size and digest equality, and V4 digest comparison. Failure aborts the staged target.

PR #20 replaces the handwritten GHASH field multiplication with RustCrypto GHASH 0.6.0, which delegates to optimized constant-time POLYVAL backends and enables zeroization of the underlying hash state. The streaming wrapper still owns the GCM counter progression, block buffering, tag retention, message-length transcript, and provisional plaintext lifecycle. These boundaries require independent review; using RustCrypto is not itself an audit. Automated tests add a fixed AES-256-GCM known-answer vector, randomized differential comparisons against the separate aes-gcm 0.10.3 implementation, and a libFuzzer harness. Fuzz runs and CI improve evidence but do not prove absence of vulnerabilities.

The migration stream path supports the built-in Zstandard codec or uncompressed payloads, enforces plaintext/transformed byte limits and a maximum 128 MiB Zstandard window, and rejects unsupported legacy compressed algorithms. V1/V2 GCM tags authenticate only ciphertext: those wire versions supply no AAD, so JSON filename, MIME type, compression flags/algorithm, and recipient metadata remain untrusted hints. V1 MIME metadata selects the legacy decompression inference; V2 `z`/`ca` values select decompression behavior, so tampering can alter or prevent plaintext reconstruction even when the ciphertext body/tag still verifies. The new provenance field marks V1/V2 metadata `not-bound-to-source-aead`; V3 payload metadata is hashed into authenticated record/manifest transcripts and is marked `bound-to-source-aead`. This trust marker does not verify source signatures. Historical V1/V2 files from released builds are still unavailable, and runtime-generated vectors/primitive KATs are not substitutes for them.
