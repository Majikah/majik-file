# MJKB V4 Hardening and Release Checklist

**Disposition: NOT CLEARED FOR A STABLE RELEASE.** This checklist records implementation evidence and the remaining release gates. An internal code pass, green CI, and benchmark results do not substitute for an independent cryptographic audit.

## Current package and protocol state

- Package version in package.json: **2.0.0**.
- New TypeScript facade writes MJKB V4 by default; readers support V1–V4.
- Supported Node engine: **>=22.12.0**; CI matrix: Node 22 and Node 24.
- The TypeScript package has no Rust/WASM build dependency. The companion `Majikah/majik-file-rust` repository implements V4 deterministic CBOR, recipient wrapping, authenticated streaming, shared/per-recipient containers, the version-aware public facade, native CLI migration, and Tauri path-based streaming. Its CI runs real-account TypeScript↔Rust shared and per-recipient CLI cross-decryption in both directions, with raw and compressed inputs. Both repositories consume the same fixture-v3 bytes (Git blob SHA `a16987ea3e4683822dae0d5b24f6cc6606d6e2c2`). This establishes the tested interoperability cases described in the Rust [capability matrix](https://github.com/Majikah/majik-file-rust/blob/master/docs/RUST_TYPESCRIPT_CAPABILITY_MATRIX.md); it does not establish an independent cryptographic audit or browser/runtime compatibility.
- No browser-specific build or browser runtime test matrix is currently defined.
- The shared V4 conformance corpus is generated test material, not a historical artifact. There are still no provenance-backed V1/V2/V3 binary fixtures from released client builds in the fixture corpus.

Do not bump the package version, create a v* tag, publish to npm, or announce stable V4 release readiness until the applicable gates below are closed and reviewed.

## Phase 9 implementation evidence

- [x] V4 KEM/CEK wrapper failure paths collapse to the same generic decryption error, including ML-KEM implicit-rejection paths.
- [x] The HKDF wrapping-key transcript, wrapper AAD, metadata digest, chunk AAD, and manifest AAD have fixed byte-level regression vectors.
- [x] Record sequencing rejects counter gaps, duplicates, invalid record order, missing manifests, truncation, and trailing bytes; the final-manifest counter is reserved.
- [x] V4 deterministic-CBOR parsing applies byte, depth, item, schema, and recipient bounds before accepting the decoded payload.
- [x] Zstandard structural checks enforce a single standard frame, reject dictionaries/skippable/second frames/trailing data, and cap the default window at 128 MiB.
- [x] The in-memory V4 decrypt facade applies a default 100 MiB plaintext ceiling and accepts explicit byte/window/ratio limits.
- [x] V4 streaming APIs support maxBytes, maxTransformedBytes, maxZstdWindowBytes, and optional maxExpansionRatio; streaming callers must set limits appropriate to their application and trust boundary.
- [x] Staging is aborted on authentication, decompression, size, record, and final-manifest failures; success is committed only after exact EOF and final checks.
- [x] Ephemeral CEKs, KEM shared secrets, HKDF PRKs, wrapping keys, stream chunk buffers, and duplicate CSPRNG source buffers have explicit best-effort cleanup paths.
- [x] CI validates Node 22/24, TypeScript, package build/imports/CLI output, npm pack contents, and a diagnostic small/large streaming benchmark for 1, 10, and 33 participants without Rust or wasm-pack.

These are in-repository implementation/automation checks only. JavaScript zeroization remains best-effort; runtime copies and garbage-collected memory cannot be guaranteed erased.

## Shared conformance corpus

- [x] Publish fixture version 3 at `test/fixtures/mjkb-v4/conformance-vectors.json` as the canonical TypeScript/Rust byte corpus; fixture v3 adds a complete authenticated shared container using deterministic test-only ML-KEM material.
- [x] Add TypeScript checks for CBOR payloads and integer boundaries, KEM fingerprint preimage, HKDF extract/expand, wrapper AAD and AES-GCM, metadata/chunk/manifest transcripts, nonce schedule, malformed fixed headers, payload-length mismatches, record bounds/frames/sequences, and authenticated stream decryption.
- [x] The Rust repository consumes these exact fixture bytes; both repositories report the same Git blob SHA `a16987ea3e4683822dae0d5b24f6cc6606d6e2c2`.
- [x] Both implementations run shared deterministic CBOR/transcript/stream vectors and decrypt the same complete TypeScript-generated shared container.
- [x] Both implementations reject complete-container wrapper/data/manifest/trailing-byte tampering and a mismatched recipient key without committing staged plaintext.
- [x] Rust CI exercises TypeScript↔Rust V4 shared and per-recipient CLI cross-decryption in both directions using real generated Majik Key accounts, with raw and compressed content.

The fixture corpus uses fixed test-only secrets and synthetic KEM public-key/encapsulation byte patterns for deterministic primitive vectors; those patterns are not valid ML-KEM material. The separate complete-container vector uses a deterministic, valid test-only ML-KEM keypair. Neither fixture source is a provenance-backed historical V1/V2/V3 artifact and no embedded test material may be reused in production.

## Blocking release gates

### Independent cryptographic review

- [ ] Independent reviewer assesses the V4 threat model, KEM implicit rejection, HKDF transcript encoding, key schedule, CEK wrappers, all AAD bindings, nonce construction, counter exhaustion, AEAD implementation/dependency, CBOR parser, Zstandard handling, and transactional plaintext lifecycle.
- [ ] Findings include reviewed commit SHA, dependency versions, severity, reproduction, fixes, retest evidence, and residual risks.
- [ ] No critical/high unresolved issue remains; all medium/low findings have explicit disposition.

### Resource policy and adversarial inputs

- [ ] Majik Message and every direct streaming consumer choose explicit output ceilings and destination quotas. Do not rely on the authenticated sender-declared originalSize as a local resource policy.
- [ ] Decide whether the CLI's optional --max-bytes should become mandatory/defaulted for untrusted input.
- [ ] Run sustained, coverage-guided fuzzing against the TypeScript CBOR/header/record/frame parsers and retain the corpus/crash artifacts. The deterministic adversarial Vitest loop and workflow smoke job are not sustained fuzzing.
- [ ] Obtain provenance-backed V1/V2/V3 files from released builds where possible; do not label runtime-generated vectors as historical fixtures.

### Cross-language and platform interoperability

- [x] Implement the Rust V4 deterministic-CBOR parser/encoder, transcript/KDF/AEAD path, recipient unwrap, authenticated record/manifest reader/writer, shared/per-recipient containers, public facade, and native CLI.
- [x] Run byte-identical TypeScript/Rust vectors from the shared corpus at `test/fixtures/mjkb-v4/conformance-vectors.json`.
- [x] Run TS-to-Rust and Rust-to-TS shared and per-recipient interoperability using the public CLIs, with raw and compressed inputs.
- [x] Verify complete-container malformed/tampered rejection and no-commit behavior independently in both implementations.
- [ ] Add browser bundler/runtime checks only when a browser package entrypoint and supported browser matrix are defined. The Node ESM import smoke test is not a browser compatibility test.

### Downstream integration

- [ ] Run Majik Message / MajikMessageFile integration tests for old attachment reads, new V4 writes, attachment migration, storage transaction rollback, recipient changes, and signature renewal.
- [ ] Verify every consumer updates its MJKB dispatch using the binary header, not the persisted JSON record schema_version.
- [ ] Verify message/attachment storage quotas and explicit maxBytes/optional expansion-ratio policy.
- [ ] Review MAJIK_MESSAGE_MIGRATION.md with the downstream maintainers.

## Required CI and local rehearsal

Run from a clean checkout with the lockfile:

~~~bash
npm ci
npm run release:check
npm run benchmark:v4 -- --large-mib 256 --output benchmark-results/manual.json
~~~

The CI matrix currently runs Node 22 and Node 24. Package build, test, and publish preparation do not require Rust, a WASM target, or wasm-pack. Review each benchmark artifact separately; do not compare runs across different CPU models, Node versions, or machine classes without noting the environment. The benchmark disables compression to isolate crypto, framing, recipient wrapping, and streaming I/O. It is diagnostic, not a performance threshold or a constant-time test.

## Version and publication procedure

1. Close the independent-review, resource-policy, downstream-integration, and required interoperability gates.
2. Decide any future release version from the actual public API/protocol compatibility review. The package version at this checklist baseline is **2.0.0**; a protocol format number must not be used as a shortcut for package semantic versioning.
3. Update package.json and the lockfile together; review changelog, migration notes, API reference, security notes, and package contents.
4. Run release:check and the full Node 22/24 CI matrix on the exact release commit.
5. Create an annotated/signable tag named exactly v<package.json version>. The publish workflow rejects a tag that does not exactly match the package version.
6. Review the npm provenance/publication result, installed tarball contents, and post-publish install smoke test before announcing the release.

The former npm run package shortcut (patch-bump plus immediate git push/tag push) is intentionally removed. Release versioning and tag creation must be explicit, reviewable steps after the release gates close.
