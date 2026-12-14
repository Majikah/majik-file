# MJKB V4 shared conformance vectors

This directory contains the versioned, implementation-independent byte corpus used by the TypeScript and Rust MJKB V4 conformance suites.

## Source of truth

- `conformance-vectors.json` is fixture version **3**.
- The TypeScript repository is canonical; Rust MUST vendor this exact JSON file without editing it.
- The Rust integration suite MUST consume the vendored copy directly. Verify both repositories have the same Git blob SHA after each fixture update.
- Run `npm run build` followed by `npm run fixture:mjkb-v4:complete-container` to regenerate the deterministic complete-container object printed to stdout.

## Coverage

The corpus covers deterministic-CBOR payload commitments, unsigned 64-bit boundaries, KEM public-key fingerprinting, HKDF recipient wrapping, wrapper AAD and AES-256-GCM known answers, metadata/chunk/manifest transcripts, nonce derivation, record framing, and selected malformed-input vectors.

Fixture version 3 adds `completeContainer`: a full 1,635-byte shared-mode MJKB V4 container containing a valid test-only ML-KEM-768 recipient, deterministic CBOR metadata, an authenticated data record, and the encrypted final manifest. Both implementations derive the same ML-KEM keypair from the included seed, decrypt the exact container bytes, and test wrapper/data/manifest tampering plus trailing-byte rejection with transactional staging abort.

The `offsets` in the full-container vector identify the wrapper ciphertext, data ciphertext, and manifest ciphertext within the complete container. Tests mutate those exact bytes rather than reconstructing a different malformed input.

## Test-only material and limitations

Every value inside `completeContainer` is public deterministic test material. This includes its ML-KEM key-generation seed, encapsulation message, CEK, wrapper nonce, stream nonce base, encapsulation, wrapper, and entire container. It is intentionally a publicly known keypair and MUST NEVER be reused for real files, accounts, or production operations. It is not a security fixture, a secret-key storage example, or a provenance-backed historical MJKB file.

The older transcript and authenticated-stream vectors still include synthetic patterned KEM inputs for isolated serialization/transcript testing. Historical V1/V2/V3 artifacts, fuzzing beyond the shared vectors, and independent cryptographic review remain separate release gates.
