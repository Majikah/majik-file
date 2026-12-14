# MJKB V4 shared conformance vectors

This directory contains the versioned, implementation-independent byte corpus used by the TypeScript and Rust MJKB V4 conformance suites.

## Source of truth

- `conformance-vectors.json` is fixture version 2.
- The JSON describes deterministic payload inputs, synthetic test-only byte patterns, byte-level transcript outputs, and an authenticated stream fixture.
- The encoded CBOR payload commitments include exact byte length, SHA-256 digest, prefix, and suffix. Each implementation reconstructs the encoded bytes from the declared fields and verifies those commitments.
- Rust tests must consume this file unchanged. Do not copy expected values into Rust-only fixture files or regenerate expected outputs independently.

## Coverage

The corpus covers the schema-1 deterministic-CBOR profile, unsigned 64-bit boundaries, null metadata, multiple recipients, KEM public-key fingerprint derivation, HKDF recipient wrapping, wrapper AAD and AES-256-GCM, metadata digest, chunk and manifest AAD, nonce counters, encrypted record framing, and a final authenticated manifest. Negative byte strings also cover malformed fixed headers, declared-payload length mismatches, invalid record types and counter/length bounds, truncated/trailing record frames, counter gaps, short non-final chunks, and invalid manifest ordering.

## Test-only material

KEM public-key and encapsulation arrays are deterministic synthetic byte patterns. They are not valid ML-KEM public keys or encapsulations and must never be used for cryptographic operations outside these serialization/transcript tests. Fixed CEKs, shared secrets, and wrapper keys are also test-only. The authenticated stream vector bypasses KEM decapsulation so the stream layer can be checked independently.

These are generated conformance vectors, not provenance-backed historical MJKB files from released builds. Historical V1/V2/V3 compatibility artifacts remain a separate release gate.
