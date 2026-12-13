# MJKB V4 — CBOR Protocol Proposal

**Status:** Wire design implemented in the TypeScript facade; Rust parity and independent review remain open  
**Target format byte:** 0x04  
**Target SDK:** @majikah/majik-file 2.0.0  
**Last updated:** 2026-12-13  
**Companion plan:** [MASTERPLAN.md](../MASTERPLAN.md)

This document records the MJKB V4 architectural rationale. The TypeScript implementation writes V4 by default through `MajikFile.create()` and decrypts V1–V4 through the public facade. This document is not proof of Rust interoperability, historical compatibility with archived release binaries, or independent cryptographic review.

> **Normative wire contract:** The exact MJKB V4 header, deterministic CBOR schema, HKDF transcript, AAD bytes, nonce schedule, record framing, and final manifest are specified in [MJKB_V4_WIRE_SPEC.md](./MJKB_V4_WIRE_SPEC.md). Once accepted, that document controls implementation; this proposal remains the architectural rationale and design history.

## 1. Goals

- CBOR is the default binary payload encoding.
- All cryptographic algorithms are explicit and registry-resolved.
- KEM key establishment and content encryption are separate handlers.
- Recipient key derivation and key wrapping are authenticated and domain-separated.
- Shared and per-recipient output modes are both supported.
- Chunked encryption is bounded-memory, authenticated, and independently verifiable.
- TypeScript and Rust implement the same wire semantics.
- V1, V2, and V3 readers remain available without changing their cryptographic behavior.

## 2. Legacy compatibility

V4 does not reinterpret earlier versions.

| Wire version | Payload | Body | Reader status |
|---|---|---|---|
| 0x01 | JSON | Legacy whole-buffer ciphertext | Must remain readable |
| 0x02 | JSON | Whole-buffer AES-GCM | Must remain readable |
| 0x03 | JSON | Authenticated AES-GCM chunk stream and manifest | Must remain readable |
| 0x04 | Deterministic CBOR | Authenticated AES-GCM chunk stream and manifest | New writer and reader |

Version detection uses the explicit header version. A decoder must not retry V1/V2/V3 after a malformed or unauthentic V4 container.

The old group key-wrapping construction is legacy-only. V4 must never use XOR to wrap a CEK.

## 3. Proposed binary envelope

The V4 draft starts from the existing 21-byte common header:

| Offset | Length | Field |
|---:|---:|---|
| 0 | 4 | ASCII magic MJKB |
| 4 | 1 | Format version, 0x04 |
| 5 | 12 | Per-container nonce base |
| 17 | 4 | CBOR payload length, unsigned big-endian |
| 21 | N | Deterministic CBOR payload |
| 21 + N | variable | Authenticated encrypted chunk records |
| after records | defined | Mandatory final authenticated manifest |

Retention of the 21-byte header is provisional. The implementation PR must confirm maximum container/payload limits, record framing, and stream nonce semantics in TypeScript/Rust vectors before this layout is frozen.

The payload length is checked against configured limits before allocation. Integer overflow, undersized headers, impossible lengths, and trailing bytes are rejected.

## 4. Deterministic CBOR profile

V4 uses deterministic CBOR. The profile must be fully specified rather than relying on undocumented defaults of a particular CBOR library.

Requirements:

- Definite-length arrays, maps, byte strings, and text strings only unless a future protocol version explicitly permits otherwise.
- Deterministic map key ordering according to the selected CBOR deterministic encoding profile.
- Native CBOR byte strings for keys, hashes, nonces, encapsulations, wrapped keys, ciphertext metadata, and binary identifiers.
- No Base64 encoding for cryptographic byte material inside the V4 payload.
- No duplicate map keys.
- No non-finite floating-point values.
- Strict UTF-8 handling.
- Bounded nesting depth, item count, map/array lengths, byte-string lengths, and total payload size.
- No indefinite-length values.
- No trailing payload data.
- Reject unknown critical fields and unsupported critical algorithms.
- Optional non-critical extension fields are accepted only under an explicitly defined extension policy.

TypeScript and Rust must emit byte-identical deterministic CBOR for identical logical payloads.

## 5. Logical payload model

The model below is illustrative. The final normative CBOR map keys and numeric/text identifiers must be frozen in a later protocol approval.

~~~typescript
interface MJKBV4Payload {
  protocolVersion: 4;

  container: {
    id: Uint8Array;
    createdAt: string;
    mode: "shared" | "per-recipient";
  };

  file: {
    name: string | null;
    mimeType: string | null;
    originalSize: number;
    contentHash: {
      algorithm: string;
      digest: Uint8Array;
    };
  };

  suite: {
    id: string;
    kem: string;
    kdf: string;
    encryption: string;
    hash: string;
    compression: string;
    stream: string;
  };

  recipients: MJKBV4Recipient[];

  stream: {
    chunkSize: number;
    compressionApplied: boolean;
    declaredCompressedSize?: number;
  };
}
~~~

The payload contains public metadata and cryptographic encapsulation/wrapping data only. Private keys, KEM secret keys, shared secrets, CEKs, derived keys, and plaintext are never serialized.

## 6. Handler contracts

The approved TypeScript interfaces and registration rules are documented in [CRYPTO_HANDLER_CONTRACTS.md](./CRYPTO_HANDLER_CONTRACTS.md). The key-schedule and protocol security gates are recorded in [MJKB_V4_SECURITY_REVIEW.md](./MJKB_V4_SECURITY_REVIEW.md).

### 6.1 KEMHandler

Responsibilities:

- Encapsulate to a selected recipient public key.
- Return opaque encapsulation bytes and shared-secret bytes.
- Decapsulate using the matching secret key.
- Validate keys and encapsulations.
- Publish a stable algorithm identifier and optional key/ciphertext size metadata.

The protocol must not assume all KEMs return 32-byte shared secrets. The selected KDF derives the required key material.

### 6.2 EncryptionHandler

Responsibilities:

- Authenticated encryption and decryption.
- Explicit key size, nonce size, and tag size.
- Associated-data support.
- Strict authentication-failure behavior.
- Optional streaming/chunk contract where the primitive and implementation support it.

The initial V4 writer uses AES-256-GCM for content encryption and authenticated CEK wrapping. Future AEADs are separate registry additions.

### 6.3 KeyDerivationHandler

HKDF-SHA-256 is the first suite's KDF.

The KDF accepts input keying material, salt, domain-separated info/context, and required output length.

Content keys and recipient wrapping keys must use different labels and contexts. A KEM shared secret is not directly a file encryption key.

### 6.4 CryptoSuiteRegistry

A suite is a reviewed combination, not an arbitrary mix of available handlers.

The initial suite identifier is explicit and version-scoped. The registry validates that all named handlers exist and that the combination is approved. Unknown suite IDs are rejected.

## 7. Recipient identity binding

Majik Key account fingerprints and KEM public-key fingerprints are different identity facts and must have different fields. The existing SDK account fingerprint is currently derived from the account X25519 public key; legacy recipient lookup must keep using that value unchanged.

Logical recipient model:

~~~typescript
interface MJKBV4Recipient {
  identityFingerprint: string;
  identityPublicKey: Uint8Array;

  kemKeyId: string;
  kemKeyFingerprint: Uint8Array;

  encapsulation: Uint8Array;

  wrapping: {
    algorithm: string;
    nonce: Uint8Array;
    ciphertext: Uint8Array;
  };
}
~~~

Fingerprint requirements:

- The account fingerprint retains Majik Key's existing account identity semantics.
- The KEM public-key fingerprint is computed from an explicit domain prefix, KEM identifier, and raw public key bytes.
- The KEM algorithm identifier is bound to the key fingerprint.
- Public-key encoding is canonical and validated before fingerprinting.
- No private or secret key material appears in the container.

The account's X25519 fingerprint must not be presented as the fingerprint of an ML-KEM public key.

## 8. Key schedule and CEK wrapping

V4 generates a cryptographically random 256-bit CEK for each output container.

For each recipient:

1. Execute KEM encapsulation against the recipient's selected KEM public key.
2. Derive a recipient-specific wrapping key with HKDF-SHA-256.
3. Use a unique wrapping nonce.
4. Authenticated-encrypt the CEK.
5. Bind recipient metadata as associated data.

The HKDF context must include domain separation and bind at least:

- MJKB protocol version.
- Crypto suite ID.
- Container ID.
- Recipient account fingerprint.
- Recipient identity public-key identifier or digest.
- KEM algorithm identifier.
- KEM public-key fingerprint.
- Protocol-specific label for CEK wrapping.

The exact salt and info byte encoding must be normative, unambiguous, and covered by shared test vectors.

Recipient wrapping AAD must bind the same relevant fields and the KEM encapsulation or its digest, preventing a wrapped CEK from being transplanted to another recipient entry or suite.

## 9. Encryption modes

### 9.1 Shared mode

Shared mode is the default and returns one MJKB file.

1. Normalize and optionally compress the source stream.
2. Generate one CEK.
3. Encrypt the content stream once.
4. For every recipient, run KEM encapsulation and wrap the same CEK with an independent derived wrapping key and nonce.
5. Store one recipient entry per authorized participant.
6. Authenticate all stream records and the final manifest.

The owner is included as a recipient. Ten participants including the owner produce one encrypted file with ten recipient entries.

### 9.2 Per-recipient mode

Per-recipient mode returns one MJKB file per participant.

For each participant, including the owner:

1. Generate an independent CEK.
2. Generate a distinct container ID and nonce base.
3. Run a distinct KEM encapsulation.
4. Derive and use that recipient's wrapping key.
5. Encrypt the source content into that recipient's independent stream.
6. Write a single-recipient container.

Each individual file contains only its own recipient entry. It must not expose the complete recipient list or distribution metadata.

A separate distribution result contains the mapping between recipient metadata and produced files. Its optional manifest can include output identifiers, file names, and content hashes. It is not required to decrypt each independent file and must not contain secrets.

Ten participants including the owner produce ten independently decryptable files.

### 9.3 Isolation requirements

- No CEK is shared across per-recipient outputs.
- No nonce base is reused across outputs.
- No encrypted stream is copied between outputs.
- No wrapping key is reused across recipients.
- One recipient's private key cannot decrypt another recipient's file.
- Altering a recipient entry, encapsulation, fingerprint, or wrapped CEK causes failure.
- The owner receives their own per-recipient artifact rather than an implicit ability to open others.

## 10. Chunk encryption and manifest

V4 retains bounded-memory streaming.

The stream profile must define:

- Exact chunk framing.
- Maximum chunk size and count.
- Nonce derivation and counter width.
- Per-chunk AAD.
- Empty-file behavior.
- Final partial-chunk behavior.
- Manifest layout and authentication.
- Truncation, duplicate, reorder, and trailing-data rejection.
- Cancellation and partial-output cleanup.

Each chunk is independently authenticated. The manifest authenticates stream completion, chunk count, original/compressed sizes, and original-content digest. Decryption must not report successful completion until the final manifest authenticates.

Nonce uniqueness is mandatory for every encryption key. Counter overflow and duplicate nonce construction fail closed.

## 11. Compression and hashing

Compression is applied before encryption. The selected codec is explicit in the suite/payload. Legacy containers with implicit Zstandard metadata are resolved only by their legacy reader rules.

Decompression is subject to output-size and expansion-ratio limits. The implementation must avoid decompression-bomb allocation.

Hash metadata always includes an algorithm identifier and raw digest bytes. V4 may reuse Majik Signature's MajikHash registry and incremental interfaces, subject to dependency/API review.

## 12. Migration rules

Legacy migration is a decrypt-and-re-encrypt operation.

- Parse and inspect may operate without the recipient private key.
- Migration requires successful legacy authentication/decryption.
- Decrypted content is written into a V4 container.
- File metadata and original digest are retained where valid.
- Original format/version and source digest are recorded as provenance.
- Original encrypted binary and any signature can be archived separately.
- An old signature is not claimed to verify the new ciphertext.
- If a signing key is available, a new signature may be created over the new V4 bytes.

The migration process must never treat metadata normalization as ciphertext migration.

## 13. Security and parser requirements

- Strict input and payload limits.
- Strict version and suite dispatch.
- No fallback to older versions after failure.
- No silent algorithm substitutions.
- No plaintext released before authentication is complete for the relevant authenticated unit.
- Explicit zeroization of ephemeral CEKs, KEKs, and shared secrets where runtime guarantees permit.
- No secret material in logs, CLI output, exceptions, or manifests.
- Recipient-count limit defined by implementation and payload size.
- Constant-time comparison for secret-dependent values where relevant.
- Independent fuzzing of CBOR and stream parsers.
- Test vectors for every enabled suite.
- Security review before enabling a new algorithm for writing.

## 14. TypeScript/Rust interoperability gates

A V4 implementation is not release-ready until both SDKs pass the same fixtures:

- TypeScript encode → Rust decode.
- Rust encode → TypeScript decode.
- Shared-mode multi-recipient round-trip.
- Per-recipient round-trip and recipient isolation.
- Deterministic CBOR byte equality.
- KDF and CEK-wrapping vectors.
- Chunk and manifest vectors.
- Identical behavior for malformed, tampered, truncated, and unsupported containers.

## 15. Wire decisions and deferred distribution work

The wire decisions that were open in this proposal are now defined byte-for-byte in [MJKB_V4_WIRE_SPEC.md](./MJKB_V4_WIRE_SPEC.md): the fixed 21-byte header, CBOR schema 1, deterministic encoding rules, suite and stream identifiers, recipient schema, KEM-key fingerprint, HKDF salt/info, wrapper AAD, metadata digest, chunk and manifest AAD, 1 MiB framing, nonce construction, resource limits, and final manifest.

These decisions have executable TypeScript implementation/tests and are used by the default facade writer. Rust parity vectors, provenance-backed historical fixtures, and independent cryptographic review remain required before a stable release. This proposal is not a substitute for conformance tests.

The optional distribution manifest mapping multiple independently encrypted per-recipient outputs is intentionally deferred to Phase 5. It is not part of an individual MJKB container and is not required to decrypt one.
