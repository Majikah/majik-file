# Cryptographic Handler Contracts and Protocol Architecture

**Status (2026-12-25):** The TypeScript package implements the initial V4 suite and V4 shared/per-recipient container APIs. V4 is the default writer through MajikFile.create(). The Rust companion also implements V4, and its CI exercises bidirectional CLI cross-decryption for shared and per-recipient cases with compressed and uncompressed content. These checks establish interoperability for the exercised cases, not exhaustive malformed-input conformance. Independent cryptographic review remains an open release gate.

This document describes the public contracts and architecture for cryptographic agility. The byte-level V4 contract is defined separately in [MJKB_V4_WIRE_SPEC.md](./MJKB_V4_WIRE_SPEC.md).

## Contract boundaries

| Concern | Contract | Identifier authority |
|---|---|---|
| Key encapsulation | KEMHandler | Majik Key KeyId registry |
| Authenticated encryption | EncryptionHandler | Majik File AEAD identifier |
| Key derivation | KeyDerivationHandler | Majik File KDF identifier |
| Content hashing | MajikHash / HashHandler | Majik Signature hash registry |
| Compression | CompressionCodec | Legacy codec identifier; V4 suite fixes Zstandard |
| Algorithm combination | CryptoSuiteV4 | MJKB suite registry |
| Record framing | Versioned stream profile | MJKB wire version / stream profile |

Handlers are stateless adapters. They receive byte arrays per operation and must not retain caller key material or secret intermediates on the handler instance.

## KEMHandler

KEM identifiers are Majik Key KeyIds. A KEM handler may be registered only when the referenced Majik Key algorithm exists, has purpose kem, is marked implemented, and has a maturity status allowed by the registry configuration.

A reserved identifier, signature-purpose identifier, or key-agreement identifier must not be accepted as a KEM merely because it exists in the registry.

The handler declares algorithm-specific lengths for public keys, secret keys, encapsulations, and shared secrets. Protocol code must not assume every KEM emits a 32-byte shared secret. The result carries named encapsulation and sharedSecret fields; the secret output is passed through the selected KDF and cleaned up as soon as practical.

The decapsulation interface permits algorithms with implicit rejection. A valid-length but invalid ciphertext may produce a pseudorandom shared secret instead of throwing. The recipient's authenticated CEK wrapper must reject an incorrect derived key before file plaintext can be released.

The initial concrete production adapter is ML-KEM-768.

## EncryptionHandler

The AEAD handler uses a separate aead: identifier namespace. The initial V4 AEAD is AES-256-GCM.

Each operation requires a key, nonce, data, and associatedData. A logically absent AAD value is represented by an empty byte array; implementations must not silently omit the AAD parameter.

The handler declares key, nonce, and tag lengths. Encryption returns ciphertext including its authentication tag. Decryption returns null for authentication failure; malformed parameters may throw. No unauthenticated plaintext may be returned.

The handler implements the primitive only. The versioned stream layer owns nonce progression, chunk framing, per-record AAD, transcript binding, and final manifest behavior.

## KeyDerivationHandler

KDF identifiers use the separate kdf: namespace. The initial V4 implementation is HKDF-SHA-256 as defined by RFC 5869.

Inputs explicitly contain input key material, salt, context/info, and requested output length. Context values must be domain-separated by purpose. The current V4 design generates a fresh random CEK for each container and derives recipient-specific wrapping keys from KEM shared-secret material. The KEM shared secret is never used directly as an AES key.

## Hash and compression

Majik File reuses Majik Signature's MajikHash and HashHandlerRegistry rather than defining an incompatible digest model. The V4 suite binds the content hash algorithm explicitly.

Compression is performed before encryption. V4 schema 1 uses the frozen Zstandard stream profile. Custom CompressionCodec implementations are a V2 compatibility feature; they are rejected by V3 and V4 writers and must not be represented as negotiable V4 suite choices.

Legacy compression metadata and codec lookup remain inside version-specific V1/V2/V3 compatibility handlers.

## CryptoSuiteV4

CryptoSuiteV4 describes a reviewed combination of KEM identifier, KDF identifier, AEAD identifier, hash identifier, compression profile, and stream profile. It is not an arbitrary selection of otherwise available primitives.

A suite registry must reject unknown identifiers, incompatible protocol versions, KEM identifiers whose Majik Key purpose is not kem, unimplemented algorithms, disallowed maturity statuses, and unsupported combinations. A decoder must fail closed when a suite or handler is unavailable; it must never substitute a different algorithm based on key size or attempt implicit fallback.

The initial V4 suite is:

| Role | Algorithm |
|---|---|
| KEM | ML-KEM-768 (FIPS 203) |
| KDF | HKDF-SHA-256 |
| AEAD | AES-256-GCM |
| Hash | SHA-256 |
| Compression | Zstandard |
| Stream | Authenticated chunk records with encrypted final manifest |

The exact identifiers, encoded transcripts, and byte ordering are specified normatively in the [V4 wire specification](./MJKB_V4_WIRE_SPEC.md).

## Recipient and key lifecycle model

Majik Key's account fingerprint is the account identity fingerprint (currently SHA-256 of its X25519 public key). It is not an ML-KEM public-key fingerprint.

Legacy V1–V3 recipient lookup semantics are preserved for compatibility. V4 stores both account identity and a separate domain-separated KEM public-key fingerprint. A recipient entry binds its account identity, KEM KeyId, KEM fingerprint, KEM encapsulation, CEK wrapper, suite, and container context.

In shared mode, the owner is an explicit recipient and each participant receives an independent authenticated CEK wrapper for the same content key. The file content is encrypted once. Shared mode reveals the authorized recipient list to readers of the container.

In per-recipient mode, each output is an independent container with its own CEK, container identifier, KEM operation, wrapper, stream nonce base, encrypted stream, and manifest. Each output identifies only its intended recipient. The low-level distribution API requires a cleanup callback so completed outputs can be removed if later output generation fails.

CEKs, KEM shared secrets, and wrapping keys must be short-lived. Some native cryptographic implementations expose explicit clearing where supported. JavaScript runtime copies and garbage-collected values permit best-effort cleanup only; do not promise hard zeroization.

## Public exports

The root package re-exports the KEM, AEAD, KDF, compression, hash, suite, and transcript contracts/registries. The protocol API is exposed through MJKBV1, MJKBV2, MJKBV3, and MJKBV4 namespaces.

Application code should normally use MajikFile.create()/decrypt() or the composite MJKBV4 shared/per-recipient container functions. Low-level CBOR, transcript, record-framing, and primitive helpers are intended for protocol adapters, storage integrations, and conformance tests.

Adding an algorithm handler does not automatically enable it for writing. A new production suite needs an explicit versioned wire contract, known-answer and negative vectors, cross-language conformance, implementation review, and independent security assessment.
