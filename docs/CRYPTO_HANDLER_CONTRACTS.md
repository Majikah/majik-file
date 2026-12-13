# Majik File Cryptographic Handler Contracts

**Status:** Phase 3 runtime adapters/registries, the Phase 4 authenticated TypeScript stream, shared/per-recipient recipient-key orchestration, and V4 container APIs are implemented. The TypeScript facade writes V4 by default and decrypts V1–V4. Rust parity and independent cryptographic review remain open release gates.  
**Last updated:** 2026-12-13  
**Related:** [MASTERPLAN.md](../MASTERPLAN.md), [MJKB V4 proposal](./MJKB_V4_PROPOSAL.md)

This document freezes the public TypeScript contracts that protocol orchestration will target. It follows the stateless handler pattern used by Majik Signature and delegates key-algorithm identity to Majik Key.

## 1. Contract boundaries

| Concern | Contract | Identifier owner |
|---|---|---|
| Key encapsulation | KEMHandler | Majik Key KeyId / key registry |
| Authenticated encryption | EncryptionHandler | Majik File AEAD identifier |
| Key derivation | KeyDerivationHandler | Majik File KDF identifier |
| Content hashing | Majik Signature HashHandler / MajikHash | Majik Signature hash registry |
| Compression | Existing CompressionCodec | Majik File compression codec |
| Algorithm combination | CryptoSuiteV4 descriptor | MJKB protocol suite registry |
| Stream framing | Versioned protocol stream contract | MJKB protocol version |

Handlers are stateless adapters around a concrete primitive. They receive byte arrays per call and must not cache key material or secret intermediates on the handler instance.

## 2. KEMHandler

The KEM handler uses Majik Key's permanent namespaced KeyId rather than introducing a second, conflicting KEM naming registry.

A handler may only be registered when the corresponding Majik Key registry entry has:

- purpose === "kem"
- implemented === true
- A maturity status explicitly allowed by the SDK's production policy.

A reserved ID, signature ID, or key-agreement ID cannot be registered as a KEM merely because it exists in KeyId.

The interface exposes algorithm-specific sizes for public keys, secret keys, encapsulations, and shared secrets. Shared-secret length is not assumed to be 32 bytes. The protocol passes KEM output through the selected KDF.

The encapsulation result uses named fields:

- encapsulation: public ciphertext sent to the recipient.
- sharedSecret: ephemeral secret material passed to the selected KDF, then wiped as soon as its use is complete.

The decapsulation contract allows algorithms with implicit rejection. A same-length invalid KEM ciphertext may produce a different shared secret rather than throw. The recipient wrapping AEAD must authenticate the derived key before the CEK or file plaintext is released.

## 3. EncryptionHandler

Encryption handlers use an independent aead: namespace, not Majik Key's key-derivation identity. Initial example: aead:aes-256-gcm.

Every encrypt/decrypt call requires:

- Key bytes.
- Nonce bytes.
- Plaintext or ciphertext.
- Associated data.

An absent logical AAD value is represented by an empty byte array. This prevents an implementation from silently ignoring AAD that another implementation authenticates.

The handler declares key, nonce, and tag byte lengths. The ciphertext output includes the authentication tag. Decryption returns null on authentication failure; malformed inputs or unsupported sizes may throw. No unauthenticated plaintext may be returned.

Chunked use is coordinated by a separate versioned stream contract. A primitive handler does not invent per-chunk nonce or AAD rules.

## 4. KeyDerivationHandler

KDF identifiers use the independent kdf: namespace. The first planned V4 implementation is kdf:hkdf-sha-256.

The input model explicitly carries:

- Input keying material.
- Salt.
- Info/context.
- Requested output length.

The protocol must use domain-separated info values for at least:
- Content encryption key derivation, if a future suite derives rather than randomly generates a CEK.
- Recipient CEK-wrapping keys.
- Any future purpose-specific subkeys.

The current V4 proposal uses a fresh random CEK per output container and HKDF-derived per-recipient wrapping keys. It does not use the KEM shared secret directly as an AEAD key.

## 5. Hash and compression integration

Majik File should reuse the exported Majik Signature HashHandler / MajikHash abstractions rather than create an incompatible digest API.

The current CompressionCodec contract remains the compression adapter. V4 records the codec identifier explicitly. Legacy V1–V3 interpretation remains in their version-specific readers and must not be retrofitted with V4 suite assumptions.

## 6. CryptoSuiteV4 descriptor

A CryptoSuiteV4 is a reviewed combination of KEM, KDF, AEAD, hash, compression, and stream profile. It is not an arbitrary bag of independently available primitives.

The V4 suite registry implementation is a later milestone. At registration/selection time it must reject:

- Unknown IDs.
- IDs whose Majik Key purpose is not KEM.
- Algorithms not implemented or not approved for writing.
- Unsupported or unreviewed combinations.
- Mismatched protocol versions and handler metadata.

A decoder must never substitute a different algorithm when a requested suite is missing.

## 7. Initial suite baseline

The first V4 target remains:

| Role | Algorithm |
|---|---|
| KEM | ML-KEM-768 |
| KDF | HKDF-SHA-256 |
| Content AEAD | AES-256-GCM |
| CEK wrapping | HKDF-derived wrapping key + authenticated encryption |
| Hash | SHA-256 with an explicit ID |
| Compression | Zstandard |
| Stream | Versioned authenticated chunk stream |

Other Majik Key KEM IDs may be added through concrete handlers when the selected runtime implementation, key lifecycle, sizes, vectors, and interoperability tests are complete. An ID being present in Majik Key's registry does not automatically mean Majik File can use it.

## 8. Identity and fingerprint semantics

Majik Key's account fingerprint identifies the account identity (currently the SHA-256 fingerprint of its X25519 public key). It is not the fingerprint of the ML-KEM public key.

Legacy MJKB V1–V3 recipient entries keep their existing account-fingerprint lookup semantics to preserve decryption compatibility.

V4 distinguishes:
- identityFingerprint: the account fingerprint.
- identityPublicKey: the account public identity.
- kemKeyId: the specific KEM KeyId.
- kemKeyFingerprint: a domain-separated digest binding the KEM identifier and raw KEM public key.

The KEM-key fingerprint algorithm and exact domain-prefix bytes must be frozen in the final V4 wire specification and TypeScript/Rust vectors before implementation.

## 9. Phase 3 runtime implementation

The TypeScript runtime now supplies:
- A Majik Key-backed ML-KEM-768 adapter and immutable KEM registry. By default, only stable, implemented KEM-purpose entries are accepted; experimental entries require explicit opt-in.
- An AES-256-GCM adapter with mandatory AAD, explicit 32-byte key / 12-byte nonce / 16-byte tag metadata, authentication-failure null semantics, and cleanup of GCM/AES state.
- An RFC 5869 HKDF-SHA-256 adapter with output-length bounds and zeroization of the extracted PRK.
- Immutable AEAD, KDF, and compression registries. Compression reuses the existing CompressionCodec API.
- Direct reuse and public re-export of Majik Signature's MajikHash and HashHandlerRegistry.
- A suite registry that verifies all referenced KEM, KDF, AEAD, hash, compression, and explicitly approved stream-profile identifiers.

The initial V4 suite descriptor and stream-profile identifier are provisional metadata only. The stream framing, nonce schedule, HKDF transcript serialization, recipient AAD, CBOR encoding, and V4 writer are still Phase 4 work. Registering the descriptor does not mean MJKB V4 encryption/decryption is implemented.

## 10. Remaining work

- Freeze exact KDF info serialization and the complete recipient transcript in the V4 wire specification.
- Implement and review the authenticated chunk stream, nonce schedule, and final manifest.
- Add additional KEM adapters only when their Majik Key implementation and cross-language vectors are available.
- Keep V1–V3 decryption behavior unchanged.
- V4 is now the default TypeScript facade writer. Do not add new write-enabled suites or CLI commands until their own conformance and review gates are complete.


## 11. V4 recipient key orchestration (PR #13)

`MjkbV4RecipientKeyHandler` is the protocol orchestration layer above the stateless KEM, KDF, and AEAD adapters. It resolves the exact schema-1 suite through the immutable registries and does not choose algorithms from key lengths or fall back to another handler.

Shared preparation requires an explicit owner identity and accepts additional public recipients. It rejects duplicate account fingerprints and duplicate KEM public-key fingerprints, enforces the 33-recipient bound, and sorts entries by raw UTF-8 account-fingerprint bytes. It generates one 16-byte container ID and one fresh 32-byte CEK, then independently encapsulates to each participant and wraps the same CEK with a recipient-specific HKDF-derived key, random 12-byte nonce, and the frozen wrapper AAD. No private key, shared secret, wrapping key, or CEK is serialized.

Unwrapping selects the entry by the local Majik Key account fingerprint, compares the exact canonical public identity string, recomputes the fingerprint of the local selected KEM public key, and only then decapsulates. The wrapper AEAD authenticates the recovered key before it is returned. Recipient mismatch, decapsulation failure, and wrapper authentication failure share one outward decryption error.

The returned contentKey is caller-owned and must be passed to the V4 stream layer and destroyed in a finally block using the returned destroy() method. JavaScript memory cleanup remains best-effort, not hard zeroization. PR #22 wires the completed V4 shared-container writer and authenticated reader into the `MajikFile` facade. Per-recipient distribution remains an explicit low-level V4 namespace API rather than the default `MajikFile.create()` behavior.

## 12. Complete shared-mode container composition (PR #14)

The explicit low-level `MJKBV4.encryptMjkbV4SharedContainer()` API composes `MjkbV4RecipientKeyHandler`, deterministic-CBOR schema-1 metadata, the fixed 21-byte header, and the authenticated chunk/manifest stream. It generates an independent 12-byte stream nonce base and passes the prepared shared CEK to the stream writer. The same CEK is wrapped once per explicit participant, while the content stream is encrypted exactly once.

The matching `MJKBV4.decryptMjkbV4SharedContainer()` API reads and validates the bounded header and payload before KEM work, requires shared mode, selects the local account recipient, verifies its account public identity and KEM fingerprint, and authenticates the CEK wrapper. It then replays the exact metadata bytes and remaining source into the existing stream reader. Only the stream reader may commit plaintext, after its authenticated manifest, digest, size, decompression, and exact-EOF checks. Recipient selection or wrapper failure aborts the supplied staging sink before any stream decryption begins.

The recovered CEK is caller-owned inside the orchestration boundary and is best-effort wiped after decryption. The high-level `MajikFile.decrypt()` facade now routes declared V4 files through this authenticated reader; the JSON legacy dispatcher remains V1–V3-only. These TypeScript APIs do not establish Rust interoperability or independently audited cryptographic security.
