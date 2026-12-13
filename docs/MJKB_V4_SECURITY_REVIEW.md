# MJKB V4 Cryptographic Security Review Checklist

**Status:** Pre-implementation review checklist  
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

- [ ] Every KEM KeyId resolves to a Majik Key registry record with KEM purpose and allowed implementation status.
- [ ] The selected KEM public key is validated for the selected handler.
- [ ] Account identity fingerprint and KEM public-key fingerprint are separate fields.
- [ ] KEM fingerprint input includes a fixed domain prefix, canonical KEM KeyId, and raw public-key bytes.
- [ ] Recipient entries bind account identity, selected KEM KeyId, KEM fingerprint, encapsulation, suite, and container ID.
- [ ] KEM encapsulation and shared-secret buffers are not retained longer than necessary.
- [ ] A KEM with implicit rejection cannot cause plaintext release without successful CEK unwrap and content authentication.

## KDF and key wrapping

- [ ] KEM shared-secret bytes are never used directly as an AES key.
- [ ] HKDF salt and info encodings are byte-exact, versioned, and covered by test vectors.
- [ ] Recipient wrapping keys are domain-separated from every other derived key.
- [ ] Wrapping-key derivation binds protocol version, suite, container ID, recipient identity, KEM KeyId, KEM-key fingerprint, and encapsulation/digest.
- [ ] Wrapped CEKs use an authenticated encryption construction.
- [ ] Recipient wrapping AAD binds the same recipient and suite context.
- [ ] A wrapped CEK cannot be moved to another recipient, container, suite, or KEM encapsulation.
- [ ] CEKs, wrapping keys, and KEM shared secrets are best-effort zeroized after use.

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

- [ ] Shared mode has one CEK/content stream and an independent authenticated wrapper per recipient.
- [ ] Per-recipient mode uses a new CEK, nonce base, KEM encapsulation, wrapped CEK, and ciphertext stream for each output.
- [ ] A per-recipient container contains only its intended recipient entry.
- [ ] The owner is an explicit participant and receives their own per-recipient output.
- [ ] One recipient's private key cannot decrypt another recipient's file.
- [ ] Distribution manifests contain no secret material.

## CBOR and resource limits

- [ ] Deterministic CBOR rules are normative and byte-identical in TypeScript and Rust.
- [ ] Duplicate keys, indefinite-length values, invalid UTF-8, malformed byte strings, and trailing data are rejected.
- [ ] Payload, map, array, byte-string, nesting, recipient, chunk, and manifest limits are explicit.
- [ ] Decompression output limits and expansion-ratio protections are enforced.
- [ ] Parser limits are applied before large allocations.

## Legacy compatibility and migration

- [ ] V1, V2, and V3 readers remain isolated and covered by frozen artifacts.
- [ ] Legacy XOR key recovery remains read-only compatibility behavior.
- [ ] Migration requires successful legacy decrypt/authentication before V4 re-encryption.
- [ ] Original signature evidence is not misrepresented as a signature over migrated V4 bytes.
- [ ] Legacy reader behavior is unchanged by V4 handler registration.

## Interoperability and review evidence

- [ ] TypeScript and Rust share deterministic CBOR and cryptographic vectors.
- [ ] Both languages pass shared-mode and per-recipient round trips.
- [ ] Both languages reject the same malformed/tampered inputs.
- [ ] Every enabled production suite has documented review and known-answer tests.
- [ ] The final design receives an independent cryptographic review before V4 is enabled for writing.
