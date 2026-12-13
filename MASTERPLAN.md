# Majik File V2 / MJKB V4 — Master Plan

**Status:** Architecture baseline approved for implementation planning  
**Last updated:** 2026-12-13  
**Target package:** @majikah/majik-file 2.0.0  
**Target binary protocol:** MJKB V4 (format byte 0x04)  
**Scope:** TypeScript SDK, binary protocol, cryptographic handlers, recipient distribution, CLI, documentation, and Rust parity.

This is the living source of truth for the Majik File V2 upgrade. Every implementation PR must update this document when it changes architecture, protocol decisions, compatibility guarantees, milestones, dependencies, or release scope. The companion IMPLEMENTATION_CHECKLIST.md tracks task-level completion.

## 1. Product objective

Evolve Majik File from a versioned encrypted-file implementation into a protocol-based, crypto-agile file-container SDK.

The upgrade must deliver:

- A versioned protocol architecture with isolated handlers for legacy and current formats.
- CBOR as the default serialization for new MJKB V4 containers.
- Pluggable cryptographic handlers for key encapsulation, authenticated encryption, key derivation, hashing, and compression.
- Two first-class recipient modes: one ciphertext shared by all authorized recipients, or one independently encrypted file per recipient.
- A complete Commander-based CLI that delegates cryptography to the SDK.
- Safe parsing, decryption, and migration of legacy formats.
- Identical wire semantics and cross-language test vectors for TypeScript and Rust.

## 2. Non-negotiable compatibility requirements

1. Existing MJKB V1, V2, and V3 files must remain parseable and decryptable.
2. Exact legacy cryptographic behavior is retained inside version-specific readers. Legacy shortcuts are not copied into V4.
3. Parsing and inspecting a legacy container must not require a private key. Decrypting and re-encrypting it into V4 does.
4. All newly encrypted output from the 2.0.0 SDK uses V4. No automatic downgrade is permitted.
5. A legacy container can be normalized as an in-memory model, but its encrypted bytes can only be migrated after successful decryption.
6. Legacy signatures remain verifiable against the original bytes. A signature over legacy ciphertext must never be described as a signature over migrated V4 ciphertext.
7. Binary protocol version, JSON metadata schema version, algorithm identifiers, npm version, and Rust crate version are independent version axes.
8. A malformed or unauthentic V4 container must never trigger a retry with an older protocol handler.

## 3. Current implementation baseline

This table describes the repository state inspected for the foundation PR. Update it when implementation actually changes.

| Area | Current state |
|---|---|
| npm package | 1.0.0 |
| Binary write default | MJKB V4 through `MajikFile.create()`; V2/V3 are explicit compatibility writers |
| V1 | Legacy JSON container; read-only |
| V2 | Whole-buffer AES-GCM JSON container; readable and explicit compatibility writer |
| V3 | JSON payload with chunked AES-256-GCM records and authenticated manifest; readable and explicit `createV3()` compatibility writer |
| KEM | ML-KEM-768 |
| Content AEAD | V4 AES-256-GCM chunk records; legacy V1–V3 keep their original constructions |
| Group content key | V4 random CEK with independently derived/authenticated recipient wrappers; V1–V3 legacy XOR/key recovery remains read-only |
| Compression | Zstandard with existing custom codec abstraction |
| Hashing | Majik Signature MajikHash / HashHandlerRegistry is now reused; V4 baseline is SHA-256 |
| Serialization | JSON payload for V1–V3; deterministic CBOR schema 1 for V4 |
| Streaming | Existing chunked reader/writer path |
| CLI | Not implemented |
| Protocol folders | V1/V2/V3 JSON handlers plus V4 CBOR/header/stream/container implementation; public facade routes V4 to authenticated container APIs |
| Rust | Separate legacy implementation; V4 parity is required before release |

The existing group-recipient XOR key wrapping is retained only to decrypt old data. It must not be used for V4.

The current Majik Key account fingerprint is the account/X25519 identity fingerprint, not an ML-KEM public-key fingerprint. Legacy V1–V3 recipient lookup continues to use the account fingerprint. V4 adds a separate domain-separated KEM public-key fingerprint. The facade's V4 writer uses the frozen schema-1 suite; arbitrary custom CompressionCodec adapters remain on the explicit V2 compatibility path.

The root MJKB_SPEC.md is retained as a historical V1 specification and is explicitly labeled as such. It is not the complete specification for the currently implemented V3 format or the proposed V4 format.

## 4. Target architecture

### 4.1 Stable facade and protocol dispatch

MajikFile remains the stable public facade. New `MajikFile.create()` calls write deterministic-CBOR MJKB V4; `createV2()` and `createV3()` are explicit compatibility writers. Decryption validates the declared version and routes V1–V3 through their dedicated JSON handlers, while V4 goes through its deterministic-CBOR inspector and authenticated shared/per-recipient container reader. V4 decryption writes only to a transactional staging sink and publishes plaintext after final-manifest and exact-EOF verification. Parse, authentication, or decryption failure is terminal; no older handler is tried.

Planned API concepts:

- MajikFile.create(): V4 writer after the 2.0.0 release.
- MajikFile.decrypt(): inspect explicit format version and dispatch to V1, V2, V3, or V4.
- MajikFile.parse() / inspect(): structural parsing and metadata normalization without decryption.
- MajikFile.migrate(): decrypt legacy bytes and produce a new V4 container.
- MajikFile.createDistribution(): produce shared or per-recipient outputs.
- Explicit version namespaces remain available for compatibility and diagnostics.

The dispatcher must never retry an older version after a declared-version decoder or decryption failure. Unsupported versions and unsupported critical algorithms fail closed.

### 4.2 Cryptographic handler contracts

The public TypeScript contracts are recorded in [docs/CRYPTO_HANDLER_CONTRACTS.md](./docs/CRYPTO_HANDLER_CONTRACTS.md). The pre-implementation review gates are in [docs/MJKB_V4_SECURITY_REVIEW.md](./docs/MJKB_V4_SECURITY_REVIEW.md).

The architecture must not hardcode ML-KEM-768, AES-GCM, or SHA-256 into protocol orchestration.

**KEMHandler**

- Encapsulate to a recipient public key.
- Decapsulate an encapsulation using the corresponding secret key.
- Return opaque shared-secret bytes without assuming a fixed length.
- Validate public and secret key material.
- Publish a stable algorithm identifier and optional size metadata.

**EncryptionHandler**

- Authenticated encryption and decryption over bytes.
- Explicit key, nonce, and authentication-tag sizing.
- Associated-data support is mandatory.
- No plaintext is returned when authentication fails.
- Chunked/streaming operation is exposed through a separate streaming contract where supported by the primitive.

**KeyDerivationHandler**

- Derive purpose-specific keys from input keying material.
- Accept explicit salt, context/info, and output length.
- Enforce domain separation between content encryption, recipient key wrapping, and future sub-protocols.

**HashHandler**

- Reuse the Majik Signature hash-handler model where appropriate.
- Support one-shot and incremental hashing.
- Preserve algorithm identity with every digest.
- Never silently reinterpret a digest when its algorithm is unknown.

**CompressionHandler**

- Adapt the existing compression codec contract.
- Identify the codec in protocol metadata.
- Preserve bounded-memory streaming behavior and decompression limits.

**CryptoSuiteRegistry**

- Register reviewed, supported combinations of KEM, KDF, AEAD, hash, compression, and stream profile.
- A protocol selects a named suite; it does not guess an algorithm from key length or try alternatives after failure.
- Registry entries are immutable after initialization.
- Unknown critical identifiers fail closed.

A separate key-wrapping contract may be introduced if wrapping evolves independently from general file AEAD. V4 must use authenticated key wrapping, never XOR.

### 4.3 Initial V4 crypto suite

The first V4 suite is intentionally conservative:

| Component | Initial V4 choice |
|---|---|
| KEM | ML-KEM-768 |
| KDF | HKDF-SHA-256 |
| Content AEAD | AES-256-GCM |
| CEK wrapping | HKDF-derived key plus authenticated encryption |
| Hash | SHA-256 with explicit hash identifier |
| Compression | Zstandard |
| Stream profile | Versioned authenticated chunk stream |

The contracts must permit future algorithms, but this release must not advertise an algorithm until its implementation, identifiers, test vectors, and interoperability behavior are complete. Additional ML-KEM parameter sets, hybrid KEMs, ChaCha20-Poly1305, AES-GCM-SIV, and other hashes are future registry additions, not assumptions for the first suite.

## 5. MJKB V4 design

The rationale and design history are maintained in docs/MJKB_V4_PROPOSAL.md. The normative byte-level contract is docs/MJKB_V4_WIRE_SPEC.md. Handler contracts and security review gates are maintained in docs/CRYPTO_HANDLER_CONTRACTS.md and docs/MJKB_V4_SECURITY_REVIEW.md.

### 5.1 CBOR requirements

- CBOR is the default and only payload encoding for new V4 containers.
- Cryptographic material is encoded as native CBOR byte strings, not Base64 strings inside the binary payload.
- The normative schema-1 deterministic CBOR profile, exact map keys, and parser bounds are specified in docs/MJKB_V4_WIRE_SPEC.md.
- Executable TypeScript vectors and byte-identical Rust conformance remain required before V4 writing is enabled.
- Decoders enforce byte, nesting, collection, and payload limits before expensive allocation.
- Duplicate keys, malformed maps, unsupported identifiers, trailing bytes, and invalid field types are rejected.
- JSON remains a compatibility representation for legacy formats and explicitly defined external metadata; it is not the V4 binary payload.

### 5.2 Header and body

The 21-byte header is retained and fixed for V4 by docs/MJKB_V4_WIRE_SPEC.md: MJKB magic, format byte 0x04, 12-byte random nonce base, and 4-byte unsigned big-endian CBOR payload length. The payload is deterministic CBOR schema 1. The body contains framed AES-256-GCM data records and one mandatory encrypted final manifest.

The wire specification fixes integer widths and byte order, schema keys, parser bounds, chunk framing, nonce derivation, AAD transcripts, stream termination, and trailing-data rejection. Executable TypeScript vectors and Rust byte-for-byte conformance remain implementation gates.

### 5.3 Cryptographic key schedule

V4 uses a fresh random content-encryption key (CEK). A KEM shared secret is never used directly as the content AEAD key.

For each recipient:

1. Encapsulate to the selected KEM public key.
2. Compute the domain-separated SHA-256 fingerprint of the raw KEM public key and permanent KEM KeyId.
3. Derive a 32-byte wrapping key with HKDF-SHA-256 using the 16-byte container ID as salt and the exact length-prefixed transcript in docs/MJKB_V4_WIRE_SPEC.md.
4. Authenticated-encrypt the fresh 32-byte CEK using AES-256-GCM and the exact recipient AAD transcript.
5. Best-effort zeroize the KEM shared secret and wrapping key.

The content CEK is generated randomly and is never derived directly from a KEM secret. The stream nonce is derived from the 12-byte header nonce base and a monotonic 64-bit record counter. Chunk and manifest AAD are domain-separated and bound to the SHA-256 digest of the complete header and CBOR payload. The encrypted final manifest authenticates counts, sizes, and the original plaintext digest.

### 5.4 Recipient modes

**Shared mode (default)**

- One random CEK.
- One content encryption stream and one ciphertext.
- One KEM encapsulation and independently derived/authenticated CEK wrapper per recipient.
- One MJKB output containing all permitted recipient entries.
- Every authorized recipient can recover the same CEK and decrypt the same ciphertext.

**Per-recipient mode**

- One independently random CEK per recipient.
- One independent container identity and nonce base per output.
- One KEM encapsulation and authenticated CEK wrapper per recipient.
- One independently encrypted content stream and one MJKB file per recipient.
- Each output includes only its own recipient entry.
- The distribution response and optional manifest map each output to recipient identity and selected KEM key.

The owner is an explicit participant and receives an output in per-recipient mode. Ten participants including the owner produce ten files.

Per-recipient outputs must not share a CEK, nonce schedule, ciphertext, or decryptable key wrapper. Possession of one recipient's key must not grant access to another recipient's file.

### 5.5 Recipient identity model

Do not conflate the Majik Key account fingerprint with a KEM public-key fingerprint. The current Majik Key account fingerprint identifies the X25519 account key.

V4 metadata distinguishes:

- Account identity fingerprint.
- Account identity public key/address.
- Selected KEM algorithm/key identifier.
- Fingerprint of the actual selected KEM public key.
- KEM encapsulation and wrapped CEK.

Fingerprint derivation must be domain-separated and include the algorithm identifier and raw key bytes. A per-recipient container must not reveal the rest of the distribution's recipient list.

### 5.6 Current TypeScript stream implementation boundary

Merged PR #11 established authenticated V4 record encryption/decryption and transactional staging for uncompressed streams. PR #12 adds the compressed profile using the installed Zstandard WASM streaming API. Compression is performed incrementally before AEAD chunking; the original plaintext is still hashed, and the manifest records original size/digest separately from the exact compressed transformed-stream length. Compressed empty files produce a non-empty Zstandard frame and therefore an authenticated data record before the mandatory manifest.

The V4 frame tracker accepts exactly one standard Zstandard frame. It rejects dictionary-coded and skippable frames, non-zero reserved/unused descriptor bits, second frames, trailing bytes, incomplete frames, and advertised windows above the configured ceiling. The default accepted window is 128 MiB and callers may set a lower `maxZstdWindowBytes`. Compression uses a frame checksum and decompression verifies it when present. Compressed input is fed to the decoder in 16 KiB slices; decoded output is checked incrementally against the exact public original-size bound and optional `maxBytes` and integer `maxExpansionRatio` limits before being staged. `maxTransformedBytes` limits authenticated compressed bytes on both writer and reader.

PR #13 adds the TypeScript shared-mode recipient key layer in `src/protocol/v4/recipient-key-handler.ts`. It generates one fresh 32-byte CEK and 16-byte container ID, requires the owner as an explicit participant, validates account identity strings and KEM public-key sizes, rejects duplicate account and KEM fingerprints, sorts recipients by raw UTF-8 account-fingerprint bytes, and creates an independent ML-KEM encapsulation, HKDF-SHA-256 wrapping key, 12-byte random nonce, and AES-256-GCM CEK wrapper for each participant. The frozen V4 transcript helpers are used without changing their wire bytes; the wrapping-key helper now accepts the suite-selected KDF handler instead of hardcoding HKDF internally.

The corresponding unwrapping path selects by the existing account fingerprint, verifies the exact account public identity string, recomputes and compares the local KEM public-key fingerprint before decapsulation, then authenticates the CEK wrapper. Identity, decapsulation, and wrapper failures collapse to one decryption error. KEM shared secrets and derived wrapping keys are best-effort wiped in `finally`; returned CEK ownership is explicit through a `destroy()` method.

PR #14 adds the explicit low-level shared-container APIs `MJKBV4.encryptMjkbV4SharedContainer()` and `MJKBV4.decryptMjkbV4SharedContainer()` in `src/protocol/v4/container.ts`. The writer generates the separate 12-byte stream nonce base, creates deterministic-CBOR schema-1 metadata containing the shared recipient wrappers, and passes the same prepared CEK into the existing authenticated streaming writer. Compression remains an explicit option and uses the bounded single-frame Zstandard profile.

The reader buffers only the protocol-bounded 21-byte header and CBOR payload before recipient selection, verifies shared mode, unwraps the CEK for the supplied local identity, and replays the exact buffered bytes plus remaining source into the existing authenticated stream reader. The recovered CEK is best-effort wiped after use. Recipient lookup/unwrap failures abort the transactional staging sink; after the stream reader takes ownership, it handles abort on stream, manifest, digest, decompression, size, and EOF failures.

The APIs support byte arrays, ArrayBuffers, ReadableStreams, and AsyncIterables for sources, plus a WritableStream destination and transactional staging sink. The shared V4 writer is integrated into `MajikFile.create()` as the default. The low-level `MJKBV4` namespace remains available for streaming destinations and specialized workflows; high-level creation currently collects its final binary because the existing `MajikFile` instance contract owns the binary in memory. Rust byte-for-byte interoperability, historical V1–V3 fixtures, per-recipient isolation review, and independent cryptographic review remain release gates.

PR #15 adds MJKBV4.encryptMjkbV4PerRecipientDistribution() and MJKBV4.decryptMjkbV4PerRecipientContainer(). The distribution request explicitly includes the owner and optional additional recipients; each output contains exactly one recipient entry and has independently generated CEK, container ID, ML-KEM encapsulation, authenticated CEK wrapper, wrapping nonce, stream nonce base, record stream, and encrypted manifest. No recipient list or private key material is copied into another participant's output.

The writer accepts source and destination factories rather than a single one-shot stream or an in-memory collection of ciphertexts. Each participant is streamed independently; the source factory must return the same plaintext bytes, and the implementation compares each completed output's authenticated plaintext SHA-256 digest to the first output before returning success. Reused one-shot sources and reused destination streams are rejected. Concurrency defaults to one and is capped at four. Cancellation aborts active stream writers; a required cleanup callback rolls back already-completed outputs when a later participant fails. Durable-storage adapters must implement that callback to delete committed artifacts.

The typed result preserves owner-first output-to-recipient mapping. A separate on-disk distribution-manifest artifact is not produced. The source is reopened and processed for each output, including compression; this deliberately avoids whole-file buffering and a shared plaintext spool. A future spool/tee optimization must preserve the same digest and failure semantics. Per-recipient distribution remains an explicit low-level V4 namespace workflow; the ordinary `MajikFile.create()` path creates one shared-mode V4 container.

## 6. Legacy reading and migration

Legacy format handlers are read/decrypt handlers, not V4 writer shortcuts.

| Version | Current role | Required 2.0.0 SDK behavior |
|---|---|---|
| V1 | Legacy JSON | Parse and decrypt |
| V2 | Whole-buffer JSON | Parse and decrypt |
| V3 | Chunked JSON | Parse and decrypt |
| V4 | CBOR | Parse, encrypt, decrypt, and export |

### 6.1 Version-neutral, read-only inspection

PR #16 introduces `inspectMjkbWithProtocol()` and `MajikFile.inspect()` for metadata inspection without a private key. The normalised result covers MJKB V1–V4 and reports the wire version, JSON/CBOR payload encoding, distribution mode, public file metadata, visible recipient identity metadata, compression information, suite/container identifiers where present, and encrypted-body byte length.

Legacy V1–V3 single-recipient payloads do not expose an account fingerprint, and V1 compression cannot be determined from the payload alone because historical decompression policy depends on context/MIME rules. Legacy original plaintext size is not present in those payloads. These values remain `null` rather than being inferred.

V4 inspection validates the fixed header and deterministic-CBOR schema-1 payload and requires a non-empty encrypted body. It does not authenticate record ciphertexts or the final encrypted manifest, decrypt, decompress, or verify an optional MJKS signature. `cryptographicIntegrity` is explicitly `not-verified`; `signatureAttached` means a structurally sized MJKS trailer is present, not that the signature is valid.

Inspection is a read-only metadata operation. It does not create an in-memory plaintext model, migrate bytes, or enable V4 writing through the stable facade.
### 6.2 Cumulative predecessor compatibility and automatic V4 migration

PR #17 adds a runtime-generated compatibility matrix for V1, V2, V3, and V4. The intended reader contract is cumulative: V1 reads V1; V2 reads V1/V2; V3 reads V1/V2/V3; and V4 reads V1/V2/V3/V4. The suite builds predecessor containers with the repository's V1 legacy builder and V2/V3/V4 writers, then exercises the actual inspection, structural-validation, parse, and decrypt paths. These generated vectors are not provenance-backed historical artifacts and do not replace the frozen compatibility corpus.

The current V4 reader retains V1–V3 decryption support. Legacy V1–V3 are read through their existing version-specific handlers and `MajikFile.decrypt()`; V4 is inspected with `MajikFile.inspect()` and authenticated through the V4 container reader, now also used by `MajikFile.decrypt()`. New `MajikFile.create()` output is V4 by default.

PR #17 also adds `MajikFile.migrateToV4()`, a single automatic predecessor migration path for V1, V2, and V3. It detects the source version, uses the exact version-specific authenticated decryptor, then writes one canonical V4 shared container directly—there is no intermediate V3 output. Source decrypting identity and new owner/recipient policy are independent. Provenance records hashes of the exact source artifact, source MJKB body, plaintext, and new V4 container; an old MJKS trailer is retained as source-only, unverified evidence. V4 inputs are already current and are rejected by this migration operation rather than needlessly re-encrypted. Migration never overwrites the original artifact.

### 6.3 Adaptive migration and version-specific streaming paths

PR #18 adds `MajikFile.migrateToV4Adaptive()` for replayable Blob sources and a transactional destination sink. Its default 32 MiB source-size threshold routes larger V3 files through the authenticated V3 chunk reader directly into the V4 chunk writer. The V3 final-manifest size is provisional V4 metadata until the V3 reader authenticates the manifest; source/target plaintext digests and actual size must agree before commit.

PR #19 adds a V1/V2 streaming compatibility path without changing their original wire format. V1/V2 are single-message AES-256-GCM ciphertexts with one 16-byte tag at the end, so the implementation does not split them into independent GCM messages. The Rust/WASM decryptor retains the tag and partial ciphertext block, streams full AES-CTR/GHASH blocks, and uses constant-time tag comparison at finalization. Its update output is provisional plaintext until the whole-message tag verifies.

V1/V2 migration uses two complete passes over a replayable Blob. The first authenticates/decompresses without retaining plaintext and computes its exact byte count and digest for V4 metadata. The second streams plaintext into the V4 writer, reauthenticates the legacy tag and Zstandard frame, and compares its size/digest with pass one and V4's content digest. All V4 bytes remain in an unpublished transactional sink; any failure aborts it. The stream path supports uncompressed content and the built-in Zstandard codec, with a maximum 128 MiB frame window, caller-configurable lower window/byte limits, and one-frame validation.

PR #20 replaces the original hand-written GHASH multiplication with RustCrypto GHASH 0.6.0 and its optimized constant-time POLYVAL backends. Its `zeroize` feature propagates to the underlying POLYVAL state. The one-shot differential oracle stays on AES-GCM 0.10.3, while the streaming implementation uses AES 0.8.4 plus GHASH 0.6.0. Tests add a fixed AES-256-GCM known-answer vector, 160 deterministic randomized differential messages with randomized chunk boundaries, and a libFuzzer target for arbitrary payloads/chunk schedules and ciphertext/tag corruption. The scheduled and PR-triggered fuzz workflow completed its configured 60-second run successfully on PR #20's exact final head `afd8d7ccc4e57c649a3a8ce1f69994fb2da5d973`; Node 22/24 CI, CodeQL, and Socket checks also passed. PR #20 was merged as `5bf9f946f678d9f589f044b1337c1a5fc38e4de1`.

**Legacy metadata trust boundary:** V1/V2 encrypt their body without GCM AAD. Their outer JSON fields (including filename, MIME type, compression flags/algorithm, and recipient metadata) are not authenticated by the GCM tag. These fields are not merely descriptive: V1 uses the untrusted MIME type to infer whether to decompress, while V2 uses the untrusted `z` flag and optional `ca` algorithm to select decompression behavior. Changing those fields can change or prevent plaintext reconstruction while the encrypted body/tag remains valid. Migration provenance exposes `sourceMetadataIntegrity: "not-bound-to-source-aead"` for V1/V2 and `"bound-to-source-aead"` for V3, whose payload hash is included in authenticated record/manifest AAD. This is an explicit trust classification, not signature verification and not a recovery of the original metadata.

For smaller sources, the existing in-memory migration is attempted first. Only explicit, known allocation failures trigger a retry through the matching version-specific stream path. A replayable Blob provides a fresh source for the retry. Fatal heap/process OOM is not reliably catchable and must not be the primary routing mechanism. The 32 MiB source threshold remains a routing heuristic, not a strict peak-memory ceiling or a substitute for output limits.

The Rust/WASM stream wrapper remains security-sensitive integration code and has not received independent cryptographic review. RustCrypto GHASH reduces handwritten cryptographic code but does not audit the custom AES-CTR/GHASH sequencing, GCM buffering/tag lifecycle, or the surrounding migration pipeline. The reviewer handoff and required questions are tracked in [the Legacy V1/V2 AES-GCM Streaming Migration Review Guide](./docs/LEGACY_STREAMING_GCM_REVIEW_GUIDE.md). Historical V1/V2 binaries are still unavailable; runtime-generated protocol vectors and primitive-level KATs are not frozen historical fixtures. Independent review and provenance-backed historical artifacts remain release gates.


### PR #21 — strict legacy V1/V2 payload boundaries

PR #21 applies the existing 1 MiB JSON ceiling in the shared parser before decoding, uses fatal UTF-8, requires exactly one recipient representation, validates canonical fixed-size KEM/key-wrap values, rejects duplicate group identities, and bounds legacy metadata. Direct AES-key resolution repeats the critical key-material checks. The legacy read maximum is kept separate from the current new-file policy: the historical V1 specification permits 100 additional recipients, so V1/V2 readers and inspection accept up to 101 group entries including the owner. This does not raise the current creation limit.


### PR #22 — V4 default writer, authenticated facade reader, and record reconstruction

The TypeScript facade now writes V4 from `MajikFile.create()`; V2 and V3 remain available only through `createV2()` and `createV3()`. The version constants now distinguish the latest `MJKB_VERSION = 4` from `MJKB_LEGACY_SUPPORTED_VERSIONS = [1, 2, 3]`, so legacy JSON decoding cannot accidentally treat V4 CBOR as JSON.

`MajikFile.decrypt()` routes V4 shared and per-recipient containers through the authenticated V4 stream reader and an unpublished in-memory staging sink. The sink commits only after record authentication, final-manifest authentication, content digest, size, and exact-EOF checks. V1–V3 continue to use their exact predecessor readers; no fallback or protocol reinterpretation is added.

For record/binary reconstruction, `MajikFile.fromJSONAndMigrateToV4(json, source, options)` authenticates and migrates legacy V1/V2/V3 binaries into a new V4-backed instance and returns provenance. `fromJSONWithBlob(json, blob, options)` offers the same upgrade for Blob callers. A source already at V4 is authenticated with its local identity before being returned with null migration provenance. The synchronous, keyless `fromJSON()` remains a metadata restore: without a source decryption identity and a new target identity/recipient policy, encrypted predecessor bytes cannot be re-encrypted and are preserved as-is.

The public facade's binary-returning `create()` API still materializes the final encrypted container in memory; direct stream/storage use remains available through the explicit V4 namespace. Custom compression adapters are not part of the frozen V4 suite and continue to require the explicit V2 compatibility path. This PR does not claim Rust wire parity, historical fixtures, or independent cryptographic review.

Migration flow:

1. Detect the exact declared MJKB version.
2. Decode only that version's structure.
3. Decrypt with the version-specific algorithm and key-recovery rules.
4. Validate legacy authentication/integrity conditions.
5. Normalize safe metadata into the current model.
6. Re-encrypt recovered plaintext with the current V4 suite and selected recipient mode.
7. Preserve source-format metadata and original content hash as provenance.
8. Preserve legacy signature evidence as evidence about legacy bytes; optionally create a new signature over V4 when a signing key is available.

Parse-only operations cannot produce a new encrypted file. Migration must not be silently attempted when the required private key is unavailable.

## 7. Public API direction

Preserve existing V1 SDK call sites through the transition, but introduce clear V4 concepts.

- MajikFile.create(options): V4 shared output by default in the 2.0.0 release.
- MajikFile.createDistribution({ ..., mode: "shared" | "per-recipient" }): typed distribution result.
- MajikFile.migrate({ source, identity, recipients?, mode? }): legacy decrypt-and-re-encrypt.
- MajikFile.inspect(source): version, suite, recipient, and size inspection without decryption.
- Version-specific namespaces for explicit legacy access.

The existing single-file create() return type must not be changed casually. Distribution uses a separate typed result so existing consumers do not unexpectedly receive arrays.

Signature integration is tracked separately from file encryption. The dependency foundation PR uses the explicit Majik Signature V1 handler to preserve the current synchronous Majik File signature API and V1 persisted records. V2 signature attachment/verification requires a deliberate follow-up adapter and explicit async API design.

## 8. CLI plan

Use Commander and follow the majik-key / majik-signature CLI architecture. The CLI is a thin I/O layer over the public SDK.

Executable: mjfile

| Command | Purpose |
|---|---|
| encrypt | Encrypt input using shared or per-recipient mode |
| decrypt | Decrypt V1–V4 using a selected Majik Key |
| inspect | Display format, suite, metadata, and recipients |
| validate | Validate structure and authenticated container completion |
| migrate | Decrypt a legacy file and export V4 |
| algorithms | List registered KEM, AEAD, KDF, hash, compression, and suite IDs |

Requirements:

- Separate CLI core operations from Commander command registration.
- Support human-readable output and machine-readable JSON.
- Never put passphrases in command-line arguments.
- Support hidden prompts and safe stdin/environment workflows.
- Keep binary output separate from diagnostics.
- Prevent path traversal, unsafe names, and accidental overwrites.
- Return documented exit codes.
- Test CLI independently from crypto handlers.
- Do not implement cryptographic algorithms in the CLI.

## 9. Proposed source organization

The target layout is protocol-first. Exact filenames may change as implementation contracts mature, but protocol ownership and separation must remain.

~~~text
src/
├── core/
│   ├── cbor/
│   ├── crypto/
│   │   ├── kem/
│   │   ├── encryption/
│   │   ├── kdf/
│   │   ├── hash/
│   │   └── suites/
│   ├── compressor/
│   ├── streaming/
│   ├── security/
│   ├── types.ts
│   └── validator.ts
├── protocol/
│   ├── protocol-handler.ts
│   ├── protocol-dispatcher.ts
│   ├── v1/
│   ├── v2/
│   ├── v3/
│   └── v4/
├── distribution/
├── cli-core/
├── cli.ts
├── majik-file.ts
└── index.ts
~~~

Legacy modules are moved only when their ownership is clear and their fixture coverage exists. Refactoring must not change V1–V3 semantics.

## 10. Test and security gates

No protocol milestone is complete without:

- Frozen binary fixtures for V1, V2, and V3 from real historical files.
- Positive and negative legacy decryption tests.
- V4 deterministic CBOR vectors shared between TypeScript and Rust.
- KEM known-answer tests and malformed key/encapsulation tests.
- HKDF vectors, output-length checks, and domain-separation tests.
- AEAD known-answer tests, invalid tag tests, and AAD tamper tests.
- Nonce uniqueness and counter-overflow tests.
- Chunk ordering, truncation, duplication, manifest tamper, and trailing-data tests.
- Recipient isolation and incorrect-key tests for both modes.
- Per-recipient output cardinality and recipient mapping tests.
- Migration round-trip tests for every legacy version.
- Resource limits for container size, chunk count, recipient count, compression ratio, and CBOR depth.
- Cancellation, interrupted writer, partial output cleanup, and bounded-memory tests.
- Typecheck, unit tests, build, CLI tests, and cross-language compatibility CI.

Cryptographic handler registration is not proof of security by itself. Every suite and key schedule requires review before it is enabled for writing.

## 11. TypeScript / Rust parity

The MJKB protocol is language-neutral. TypeScript is the reference implementation for the proposed format, but Rust is a release gate, not a later compatibility enhancement.

1. Freeze V1–V3 behavior and fixtures.
2. Approve V4 specification and identifiers.
3. Implement TypeScript V4 encoding, decoding, encryption, and decryption.
4. Generate deterministic test vectors and fixture binaries.
5. Implement the same protocol in Rust.
6. Run both implementations against the same fixtures and vectors.
7. Confirm identical recipient behavior, chunk semantics, CBOR encoding, and failure conditions.
8. Release matching 2.0.0 package/crate lines only after parity gates pass.

## 12. Milestones

| Phase | Deliverable | Status |
|---|---|---|
| 0 | Architecture plan, living checklist, dependency baseline, CI runtime alignment | Complete — PR #3 merged; Node 22/24 CI and security checks passed |
| 1 | Freeze V1–V3 fixtures; approve handler interfaces and V4 identifiers | In progress — handler contracts and runtime compatibility tests added; historical fixtures still outstanding |
| 2 | Extract versioned protocol handlers without changing legacy behavior | Complete — PR #5 merged; V1/V2/V3 dispatch and regression tests pass; provenance-backed historical fixtures remain outstanding as a Phase 1 compatibility gate |
| 3 | Implement KEM, Encryption, KDF, Hash, Compression, and suite registries | Complete — PR #6 merged at ab908e93; runtime adapters, immutable registries, and provisional suite validation are in main |
| 4 | Freeze MJKB V4 wire format, then implement deterministic CBOR and shared protocol | TypeScript implementation integrated into `MajikFile.create()` and authenticated V1–V4 decrypt facade (PR #22). Rust parity, cross-language fixtures, historical fixtures, and independent cryptographic review remain release gates |
| 5 | Implement independent per-recipient encryption and distribution manifests | In progress — PR #15 adds TypeScript one-recipient containers, owner-inclusive typed distribution, bounded concurrent streaming, source-digest consistency checks, isolated-decryption tests, cancellation, and rollback hooks. A standalone on-disk distribution manifest and spool/tee optimization remain deferred |
| 6 | Add migration APIs and versioned package exports | In progress — PRs #16–#19 add inspection and authenticated/adaptive predecessor migration. PR #20 hardens legacy GCM with RustCrypto GHASH, differential/KAT tests, fuzzing, and explicit metadata-integrity provenance. Historical fixtures, independent crypto review, package subpath exports, and facade write selection remain open |
| 7 | Add Commander CLI and CLI-core operations | Planned |
| 8 | Complete Rust V4 parity and shared vectors | Planned |
| 9 | Security review, large-file/performance hardening, documentation, release rehearsal | Planned |
| 10 | Publish TypeScript and Rust 2.0.0 | Planned |

## 13. Dependency and release policy

- Every PR that changes dependencies must check the latest stable, compatible release at the time of the PR.
- Update package.json and package-lock.json in the same PR.
- Do not install prereleases unless a milestone explicitly approves them.
- Review breaking changes in crypto primitives and transitive packages; latest does not override compatibility or security review.
- Record exceptions and why an older version remains.
- Do not bump the Majik File package version merely for dependency updates on the planning branch.
- The foundation PR aligns Majik Key, Majik Signature, Noble PQ, StableLib SHA-256, and Node types with current Majik ecosystem manifests. TypeScript and Vitest were already at the inspected current stable versions.
- The structured-zstd package remains at the existing 0.4.4 line pending a clean registry and API compatibility confirmation. Do not downgrade it based only on conflicting registry metadata.
- Commander and CBOR dependencies are added with the CLI/CBOR implementation phase, not preemptively in the planning-only foundation.

## 14. Per-PR maintenance rule

Every PR must do the following when applicable:

1. Update IMPLEMENTATION_CHECKLIST.md with completed work and remaining tasks.
2. Update this master plan if architecture, phase, version, algorithm, compatibility, or release decisions change.
3. Update the relevant protocol specification before or with implementation changes.
4. Add or update tests and fixtures that prove the change.
5. Record dependency changes and exceptions.
6. State explicitly when a feature is planned but not implemented.

Do not mark a task complete because code was drafted. It is complete only when tests, docs, and required cross-language gates pass.

## 15. Decision log

| Date | Decision | Rationale |
|---|---|---|
| 2026-12-13 | MJKB V4 is the target binary protocol for Majik File 2.0.0 | Separates the next container generation from current V3 |
| 2026-12-13 | KEMHandler and EncryptionHandler are core contracts | Enables algorithm agility without rewriting protocol orchestration |
| 2026-12-13 | Add KeyDerivationHandler and a crypto-suite registry | Avoids direct KEM-secret use and enforces reviewed combinations |
| 2026-12-13 | Shared and per-recipient encryption are separate modes | Preserves group sharing and adds independent recipient artifacts |
| 2026-12-13 | V1–V3 readers remain first-class compatibility code | Existing encrypted data must remain decryptable |
| 2026-12-13 | CBOR V4 is deterministic and uses native byte strings | Enables stable TypeScript/Rust wire compatibility |
| 2026-12-13 | Majik File keeps Signature V1 behavior during dependency foundation | Avoids silently changing synchronous verification semantics |
| 2026-12-13 | KEMHandler uses Majik Key KeyId; AEAD and KDF use separate namespaces | Keeps key identity/lifecycle aligned with Majik Key without conflating primitive roles |
| 2026-12-13 | Account fingerprints and KEM public-key fingerprints are distinct | The current Majik Key fingerprint is the account/X25519 identity fingerprint; V4 must bind the selected KEM key separately |
| 2026-12-13 | V1/V2/V3 protocol dispatch is explicit and terminal | A container's declared version selects one handler; parse or authentication failure must never trigger fallback to another version |
| 2026-12-13 | Crypto handler registries validate Majik Key maturity and purpose metadata | Known KeyIds are not automatically usable; production KEM registration is limited to implemented, stable KEM-purpose entries unless experimental use is explicitly enabled |
| 2026-12-13 | Phase 3 suite registration is metadata-only until Phase 4 freezes stream and transcript bytes | PR #6 merged at ab908e93; no V4 writer or decryptor is enabled by the registry work |
| 2026-12-13 | V4 retains the 21-byte MJKB header and uses deterministic CBOR payload schema 1 | Fixes the binary envelope while preserving explicit version dispatch |
| 2026-12-13 | V4 uses a random 32-byte CEK and HKDF only for recipient CEK wrapping | Supports one shared ciphertext with independent authenticated recipient wrappers |
| 2026-12-13 | V4 uses a 1 MiB AES-GCM record stream and encrypted final manifest | Defines bounded-memory framing, per-record nonce uniqueness, and authenticated completion |
| 2026-12-13 | V4 metadata, HKDF, wrapper AAD, chunk AAD, and manifest AAD use exact domain-separated byte transcripts | Removes JSON and host-endian ambiguity and enables TypeScript/Rust vectors |
| 2026-12-13 | V4 public metadata carries name, MIME type, and size; content digest stays in the encrypted manifest | Enables inspection without exposing a plaintext content hash |
| 2026-12-13 | V4 schema 1 rejects unknown map fields | Keeps the initial wire parser unambiguous and fail-closed |
| 2026-12-13 | V4 header and record framing are implemented independently of stream cryptography | Allows byte-level validation and TypeScript/Rust conformance work without enabling a writer or exposing unauthenticated plaintext |
| 2026-12-13 | The TypeScript V4 stream engine first supports the uncompressed profile and requires a transactional staging sink for decryption | Keeps authenticated record/manifest handling independent from compression and recipient orchestration; no public V4 writer is enabled until Zstandard, recipient wrapping, Rust parity, and review gates are complete |

New decisions must be added here rather than silently changing earlier commitments.


| 2026-12-13 | V4 Zstandard is a single streaming frame with a bounded advertised window and exact output-size verification | Prevents dictionary, skippable, concatenated, trailing, truncated, and oversized-window frames while preserving the manifest digest over original plaintext |

| 2026-12-13 | PR #13 implements shared-mode recipient key orchestration with one random CEK and independently authenticated recipient wrappers | Full V4 container integration, public writer enablement, Rust parity, and independent review remain release gates |

| 2026-12-13 | PR #14 composes shared recipient wrappers, deterministic-CBOR metadata, the V4 header, and authenticated streaming into explicit low-level container APIs | This foundation is now integrated into the public V4-default facade by PR #22; Rust parity and independent review remain open |


| 2026-12-13 | PR #15 implements TypeScript per-recipient V4 distribution as independent one-recipient containers | Each output receives its own CEK, container ID, KEM encapsulation, authenticated wrapper, nonce base, and encrypted stream; the API uses fresh source/destination factories, verifies common plaintext digests, caps concurrency at four, and requires rollback handling for completed outputs. A separate distribution-manifest file and source-spooling optimization remain deferred |

| 2026-12-13 | PR #16 adds read-only, version-neutral MJKB V1–V4 inspection | Public inspection returns normalized format/file/recipient/compression metadata without requiring keys; legacy unknowns remain null and signature/ciphertext authenticity is not implied. Migration and default-writer changes remain separate work |
