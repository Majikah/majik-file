# Majik File

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)


[![Static Badge](https://img.shields.io/badge/IANA-vnd.majikah.bundle-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.bundle) 

**Platform-agnostic post-quantum file encryption.** Produces self-contained `.mjkb` binary files — sealed with **ML-KEM-768 + chunked AES-256-GCM**, optionally streaming Zstandard-compressed, readable without any network access.

> **Note on Architecture:** This library provides the core, decoupled `MajikFile` base class. It knows nothing about chat, threads, or storage backends. For Majikah messaging-specific implementations — including R2 keys, automatic WebP image conversions, and chat context routing — use `MajikMessageFile` (which subclasses `MajikFile`).

> **Protocol roadmap:** The current writer is MJKB V3. The planned V4 architecture, legacy guarantees, per-recipient distribution design, and milestone status are tracked in [MASTERPLAN.md](./MASTERPLAN.md) and [IMPLEMENTATION_CHECKLIST.md](./IMPLEMENTATION_CHECKLIST.md). The V4 document is a design proposal, not an implemented format. Handler contracts and cryptographic review gates are documented in [CRYPTO_HANDLER_CONTRACTS.md](./docs/CRYPTO_HANDLER_CONTRACTS.md) and [MJKB_V4_SECURITY_REVIEW.md](./docs/MJKB_V4_SECURITY_REVIEW.md). 

![npm](https://img.shields.io/npm/v/@majikah/majik-file) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-file) ![npm bundle size](https://img.shields.io/bundlephobia/min/%40majikah%2Fmajik-file) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

---

## Contents
- [Majik File](#majik-file)
  - [Contents](#contents)
  - [How it works](#how-it-works)
  - [The .mjkb binary format](#the-mjkb-binary-format)
    - [Common header](#common-header)
    - [V3 payload](#v3-payload)
    - [Legacy formats](#legacy-formats)
  - [Streaming API](#streaming-api)
  - [Extensibility \& Subclassing](#extensibility--subclassing)
  - [Installation](#installation)
  - [Quick start](#quick-start)
    - [1. Encrypt a file (single recipient)](#1-encrypt-a-file-single-recipient)
    - [2. Encrypt for a Group](#2-encrypt-for-a-group)
    - [3. Decrypt a file](#3-decrypt-a-file)
    - [4. Signatures \& Offline Verification](#4-signatures--offline-verification)
  - [API reference](#api-reference)
    - [`MajikFile.create(options)`](#majikfilecreateoptions)
    - [`MajikFile.decryptWithMetadata(source, identity)`](#majikfiledecryptwithmetadatasource-identity)
  - [Type reference](#type-reference)
    - [`MajikFileJSON`](#majikfilejson)
  - [Storage model](#storage-model)
  - [Related Projects](#related-projects)
    - [Majik Message](#majik-message)
    - [Majik Key](#majik-key)
    - [Majik Envelope](#majik-envelope)
  - [License](#license)
  - [Author](#author)
  - [About the Developer](#about-the-developer)
  - [Contact](#contact)

---

## How it works

```mermaid
flowchart TD
    A[Raw Bytes]

    A --> B["SHA-256 Hash<br/>(Pre-compression for stable deduplication)"]

    B --> C["Extensibility Hook<br/>_preProcess(raw)<br/><br/>Default: No-op<br/>Example: WebP conversion"]

    C --> D{"Already Compressed?"}

    D -- No --> E["Zstd Compression<br/>Adaptive Level"]
    D -- Yes --> F["Skip Compression"]

    E --> G{"Recipients"}
    F --> G

    G -- "Single Recipient" --> H["ML-KEM-768 Encapsulate<br/>Owner Public Key"]

    H --> I["Shared Secret (32 bytes)<br/>Used directly as AES-256-GCM key"]

    I --> J["AES-256-GCM Encrypt<br/>12-byte Random IV<br/>16-byte Authentication Tag"]

    G -- "Group (2+ Recipients)" --> K["Generate Random<br/>32-byte AES Key"]

    K --> L["Encrypt File Once<br/>Using AES-256-GCM"]

    L --> M["For Each Recipient<br/>ML-KEM-768 Encapsulate<br/>Recipient Public Key"]

    M --> N["Encrypted AES Key<br/>AES Key XOR Shared Secret"]

    N --> O["Store Encrypted AES Keys"]

    O --> P[".mjkb Binary"]

    J --> P
```

The encrypted binary is completely self-contained.

---

## The .mjkb binary format

New files are written as **MJKB v3**. V3 uses the same ML-KEM-768 recipient
encapsulation as v2, but encrypts the compressed or raw stream as independently
authenticated AES-256-GCM chunks. V1 and v2 remain supported for decryption.

### Common header

```
┌──────────────────────────────────────────────────────────┐
│  4 bytes  │ Magic: ASCII "MJKB"                           │
│  1 byte   │ Version: 0x03                                 │
│ 12 bytes  │ Random nonce base                             │
│  4 bytes  │ Payload JSON length (big-endian uint32)       │
│  N bytes  │ UTF-8 payload JSON                            │
│  ...      │ Chunk records, then authenticated manifest   │
└──────────────────────────────────────────────────────────┘
```

### V3 payload

Single-recipient payloads carry `mlKemCipherText`; group payloads carry a
`keys` array with one ML-KEM encapsulation and wrapped AES key per recipient.
Both payload variants then carry `n`, `m`, `z`, `chunkSize`, and
`streamSuite`. The current stream suite is
`AES-256-GCM-CHUNKED-1`. The standard Zstandard codec is implicit, so `ca`
is omitted.

Each record is a big-endian uint32 ciphertext length followed by the AES-GCM
ciphertext and 16-byte tag. The nonce counter is derived from the 12-byte base
nonce and the zero-based chunk index. Associated data binds the payload hash,
chunk index, and plaintext chunk length.

The final record uses a zero length sentinel, followed by a 56-byte manifest
(chunk count, compressed byte count, original byte count, and SHA-256 of the
original stream) and an authentication-only AES-GCM tag. The manifest is
mandatory; incomplete, reordered, altered, or trailing data is rejected.

### Legacy formats

- **V1** remains read-only. It used the legacy `c` field and inferred
  decompression from context and MIME metadata.
- **V2** remains readable and can still be written explicitly through
  `MajikFile.createV2()`. Its body is one whole-buffer AES-GCM ciphertext.

- **V3** is the stable TypeScript writer today. It uses chunked AES-GCM records
  and an authenticated final manifest.
- **V4** has an explicit deterministic-CBOR shared/per-recipient container
  reader and writer. V4 writing is not yet the default for `MajikFile.create()`.

### Cumulative predecessor compatibility

Every successor generation keeps the readers for all predecessor formats:
V2 reads V1/V2, V3 reads V1/V2/V3, and V4 reads V1/V2/V3/V4. The repository's
runtime compatibility matrix generates V1/V2/V3/V4 mock containers from the
existing version-specific builders and writers, then checks inspection,
structural validation, and authenticated decryption. These are generated
protocol vectors, not frozen historical files from released applications.

Use `MajikFile.inspect()` to inspect metadata across V1–V4 without a private
key. `MajikFile.decrypt()` currently decrypts V1–V3. V4 authenticated content
decryption remains explicit through the `MJKBV4` container APIs and writes
to a transactional staging sink.

### Automatic migration to V4

`MajikFile.migrateToV4(source, options)` detects a V1, V2, or V3 source
and migrates it directly into the canonical V4 shared-container format. It
authenticates/decrypts with the source version's reader before writing any V4
output. The source decrypting identity and new V4 owner/recipient set are
separate, so an authorized old recipient can migrate the file into a new
recipient policy.

The returned binary is V4 CBOR and the provenance includes SHA-256 hashes of
the exact source artifact, source MJKB body, recovered plaintext, and new V4
container. V4's compression defaults to the existing MIME-based policy and
can be overridden.

When a predecessor has an MJKS trailer, the migration result retains the
exact signature JSON bytes and parsed record when possible. That evidence is
explicitly marked `not-verified` and `source-container-only`; it is never
attached to or represented as a signature over the new V4 ciphertext. V4
inputs are already current and are rejected by the migration operation rather
than needlessly re-encrypted. Migration never overwrites the input artifact.

### Adaptive streaming migration

For replayable `Blob` sources and file/object storage adapters, use
`MajikFile.migrateToV4Adaptive(source, destination, options)`. The destination
must stage bytes without publishing them from `write()`; its `commit()` is
called only after the source AEAD authentication, decompression checks, V4
manifest completion, and source/target plaintext digest equality succeed.
`abort()` discards partial output on any failure.

The default `maxInMemoryBytes` threshold is 32 MiB. Larger V3 files stream
from the authenticated V3 chunk reader directly into the V4 writer. Larger
V1/V2 files use a two-pass streaming compatibility reader: pass one verifies
the original single-message AES-GCM tag, validates/decompresses the legacy
payload, and computes its exact plaintext size and SHA-256 without retaining
the file; pass two repeats decryption and streams provisional plaintext only
into the V4 encryptor. The second pass must authenticate and match the first
pass's size and digest before the destination can commit.

The V1/V2 AES-GCM implementation is a small Rust/WASM module built around
RustCrypto's AES block cipher and GHASH implementation. It retains the final
16-byte tag, compares tags in constant time, zeroizes copied WASM key/nonce
inputs during construction, and zeroizes the AES/GHASH state on drop. GHASH
uses RustCrypto's optimized constant-time backends rather than a handwritten
field-multiplication loop. Chunks emitted before tag
verification are **provisional plaintext**, not authenticated output. They
must remain inside the migration pipeline; the destination is unpublished and
is aborted if the tag, decompressor, digest, or V4 writer fails. V1/V2
streaming supports the built-in Zstandard codec and uncompressed payloads.
The Zstandard frame window is bounded (128 MiB maximum, with a lower
`maxZstdWindowBytes` override), and plaintext/transformed byte limits apply.

**Legacy metadata trust boundary:** V1/V2 AES-GCM was written without
additional authenticated data (AAD). The GCM tag authenticates the encrypted
body, not the clear JSON payload. Fields such as filename, MIME type,
compression flags/algorithm, and recipient metadata must therefore be treated
as untrusted source metadata, even when ciphertext decryption succeeds.
Migration provenance reports
`sourceMetadataIntegrity: "not-bound-to-source-aead"` for V1/V2. V3 hashes
its payload into the authenticated record/manifest AAD and reports
`"bound-to-source-aead"`. This distinction does not verify an attached MJKS
signature.

Smaller files still use the existing in-memory migration path first; narrowly
classified, recoverable allocation errors retry from the original replayable
Blob using the appropriate version-specific streaming path. Genuine
process/heap OOM may terminate the runtime and cannot be relied on to reach a
catch block. The 32 MiB threshold is a routing heuristic, not a guarantee of
peak heap usage. The Rust/WASM adapter and its integration are new
cryptographic code and have not received an independent security audit.


---

## Streaming API

For large files, use the reader/writer API rather than the in-memory
`MajikFile.create()` convenience method. It processes source and output
incrementally and uses the same Zstandard streaming implementation as the
Rust SDK.

```ts
import {
  encryptReaderToWriter,
  decryptReaderToWriter,
} from "@majikah/majik-file";

// Browser File System Access API handles are used here as an example.
const encryptedOutput = await encryptedFileHandle.createWritable();
await encryptReaderToWriter(
  sourceFile.stream(),
  encryptedOutput,
  ownerPublicIdentity,
  recipients,
  sourceFile.name,
  sourceFile.type,
  {
    totalBytes: sourceFile.size,
    onProgress: ({ bytesProcessed, totalBytes }) => {
      console.log(bytesProcessed, totalBytes);
    },
  },
);

const encryptedFile = await encryptedInputHandle.getFile();
const plaintextOutput = await plaintextFileHandle.createWritable();
await decryptReaderToWriter(
  encryptedFile.stream(),
  plaintextOutput,
  { fingerprint, mlKemSecretKey },
);
```

The streaming functions accept a `ReadableStream<Uint8Array>` or
`AsyncIterable<Uint8Array>` source and a `WritableStream<Uint8Array>`
destination. They support cancellation, progress callbacks, byte ceilings,
single-recipient and group encryption, and optional standard Zstandard
compression. Use a temporary destination and only publish it after the
operation resolves: decryption may have written earlier authenticated chunks
before a later manifest or stream-integrity failure is discovered.

## Explicit MJKB V4 APIs (pre-release)

The stable `MajikFile` facade remains on MJKB V3. The explicit `MJKBV4` namespace exposes low-level schema-1 V4 APIs for implementation and interoperability work; these APIs are not the default writer and are not yet release-enabled. Do not treat this implementation milestone as production readiness: TypeScript/Rust conformance, historical V1–V3 fixtures, and independent cryptographic review are still required.

Shared mode writes one ciphertext with independently authenticated wrappers for all authorized participants:

```ts
import { MJKBV4 } from "@majikah/majik-file";

await MJKBV4.encryptMjkbV4SharedContainer(
  sourceFile.stream(),
  sharedDestination,
  {
    owner: ownerPublicIdentity,
    recipients: [alicePublicIdentity, bobPublicIdentity],
    file: {
      name: sourceFile.name,
      mimeType: sourceFile.type || null,
      originalSize: BigInt(sourceFile.size),
    },
  },
);
```

Per-recipient mode creates a separate container and encrypted stream for the owner and each additional participant:

```ts
const distribution = await MJKBV4.encryptMjkbV4PerRecipientDistribution(
  {
    owner: ownerPublicIdentity,
    recipients: [alicePublicIdentity, bobPublicIdentity],
    file: {
      name: sourceFile.name,
      mimeType: sourceFile.type || null,
      originalSize: BigInt(sourceFile.size),
    },
  },
  {
    // Blob.stream() returns a new readable source for each participant.
    sourceFactory: () => sourceFile.stream(),
    // Application adapters must return a distinct output stream per identity.
    destinationFactory: ({ identityFingerprint }) =>
      openUniqueDestination(identityFingerprint),
    // Remove already-completed artifacts if a later output fails.
    cleanupOutput: (output) => deleteDistributionArtifact(output),
    concurrency: 2, // Optional; defaults to 1 and cannot exceed 4.
  },
);

for (const output of distribution.outputs) {
  console.log(output.participant.identityFingerprint, output.containerId);
}
```

`openUniqueDestination()` and `deleteDistributionArtifact()` above are application-provided storage adapters, not SDK functions. A fresh ReadableStream or AsyncIterable must be returned for each participant; a reusable `Uint8Array` or `ArrayBuffer` is also accepted. The source factory must yield identical plaintext bytes on every invocation. The SDK checks each completed plaintext digest and rejects a mismatch. The required cleanup callback must remove previously completed artifacts on failure; closing or aborting a generic `WritableStream` cannot roll back an artifact already committed by an external storage system.

Decrypt a per-recipient container with that recipient's local unlocked identity and a transactional staging sink:

```ts
await MJKBV4.decryptMjkbV4PerRecipientContainer(
  encryptedSource,
  transactionalStagingSink,
  recipientUnlockedIdentity,
);
```

Every per-recipient file contains exactly one recipient entry. Each output has an independent CEK, container ID, KEM encapsulation, CEK wrapper, stream nonce base, ciphertext stream, and authenticated manifest. The owner is always included. The writer reopens and processes the source for every recipient rather than buffering the complete file; a bounded spool/tee optimization and standalone distribution-manifest artifact are not implemented yet.

---
## Extensibility & Subclassing

`MajikFile` is engineered to be extended by platforms (like Majik Message) without duplicating cryptographic logic. Subclasses compose the crypto pipeline by overriding protected static hooks:

*   `_preProcess(raw, mimeType)`: Alter bytes before compression (e.g., image resizing).
*   `_resolveCompressionPolicy(mimeType)`: Override default MIME-based compression rules.

When invoking `MySubclass.create()`, the base `_encryptCore()` correctly routes to the subclass's overrides via late-bound static dispatch.

---

## Installation

```bash
npm install @majikah/majik-file
```

---

## Quick start

### 1. Encrypt a file (single recipient)

```typescript
import { MajikFile } from '@majikah/majik-file'

// Identity must be supplied (MajikFile does not manage keys)
const identity = {
  publicKey: 'owner-address',
  fingerprint: 'base64-sha256-of-public-key',
  mlKemPublicKey: new Uint8Array(1184),
  mlKemSecretKey: new Uint8Array(2400), 
}

const fileBytes = await file.arrayBuffer()

const majikFile = await MajikFile.create({
  data: fileBytes,
  userId: 'user-uuid',
  identity,
  originalName: file.name,
  mimeType: file.type,
})

// Export the encrypted binary and metadata
const blob = majikFile.toMJKB()             
const metadata = majikFile.toJSON()         
```

### 2. Encrypt for a Group

```typescript
const majikFile = await MajikFile.create({
  data: fileBytes,
  userId: 'sender-uuid',
  identity: senderIdentity,
  recipients: [
    { fingerprint: 'recipient-a-fp', mlKemPublicKey: recipientAKey, publicKey: 'addr-a' },
    { fingerprint: 'recipient-b-fp', mlKemPublicKey: recipientBKey, publicKey: 'addr-b' },
  ],
})
```

### 3. Decrypt a file

```typescript
const { bytes, originalName, mimeType } = await MajikFile.decryptWithMetadata(
  mjkbBlob,
  { fingerprint: identity.fingerprint, mlKemSecretKey: identity.mlKemSecretKey }
)

const recovered = new Blob([bytes], { type: mimeType ?? 'application/octet-stream' })
```

### 4. Signatures & Offline Verification

`.mjkb` files support appending a cryptographic signature trailer (MJKS) for tamper-evident offline verification.

```typescript
// Sign an existing file
await majikFile.sign(signingKey)

// Export with the appended signature trailer
const signedBlob = majikFile.toSignedMJKB()

// Verify later without a database round-trip
const isValid = await MajikFile.verifySignedMJKB(signedBlob, publicKeys)
```

---

## API reference

### `MajikFile.inspect(source)`

```typescript
static async inspect(
  source: Blob | Uint8Array | ArrayBuffer,
): Promise<MajikFileInspection>
```

Inspects public metadata for MJKB V1–V4 without requiring a private key. The result normalizes the wire version, payload encoding, recipient mode, file metadata, visible recipient identity fields, compression information, and encrypted-body size. Fields that older versions do not encode are returned as `null` instead of being guessed.

An optional MJKS trailer is detected through `signatureAttached`; this does not verify the signature. Inspection also does not authenticate encrypted records or the final V4 manifest. `cryptographicIntegrity` is always `not-verified`. Use the version-specific decrypt APIs to prove access and authenticate plaintext.

---

### `MajikFile.create(options)`

```typescript
static async create(options: MajikFileCreateOptions): Promise<MajikFile>
```

| Field | Type | Required | Description |
|---|---|---|---|
| `data` | `Uint8Array \| ArrayBuffer` | ✓ | Raw file bytes to encrypt |
| `userId` | `string` | ✓ | Owner's UUID |
| `identity` | `MajikFileIdentity` | ✓ | Owner's full identity |
| `recipients` | `MajikFileRecipient[]` | — | Group recipients. Empty → single-recipient |
| `originalName` | `string` | — | Original filename (embedded in `.mjkb`) |
| `mimeType` | `string` | — | MIME type |
| `id` | `string` | — | UUID record ID. Auto-generated if omitted |
| `bypassSizeLimit` | `boolean` | — | Default `false`. Bypasses 100MB cap |
| `compressionLevel`| `number` | — | Zstd level to apply if compressible |

---

### `MajikFile.decryptWithMetadata(source, identity)`

```typescript
static async decryptWithMetadata(
  source: Blob | Uint8Array | ArrayBuffer,
  identity: MajikFileDecryptIdentity
): Promise<{
  bytes: Uint8Array
  originalName: string | null
  mimeType: string | null
  signature: MajikSignature | null
}>
```

Returns decrypted bytes alongside the file's metadata and signature, directly from the binary payload.

---

## Type reference

### `MajikFileJSON`

The serialised JSON representation of a generic file record. *Notice the lack of platform-specific storage keys (like R2 paths) — those belong to subclasses.*

```typescript
interface MajikFileJSON {
  id: string
  schema_version: number
  kind: "file"
  user_id: string
  original_name: string | null
  mime_type: string | null
  size_original: number
  size_stored: number
  file_hash: string
  encryption_iv: string
  participants: string[]
  kem_alg: string
  cipher_alg: string
  timestamp: string | null
  last_update: string | null
  signature: string | null
}
```

---

## Storage model

`MajikFile` separates the cryptographic artefact from the storage representation:
- **`toMJKB()`** returns the encrypted binary blob (upload this to object storage like R2/S3).
- **`toJSON()`** returns the metadata structure (store this in a database like Supabase).

It is up to the platform implementing `MajikFile` to manage where and how these artifacts are persisted and retrieved.

---

## Related Projects

### [Majik Message](https://apps.microsoft.com/detail/9pmjgvzzjspn)
A secure software product available on Windows and WebApp, powered by these exact post-quantum file encryption techniques.

### [Majik Key](https://majikah.solutions/sdk/majik-key)
Seed phrase account library for generating deterministic ML-KEM-768 keypairs.

### [Majik Envelope](https://majikah.solutions/sdk/majik-envelope)
The core cryptographic engine handling message encryption and multi-recipient key encapsulation.

---

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---
## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

## About the Developer

- **Developer**: Josef Elijah Fabian
- **GitHub**: [https://github.com/jedlsf](https://github.com/jedlsf)
- **Project Repository**: [https://github.com/Majikah/majik-file](https://github.com/Majikah/majik-file)

---

## Contact

- **Business Email**: [business@thezelijah.world](mailto:business@thezelijah.world)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)