# Majik File

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)


[![Static Badge](https://img.shields.io/badge/IANA-vnd.majikah.bundle-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.bundle) 

**Platform-agnostic post-quantum file encryption.** Produces self-contained `.mjkb` binary files — sealed with **ML-KEM-768 + chunked AES-256-GCM**, optionally streaming Zstandard-compressed, readable without any network access.

> **Note on Architecture:** This library provides the core, decoupled `MajikFile` base class. It knows nothing about chat, threads, or storage backends. For Majikah messaging-specific implementations — including R2 keys, automatic WebP image conversions, and chat context routing — use `MajikMessageFile` (which subclasses `MajikFile`).

> **Protocol status:** New `MajikFile.create()` calls write MJKB V4 with deterministic-CBOR metadata and authenticated chunk records. V1–V3 remain readable, and `createV2()` / `createV3()` are explicit compatibility writers. V4's wire contract is documented in [MJKB_V4_WIRE_SPEC.md](./docs/MJKB_V4_WIRE_SPEC.md); remaining TypeScript/Rust parity and independent cryptographic-review gates are tracked in [MASTERPLAN.md](./MASTERPLAN.md), [IMPLEMENTATION_CHECKLIST.md](./IMPLEMENTATION_CHECKLIST.md), and [MJKB_V4_SECURITY_REVIEW.md](./docs/MJKB_V4_SECURITY_REVIEW.md).

![npm](https://img.shields.io/npm/v/@majikah/majik-file) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-file) ![npm bundle size](https://img.shields.io/bundlephobia/min/%40majikah%2Fmajik-file) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

---

## Contents
- [Majik File](#majik-file)
  - [Contents](#contents)
  - [How it works](#how-it-works)
  - [The .mjkb binary format](#the-mjkb-binary-format)
    - [Common header](#common-header)
    - [V4 payload](#v4-payload)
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
    A[Raw Bytes] --> B[SHA-256 of original input]
    B --> C[Pre-processing hook]
    C --> D{Compression policy}
    D -- Compress --> E[Zstandard frame]
    D -- Keep raw --> F[Uncompressed stream]
    E --> G[Recipient key orchestration]
    F --> G
    G --> H[ML-KEM-768 encapsulation per recipient]
    H --> I[HKDF-SHA-256 derives recipient wrapping keys]
    I --> J[Authenticated CEK wrappers]
    J --> K[Deterministic-CBOR V4 metadata]
    K --> L[Chunked AES-256-GCM records]
    L --> M[Authenticated final manifest]
    M --> N[.mjkb V4 container]
```

The encrypted binary is completely self-contained.

---

## The .mjkb binary format

New files are written as **MJKB V4**. V4 uses deterministic-CBOR metadata,
recipient-specific authenticated CEK wrappers, bounded chunked
AES-256-GCM encryption, and a mandatory authenticated final manifest.

### V4 envelope

```
┌────────────────────────────────────────────────────────────┐
│  4 bytes  │ Magic: ASCII "MJKB"                             │
│  1 byte   │ Version: 0x04                                    │
│ 12 bytes  │ Stream nonce base                                │
│  4 bytes  │ Deterministic-CBOR payload length (big-endian)    │
│  N bytes  │ Deterministic-CBOR metadata                       │
│  ...      │ Authenticated chunk records                      │
│  ...      │ Mandatory authenticated final manifest           │
└────────────────────────────────────────────────────────────┘
```

The CBOR payload identifies the schema, suite, distribution mode, container,
file metadata, recipients, KEM fingerprints and encapsulations, authenticated
CEK wrappers, compression state, and fixed chunk size. Binary key and nonce
material is encoded as CBOR byte strings, not Base64 text.

Each content record is authenticated with AES-256-GCM and transcript-bound
associated data. The nonce schedule is derived from the per-container nonce
base and record counter. The final encrypted manifest authenticates stream
completion, exact sizes, chunk count, and plaintext SHA-256 digest.
Decryption does not commit staged plaintext until the final manifest and
exact-EOF checks pass.

### Legacy formats

- **V1** remains read-only. It used legacy context metadata and inferred
  decompression from MIME metadata.
- **V2** remains readable and can still be written explicitly through
  `MajikFile.createV2()`. Its body is one whole-buffer AES-GCM ciphertext.
- **V3** remains readable and can still be written explicitly through
  `MajikFile.createV3()`. It uses JSON metadata, authenticated chunk records,
  and a final manifest.
- **V4** is the default writer and the default high-level decrypt path. The
  low-level `MJKBV4` namespace remains available for streaming destinations
  and per-recipient distribution workflows.

### Cumulative predecessor compatibility

The current V4 reader supports V1, V2, V3, and V4. Runtime compatibility
vectors cover single- and group-recipient containers, inspection, and
authenticated decryption. These are generated protocol vectors, not frozen
historical binaries from released applications.

Use `MajikFile.inspect()` for version-neutral structural metadata inspection
without a private key. Inspection does not authenticate the body or final
manifest. `MajikFile.decrypt()` supports V1–V4; V4 decryption verifies the
authenticated final manifest through a transactional in-memory staging sink.
For large sources and external storage, use the V4 streaming namespace APIs
or the adaptive migration API with a transactional destination.

### Automatic migration and reconstruction

`MajikFile.migrateToV4(source, options)` detects a V1, V2, or V3 source and
reconstructs it as a new V4 shared container after the exact version-specific
reader successfully authenticates/decrypts and decompresses the source. The
source decrypting identity and new V4 owner/recipient set are separate.

For records loaded from JSON plus a Blob, use
`MajikFile.fromJSONAndMigrateToV4(json, source, options)`. It returns a new
V4-backed `MajikFile` and migration provenance. The convenience
`MajikFile.fromJSONWithBlob(json, blob, options)` performs the same upgrade
when migration options are supplied. Without credentials, the synchronous
`fromJSON()` and ordinary `fromJSONWithBlob()` loaders preserve the original
binary; metadata-only parsing cannot decrypt or reconstruct encrypted bytes.

Migration provenance includes SHA-256 hashes of the exact source artifact,
source MJKB body, recovered plaintext, and new V4 container. V1/V2 clear JSON
metadata is not authenticated by its source AEAD and may affect source
decompression; provenance reports that boundary rather than certifying the
original metadata. An attached legacy MJKS signature remains source-only,
unverified evidence and is never attached to or represented as a signature
over the new V4 ciphertext. Migration never overwrites the source.

### Adaptive streaming migration

For replayable `Blob` sources and file/object storage adapters, use
`MajikFile.migrateToV4Adaptive(source, destination, options)`. The destination
must stage bytes without publishing them from `write()`; its `commit()` is
called only after source authentication, decompression checks, V4 manifest
completion, and source/target plaintext digest equality succeed.
`abort()` discards partial output on any failure.

The default `maxInMemoryBytes` threshold is 32 MiB. Larger V3 files stream
from the authenticated V3 chunk reader directly into the V4 writer. Larger
V1/V2 files use a two-pass streaming compatibility reader: pass one verifies
the original single-message AES-GCM tag, validates/decompresses the legacy
payload, and computes its exact plaintext size and SHA-256 without retaining
the file; pass two repeats decryption and streams provisional plaintext only
into the V4 encryptor. The second pass must authenticate and match the first
pass's size and digest before the destination can commit.

The V1/V2 streaming path uses the Rust/WASM AES-GCM implementation and
RustCrypto GHASH. Chunks emitted before final-tag verification are
**provisional plaintext**, not authenticated output. They remain inside the
migration pipeline; the destination is unpublished and is aborted if the
tag, decompressor, digest, or V4 writer fails. V1/V2 streaming supports the
built-in Zstandard codec and uncompressed payloads. The Zstandard frame window
is bounded (128 MiB maximum, with a lower `maxZstdWindowBytes` override),
and plaintext/transformed byte limits apply.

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

## MJKB V4 APIs

The stable `MajikFile` facade writes V4 by default and decrypts V1–V4.
`MajikFile.createV2()` and `MajikFile.createV3()` are explicit compatibility
writers only. The `MJKBV4` namespace exposes lower-level streaming and
per-recipient APIs for callers that need direct stream/storage control.

The TypeScript facade integration does not by itself establish Rust parity,
provide frozen historical V1–V3 release fixtures, or complete an independent
cryptographic review. These remain release-readiness gates.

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