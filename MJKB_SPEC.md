# MJKB — Majik Binary Container Format

[![IANA Media Type](https://img.shields.io/badge/IANA-vnd.majikah.bundle-green)](https://www.iana.org/assignments/media-types/application/vnd.majikah.bundle)

**File Extension:** .mjkb  
**Media Type:** application/vnd.majikah.bundle  
**Category:** Encrypted binary file container  
**Specification Version:** 1.0  
**Current Format Version Byte:** 0x04 (MJKB V4)  
**Current Payload Schema:** 1  
**Status:** Implementation-aligned; V4 is the current write format

---

## Contents

- [1. Overview](#1-overview)
- [2. Scope and Terminology](#2-scope-and-terminology)
- [3. Format Identification and Versioning](#3-format-identification-and-versioning)
- [4. Common Binary Envelope](#4-common-binary-envelope)
- [5. Cryptographic and Recipient Model](#5-cryptographic-and-recipient-model)
- [6. Payload Structures](#6-payload-structures)
- [7. Protocol Version Comparison](#7-protocol-version-comparison)
- [8. MJKB V1 — Legacy Whole-Buffer Format](#8-mjkb-v1--legacy-whole-buffer-format)
- [9. MJKB V2 — Explicit Compression Format](#9-mjkb-v2--explicit-compression-format)
- [10. MJKB V3 — Authenticated Chunk-Stream Format](#10-mjkb-v3--authenticated-chunk-stream-format)
- [11. MJKB V4 — Deterministic-CBOR and Authenticated Stream Format](#11-mjkb-v4--deterministic-cbor-and-authenticated-stream-format)
- [12. V4 Key Schedule and Authentication Transcripts](#12-v4-key-schedule-and-authentication-transcripts)
- [13. Parsing, Decryption, and Plaintext Publication](#13-parsing-decryption-and-plaintext-publication)
- [14. Compatibility and Migration](#14-compatibility-and-migration)
- [15. Security Considerations](#15-security-considerations)
- [16. Resource Limits](#16-resource-limits)
- [17. MIME Type and File Extension](#17-mime-type-and-file-extension)
- [18. Reference Constants and Implementation Status](#18-reference-constants-and-implementation-status)
- [19. Non-Goals](#19-non-goals)

---

## 1. Overview

**MJKB (Majik Binary Container)** is a self-describing binary file format for encrypting and transporting files. An MJKB container carries its protocol version, public metadata, recipient key-establishment material, and encrypted file content. It is designed to be stored or transferred as a single binary object without requiring a separate key-envelope sidecar.

MJKB supports single-recipient and multi-recipient encryption. Its current protocol version, **MJKB V4**, uses ML-KEM-768 for post-quantum key establishment, HKDF-SHA-256 for recipient wrapping-key derivation, AES-256-GCM for authenticated encryption, deterministic CBOR for public metadata, and an authenticated chunk stream with an encrypted final manifest.

The format has evolved through four wire-protocol versions:

- **V1** introduced the original JSON-based, whole-buffer container.
- **V2** retained the V1 binary layout and key model while making compression state explicit.
- **V3** introduced independently authenticated chunks and a final integrity manifest to support streaming.
- **V4** redesigned metadata and recipient-key wrapping, adopted deterministic CBOR, authenticated the public metadata and stream records, and made an encrypted final manifest mandatory.

The current Majik File TypeScript SDK writes V4 by default through **MajikFile.create()** and reads V1, V2, V3, and V4. V1 is retained as a read-only historical format. V2 and V3 writers remain available only for explicit compatibility use.

This document is the consolidated format specification. The version-specific implementation documents remain useful supplements:

- [MJKB V1 Legacy Specification](./docs/MJKB_V1_LEGACY_SPEC.md)
- [MJKB V4 Wire Specification](./docs/MJKB_V4_WIRE_SPEC.md)
- [Compatibility and Migration](./docs/COMPATIBILITY.md)
- [Security Review](./docs/SECURITY_REVIEW.md)

### 1.1 Design Objectives

MJKB is designed to provide:

- **Confidentiality:** encrypted file content is recoverable only by a recipient holding the corresponding private KEM key.
- **Integrity:** authenticated encryption detects modification of protected ciphertext and, in V3/V4, protected stream structure and metadata.
- **Post-quantum key establishment:** the current suite uses ML-KEM-768 as standardized in FIPS 203.
- **Multi-recipient distribution:** a file can be encrypted once for a recipient set, or V4 can produce independent per-recipient containers.
- **Streaming:** V3 and V4 process file content in independently authenticated chunks rather than one whole-file AEAD message.
- **Self-description:** the format version and payload identify the decoder and cryptographic parameters required for that version.
- **Compatibility:** the version byte allows readers to retain historical formats without guessing or rewriting the input.

### 1.2 Normative Language

The terms **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**, and **MAY** are normative requirements when describing wire-format behavior.

A conforming reader MUST validate the declared format version and the constraints of that version. A reader MUST NOT reinterpret a malformed container as another protocol version.

---

## 2. Scope and Terminology

### 2.1 Format Version Versus Record Schema Version

The **MJKB format version** is the one-byte value in the binary header at offset 4. It selects the binary layout, payload encoding, key-handling rules, and body parser.

The **V4 payload schema version** is a separate integer inside the CBOR payload. It currently has the value 1. It versions the structure of the V4 metadata payload, not the binary container.

Application records, database rows, API objects, or JSON representations that refer to a Majik File may have their own schema version. Such a record schema version is independent of the MJKB binary format version. A consumer MUST inspect the MJKB header to select the binary parser; it MUST NOT infer the binary format from an external record's schema version.

### 2.2 Core Terms

| Term | Meaning |
|---|---|
| Container | The complete .mjkb binary object. |
| Format version | The one-byte protocol selector in the fixed header. |
| Payload | The public metadata and recipient information following the fixed header. |
| Recipient | An identity authorized to recover the content-encryption key. |
| KEM | Key-encapsulation mechanism; MJKB currently uses ML-KEM-768. |
| CEK | Content-encryption key used to encrypt the file stream. |
| Wrapping key | A per-recipient symmetric key used to encrypt a V4 CEK wrapper. |
| Nonce base | A random 12-byte value from which V3/V4 stream-record nonces are derived. |
| Final manifest | The terminal structure that commits to stream length, chunk count, and plaintext digest. |
| Transformed stream | The bytes encrypted by the stream layer: original plaintext or its compressed representation. |

### 2.3 Public and Private Information

MJKB metadata is not a secret-key container. The public payload may reveal file names, MIME types, recipient identifiers, key-establishment material, and other protocol metadata.

Private KEM secret keys, KEM shared secrets, CEKs, wrapping keys, and plaintext MUST NOT be serialized into an MJKB container.

V4 keeps the original plaintext SHA-256 digest inside its encrypted final manifest. V3's legacy manifest carries its digest in the clear but authenticates it. V1 and V2 do not have a stream manifest.

---

## 3. Format Identification and Versioning

Every MJKB container begins with the four ASCII bytes **MJKB**, followed by its one-byte format version.

| Offset | Length | Meaning |
|---:|---:|---|
| 0 | 4 bytes | ASCII magic: 4D 4A 4B 42 (MJKB) |
| 4 | 1 byte | Format version: 0x01, 0x02, 0x03, or 0x04 |

The current reader supports format bytes 1 through 4. The version byte is authoritative: a V4 reader MUST NOT fall back to V1, V2, or V3 parsing after a V4 decoding or authentication failure.

Unsupported format bytes MUST be rejected. Readers MUST NOT attempt to infer a version from payload contents, JSON fields, file extensions, or external record metadata.

### 3.1 Current Version Policy

| Operation | Supported behavior |
|---|---|
| Create a new container using the normal SDK factory | Writes V4 |
| Explicit V2 compatibility creation | Available for legacy consumers |
| Explicit V3 compatibility streaming creation | Available for legacy consumers |
| V1 creation | No current writer |
| Read or inspect V1 | Supported |
| Read or inspect V2 | Supported |
| Read or inspect V3 | Supported |
| Read or inspect V4 | Supported |

V1–V3 containers are not automatically rewritten when read. Migration is an explicit decrypt-and-re-encrypt operation.

---

## 4. Common Binary Envelope

All four protocol versions use a 21-byte fixed prefix. The meaning of bytes 5–16 and the encoding of the payload differ by version.

### 4.1 Fixed Header

| Offset | Length | V1 | V2 | V3 | V4 |
|---:|---:|---|---|---|---|
| 0 | 4 | MJKB magic | MJKB magic | MJKB magic | MJKB magic |
| 4 | 1 | 0x01 | 0x02 | 0x03 | 0x04 |
| 5 | 12 | AES-GCM IV | AES-GCM IV | Stream nonce base | Stream nonce base |
| 17 | 4 | JSON length, uint32 BE | JSON length, uint32 BE | JSON length, uint32 BE | CBOR length, uint32 BE |
| 21 | Variable | JSON payload | JSON payload | JSON payload | Deterministic-CBOR payload |
| After payload | Variable | One AES-GCM ciphertext and tag | One AES-GCM ciphertext and tag | Chunk records and authenticated manifest | Typed chunk records and encrypted final manifest |

All multi-byte integer fields in the binary envelope are unsigned and big-endian.

The payload-length field counts only the bytes of the payload that immediately follow the fixed header. It does not include ciphertext, record framing, or the final manifest.

### 4.2 V1–V3 Header Semantics

For V1 and V2, bytes 5–16 contain the 12-byte AES-256-GCM IV used for the one whole-buffer ciphertext.

For V3, the same 12-byte slot contains a random nonce base used to derive a distinct nonce for each chunk and for the final manifest authentication tag.

The V1–V3 payload is UTF-8 JSON. The current legacy decoder bounds the JSON payload to 1 MiB before parsing. V1 and V2 use the whole-buffer body; V3 uses a record stream after the JSON payload.

### 4.3 V4 Header Semantics

For V4, bytes 5–16 contain a fresh 12-byte stream nonce base. The payload is one deterministic-CBOR item. The payload length MUST be at least 1 byte and MUST NOT exceed 4,194,304 bytes.

The exact V4 header and CBOR profile are defined in the [MJKB V4 Wire Specification](./docs/MJKB_V4_WIRE_SPEC.md).

---

## 5. Cryptographic and Recipient Model

### 5.1 Cryptographic Algorithms

The four versions share the ML-KEM-768 and AES-256-GCM foundations, but they do not share the same key schedule or authentication model.

| Component | V1–V3 | V4 |
|---|---|---|
| Key encapsulation | ML-KEM-768 | ML-KEM-768 |
| Symmetric encryption | AES-256-GCM | AES-256-GCM |
| Key derivation | Direct KEM secret in single-recipient mode; XOR key wrapping in group mode | HKDF-SHA-256 derives a recipient wrapping key |
| Public metadata encoding | UTF-8 JSON | Deterministic CBOR |
| Compression | Zstandard; V2/V3 may carry a codec identifier | Zstandard |
| Stream integrity | Whole-message tag in V1/V2; chunk and manifest authentication in V3 | Authenticated chunk records and encrypted final manifest |

### 5.2 V1–V3 Recipient Key Establishment

The legacy versions have two recipient arrangements.

**Single recipient**

1. The writer runs ML-KEM-768 encapsulation against the recipient's ML-KEM public key.
2. Encapsulation produces a 32-byte shared secret and a 1,088-byte KEM ciphertext.
3. The shared secret is used directly as the AES-256-GCM key.
4. The KEM ciphertext is stored in the JSON payload as Base64.

**Multiple recipients**

1. The writer generates one random 32-byte AES key for the file.
2. It encapsulates independently to each recipient.
3. For each recipient, it computes a 32-byte wrapped-key value by XORing the file AES key with that recipient's 32-byte ML-KEM shared secret.
4. The payload stores the recipient fingerprint, KEM ciphertext, and wrapped-key value for each recipient.
5. Each recipient decapsulates their own KEM ciphertext and reverses the XOR to recover the file AES key.

The legacy multi-recipient design stores the owner as an explicit first entry. The V1/V2 parser accepts 1–101 group entries, representing the owner plus up to 100 additional recipients.

This key schedule is retained solely for compatibility. New containers SHOULD use V4.

### 5.3 V4 Recipient Key Establishment

V4 generates a fresh random 32-byte CEK for every container. The CEK is not the raw output of ML-KEM.

For each recipient:

1. The writer performs ML-KEM encapsulation using the recipient's selected KEM public key.
2. The raw KEM shared secret is used as HKDF input keying material.
3. HKDF-SHA-256 derives a 32-byte recipient wrapping key using the container identifier and the exact domain-separated transcript defined in §12.
4. AES-256-GCM encrypts the CEK using the wrapping key, an independent random 12-byte wrapper nonce, and wrapper associated data.
5. The CBOR payload carries the recipient's public identity information, KEM identifier, KEM public-key fingerprint, KEM encapsulation, and authenticated CEK wrapper.

The recipient's KEM public key is not embedded in the container. It is supplied by the recipient's local identity during decryption and checked against the stored KEM public-key fingerprint.

The account identity fingerprint and KEM public-key fingerprint are distinct values and MUST NOT be conflated.

### 5.4 Distribution Modes

V4 defines two distribution modes:

| Mode | Value | Recipient entries | CEK and content stream |
|---|---:|---:|---|
| Shared | 0 | 1–33 | One CEK and one encrypted stream; every recipient gets an independent authenticated wrapper for the same CEK. |
| Per-recipient | 1 | Exactly 1 per output | Every output has its own container ID, CEK, encapsulation, wrapper, nonce base, and ciphertext stream. |

The owner is always an explicit recipient. A per-recipient container MUST NOT disclose the wider recipient list.

---

## 6. Payload Structures

### 6.1 V1 JSON Payload

V1 has a single-recipient and group-recipient form. Both contain the original file name and MIME type, each of which may be null.

Single-recipient form:

~~~json
{
  "mlKemCipherText": "<base64 ML-KEM-768 ciphertext>",
  "n": "report.pdf",
  "m": "application/pdf",
  "c": null
}
~~~

Group-recipient form:

~~~json
{
  "keys": [
    {
      "fingerprint": "<recipient fingerprint>",
      "mlKemCipherText": "<base64 ML-KEM-768 ciphertext>",
      "encryptedAesKey": "<base64 XOR-wrapped 32-byte AES key>"
    }
  ],
  "n": "report.pdf",
  "m": "application/pdf",
  "c": null
}
~~~

The legacy **c** field is a nullable context value. V1 does not contain an explicit compression flag. Its reader determines whether to decompress using the historical MIME-type compression policy. A missing, unknown, or null MIME type follows the historical implementation's compression behavior.

### 6.2 V2 JSON Payload

V2 preserves the V1 recipient key fields and the same fixed binary header. It adds an explicit compression flag and an optional compression algorithm identifier.

Single-recipient form:

~~~json
{
  "mlKemCipherText": "<base64 ML-KEM-768 ciphertext>",
  "n": "report.pdf",
  "m": "application/pdf",
  "z": true,
  "ca": "zstd"
}
~~~

Group-recipient form:

~~~json
{
  "keys": [
    {
      "fingerprint": "<recipient fingerprint>",
      "mlKemCipherText": "<base64 ML-KEM-768 ciphertext>",
      "encryptedAesKey": "<base64 XOR-wrapped 32-byte AES key>"
    }
  ],
  "n": "report.pdf",
  "m": "application/pdf",
  "z": true,
  "ca": "zstd"
}
~~~

The **z** field is required and boolean. When true, the reader decompresses the decrypted body using the indicated codec. The optional **ca** field identifies a compression codec; when omitted, the legacy default is Zstandard. When **z** is false, the body is not decompressed.

### 6.3 V3 JSON Payload

V3 preserves the legacy recipient key material and adds fields that describe its chunk stream.

Single-recipient form:

~~~json
{
  "mlKemCipherText": "<base64 ML-KEM-768 ciphertext>",
  "n": "report.pdf",
  "m": "application/pdf",
  "z": true,
  "chunkSize": 1048576,
  "streamSuite": "AES-256-GCM-CHUNKED-1"
}
~~~

Group-recipient form:

~~~json
{
  "keys": [
    {
      "fingerprint": "<recipient fingerprint>",
      "mlKemCipherText": "<base64 ML-KEM-768 ciphertext>",
      "encryptedAesKey": "<base64 XOR-wrapped 32-byte AES key>"
    }
  ],
  "n": "report.pdf",
  "m": "application/pdf",
  "z": true,
  "chunkSize": 1048576,
  "streamSuite": "AES-256-GCM-CHUNKED-1"
}
~~~

The optional **ca** field may identify a non-default compression codec. For the standard Zstandard stream codec it is omitted. The chunk size is configurable from 65,536 through 8,388,608 bytes; the default is 1,048,576 bytes. The stream suite identifier is exact and case-sensitive.

### 6.4 V4 Deterministic-CBOR Payload

V4 uses one deterministic-CBOR map with exactly seven top-level entries. Map keys are unsigned integers in ascending order.

| Key | CBOR type | Meaning |
|---:|---|---|
| 0 | Unsigned integer | Payload schema version; exactly 1 |
| 1 | Byte string, 16 bytes | Random container identifier |
| 2 | Unsigned integer | Distribution mode: 0 shared, 1 per-recipient |
| 3 | Text string | Exact V4 suite identifier |
| 4 | Map | Public file metadata |
| 5 | Array | Recipient entries |
| 6 | Map | Stream parameters |

The file metadata map contains exactly three entries:

| Key | CBOR type | Meaning |
|---:|---|---|
| 0 | Text string or null | Original file name |
| 1 | Text string or null | MIME type |
| 2 | Unsigned integer | Original plaintext byte length, from 0 through 2⁶⁴−1 |

Each recipient entry is a map with exactly six entries:

| Key | CBOR type | Meaning |
|---:|---|---|
| 0 | Text string | Canonical Majik Key account identity fingerprint |
| 1 | Text string | Canonical Majik Key public identity value |
| 2 | Text string | Permanent KEM KeyId; initially pq:ml-kem-768 |
| 3 | Byte string, 32 bytes | Domain-separated SHA-256 fingerprint of the selected KEM public key |
| 4 | Byte string | KEM encapsulation |
| 5 | Map | Authenticated CEK wrapper |

The CEK wrapper map contains exactly three entries:

| Key | CBOR type | Meaning |
|---:|---|---|
| 0 | Text string | Wrapping AEAD identifier; initially aead:aes-256-gcm |
| 1 | Byte string, 12 bytes | Random wrapper nonce |
| 2 | Byte string, 48 bytes | 32-byte CEK ciphertext followed by its 16-byte GCM tag |

The stream map contains exactly two entries:

| Key | CBOR type | Meaning |
|---:|---|---|
| 0 | Boolean | Whether the transformed stream is Zstandard-compressed |
| 1 | Unsigned integer | Chunk size; exactly 1,048,576 bytes |

The V4 suite identifier is:

~~~text
suite:mjkb-v4-ml-kem-768-hkdf-sha256-aes-256-gcm-sha-256-zstd-chunked-v1
~~~

The V4 stream profile identifier is:

~~~text
stream:aes-256-gcm-chunked-v1
~~~

---

## 7. Protocol Version Comparison

The following table summarizes the important differences between MJKB protocol versions. The differences are intentional; a reader MUST apply the rules for the exact version byte in the container.

| Property | V1 (0x01) | V2 (0x02) | V3 (0x03) | V4 (0x04, current) |
|---|---|---|---|---|
| Payload encoding | UTF-8 JSON | UTF-8 JSON | UTF-8 JSON | Deterministic CBOR |
| Payload schema | Legacy single/group | Legacy single/group | Legacy single/group plus stream fields | Integer-keyed schema 1 |
| Body encryption | One AES-256-GCM message | One AES-256-GCM message | Independently authenticated AES-256-GCM chunks | Authenticated AES-256-GCM chunks |
| Recipient KEM | ML-KEM-768 | ML-KEM-768 | ML-KEM-768 | ML-KEM-768 |
| Single-recipient key | KEM shared secret used directly as AES key | Same as V1 | Same legacy key model | Random CEK, wrapped through HKDF-derived key |
| Multi-recipient key | Random AES key, XOR-wrapped per recipient | Same as V1 | Same legacy key model | One random CEK with authenticated per-recipient wrappers, or independent per-recipient containers |
| Compression metadata | Inferred from historical MIME policy | Explicit z; optional ca | Explicit z; optional ca | Explicit CBOR boolean; fixed Zstandard profile |
| Chunk size | Not applicable | Not applicable | Configurable, 64 KiB–8 MiB; default 1 MiB | Fixed at 1 MiB |
| Metadata authentication | No metadata AAD | No metadata AAD | Payload hash bound into chunk and manifest AAD | Complete header and CBOR payload digest bound into wrapper/stream transcripts |
| File digest | Not present in container | Not present in container | SHA-256 in clear authenticated manifest | SHA-256 in encrypted final manifest |
| Final manifest | None | None | Present; cleartext fields protected by an AES-GCM authentication tag | Mandatory encrypted deterministic-CBOR manifest |
| Streaming body | No | No | Yes | Yes |
| Current writer status | Read-only | Explicit compatibility writer | Explicit compatibility writer | Default writer |
| Current reader status | Supported | Supported | Supported | Supported |

### 7.1 The Most Important Compatibility Difference

**V1 and V2 do not authenticate their JSON metadata with the AES-GCM tag.** The tag authenticates the encrypted body only. A successful decrypt therefore does not prove that the stored filename, MIME type, recipient list, or compression metadata is authentic.

**V3 authenticates its JSON payload through the stream transcript.** The SHA-256 hash of the exact JSON payload bytes is included in the per-chunk and manifest associated data. Its final manifest is authenticated, but its manifest fields are not encrypted.

**V4 authenticates its complete public metadata and recipient wrappers and encrypts its final manifest.** V4 binds the fixed header and exact CBOR payload bytes into a metadata digest; that digest is then used in the recipient-wrapper and stream authentication transcripts.

---

## 8. MJKB V1 — Legacy Whole-Buffer Format

V1 is the original MJKB format. It is retained for historical decryption and migration and has no current writer.

### 8.1 Binary Layout

V1 uses the common 21-byte header:

~~~text
Offset  Length  Field
0       4       ASCII "MJKB"
4       1       Format version 0x01
5       12      AES-256-GCM IV
17      4       UTF-8 JSON payload length, uint32 big-endian
21      N       V1 JSON payload
21+N    M       AES-GCM ciphertext with 16-byte tag appended
~~~

The ciphertext section contains the encrypted (optionally Zstandard-compressed) file bytes and the 16-byte authentication tag. The tag is appended by AES-GCM and is not a separate field.

### 8.2 Encryption and Compression

For a single recipient, V1 uses the ML-KEM-768 shared secret directly as the AES-256-GCM key.

For multiple recipients, V1 generates a random 32-byte file AES key and stores an XOR-wrapped copy for each recipient, as described in §5.2.

Compression is performed before encryption according to the historical MIME-type policy. The payload has no explicit compression flag. A V1 reader therefore uses the payload MIME type and the historical policy to decide whether decompression is required.

### 8.3 Authentication Boundary

V1 does not supply the JSON payload as AES-GCM associated data. The tag authenticates only the ciphertext. Public metadata can be changed without directly invalidating the ciphertext tag.

A V1 decryptor MUST treat the filename, MIME type, context, recipient metadata, and MIME-derived compression decision as legacy unauthenticated metadata. Applications SHOULD validate such fields against an independent trusted record before relying on them.

---

## 9. MJKB V2 — Explicit Compression Format

V2 retains the V1 21-byte header, JSON payload encoding, recipient-key arrangement, and whole-buffer AES-GCM body. Its principal wire-level improvement is explicit compression metadata.

### 9.1 Binary Layout

~~~text
Offset  Length  Field
0       4       ASCII "MJKB"
4       1       Format version 0x02
5       12      AES-256-GCM IV
17      4       UTF-8 JSON payload length, uint32 big-endian
21      N       V2 JSON payload
21+N    M       AES-GCM ciphertext with 16-byte tag appended
~~~

### 9.2 Compression Fields

The V2 payload contains:

- **z:** required boolean indicating whether the body was compressed.
- **ca:** optional compression algorithm identifier. When absent, the historical default is Zstandard.
- **n:** original filename or null.
- **m:** MIME type or null.
- Either **mlKemCipherText** for single-recipient mode or **keys** for group mode.

V2 implementations may support a configured application-level compression codec identified by **ca**. A reader MUST NOT silently substitute a different codec when an explicit, unsupported identifier is present.

### 9.3 Authentication Boundary

V2 does not bind its JSON payload to the AES-GCM tag. The ciphertext is authenticated, but its external JSON metadata is not. In particular, a successful decrypt does not prove the authenticity of filename, MIME type, compression fields, or recipient metadata.

V2 is retained for compatibility. New containers SHOULD use V4.

---

## 10. MJKB V3 — Authenticated Chunk-Stream Format

V3 replaces the single whole-file AES-GCM message with independently authenticated chunks. It is the first MJKB version designed for streaming input and output.

### 10.1 Binary Layout

V3 retains the common 21-byte header. Bytes 5–16 contain the random stream nonce base. Its JSON payload identifies the stream suite, compression state, and chunk size.

~~~text
Offset  Length  Field
0       4       ASCII "MJKB"
4       1       Format version 0x03
5       12      Random stream nonce base
17      4       UTF-8 JSON payload length, uint32 big-endian
21      N       V3 JSON payload
21+N    Variable Chunk records, followed by the final manifest and tag
~~~

The V3 stream suite identifier is:

~~~text
AES-256-GCM-CHUNKED-1
~~~

The default chunk size is 1,048,576 bytes. The supported chunk-size range is 65,536–8,388,608 bytes.

### 10.2 V3 Nonce Schedule

For a 12-byte nonce base and an unsigned 64-bit big-endian record index:

~~~text
nonce(i) = nonceBase[0..4] || (nonceBase[4..12] XOR U64BE(i))
~~~

The first four nonce bytes are unchanged. The final eight bytes are XORed with the record index. Each data chunk uses its sequential zero-based index. The final manifest authentication uses the next index after the last data chunk.

A nonce MUST NOT repeat under the same AES key.

### 10.3 Chunk Framing

Each data chunk is serialized as:

~~~text
U32BE(ciphertextLength) || ciphertextAndTag
~~~

The length is the size of the encrypted chunk including its 16-byte AES-GCM tag. Chunk index is implicit in the record order and is not repeated in the framing.

Each chunk is authenticated independently. Its associated data is:

~~~text
ASCII("MJKB3-CHUNK")
|| SHA256(exact UTF-8 JSON payload bytes)
|| U64BE(chunkIndex)
|| U32BE(plaintextChunkLength)
~~~

The payload hash binds the exact JSON metadata bytes to each chunk. The chunk index and plaintext length bind each authenticated chunk to its expected position and size.

### 10.4 V3 Final Manifest

After the last data chunk, V3 writes a zero-length sentinel followed by a fixed 56-byte manifest and a 16-byte authentication tag:

~~~text
U32BE(0)
|| U64BE(chunkCount)
|| U64BE(transformedStreamLength)
|| U64BE(originalPlaintextLength)
|| SHA256(originalPlaintext)
|| GCM tag
~~~

The manifest fields are cleartext. The tag is generated with AES-256-GCM using the manifest nonce and empty plaintext, with associated data:

~~~text
ASCII("MJKB3-MANIFEST")
|| SHA256(exact UTF-8 JSON payload bytes)
|| complete 56-byte manifest
~~~

Thus, V3's manifest is **authenticated but not encrypted**. Readers MUST verify its tag and compare its chunk count, transformed length, original plaintext length, and SHA-256 digest with the stream they actually processed.

The zero-length sentinel is reserved for the manifest and MUST NOT be interpreted as a data chunk. After the manifest tag, the container MUST end at EOF. Trailing bytes, missing manifest data, truncated records, or a failed tag are format/decryption failures.

### 10.5 Authentication and Publication

V3 authenticates each chunk and the final manifest. A V3 reader MUST process chunks in order, verify each tag, verify the final manifest, finish decompression when enabled, and compare the observed plaintext length and SHA-256 digest with the manifest.

A streaming caller SHOULD write decrypted output to temporary storage and publish it only after the complete stream and manifest have been verified. A destination may otherwise contain partial output if processing fails.

V3 remains a compatibility format. New streaming integrations SHOULD use V4.

---

## 11. MJKB V4 — Deterministic-CBOR and Authenticated Stream Format

V4 is the current MJKB protocol version and the default format for newly created containers. It provides a stricter, more fully authenticated wire structure than the legacy versions.

### 11.1 Cryptographic Suite

The initial V4 suite is fixed and identified by the exact suite identifier in §6.4.

| Component | Identifier | Parameters |
|---|---|---|
| KEM | pq:ml-kem-768 | FIPS 203; public key 1,184 bytes, secret key 2,400 bytes, encapsulation 1,088 bytes, shared secret 32 bytes |
| KDF | kdf:hkdf-sha256 | RFC 5869; 32-byte wrapping-key output |
| AEAD | aead:aes-256-gcm | 32-byte key, 12-byte nonce, 16-byte tag |
| Hash | hash:sha-256 | 32-byte digest |
| Compression | zstd | One standard Zstandard frame when enabled |
| Stream profile | stream:aes-256-gcm-chunked-v1 | Fixed 1 MiB chunks and encrypted final manifest |

Suite and stream identifiers are exact and case-sensitive. A V4 reader MUST reject unknown identifiers. It MUST NOT infer or substitute algorithms based on key or ciphertext lengths.

### 11.2 Deterministic-CBOR Requirements

The V4 payload is exactly one CBOR item using the deterministic encoding rules of RFC 8949, subject to the restrictions in the V4 wire specification:

- Maps, arrays, byte strings, and text strings use definite lengths.
- Integers and lengths use their shortest valid encodings.
- Map keys are unique unsigned integers in ascending order.
- Cryptographic and binary values use native CBOR byte strings, not Base64 or hexadecimal text.
- Text is valid UTF-8 and is preserved exactly; implementations MUST NOT silently normalize Unicode.
- Indefinite-length values, tags, negative integers, floats, duplicate keys, undefined, and unrecognized simple values are forbidden.
- Each map contains exactly the keys prescribed by schema 1. Unknown keys are rejected.
- The payload contains exactly one CBOR item; trailing bytes are rejected.

### 11.3 Fixed Header and Payload

The V4 header is 21 bytes:

| Offset | Length | Encoding | Field |
|---:|---:|---|---|
| 0 | 4 | ASCII | Magic: MJKB |
| 4 | 1 | Unsigned byte | Format version: 0x04 |
| 5 | 12 | Raw bytes | Fresh random stream nonce base |
| 17 | 4 | Unsigned big-endian | CBOR payload length |

The CBOR payload length MUST be between 1 and 4,194,304 bytes inclusive. The exact payload schema is described in §6.4.

### 11.4 Recipient Ordering and Validation

V4 contains 1–33 recipient entries in shared mode and exactly one recipient entry in each per-recipient container.

Shared-mode recipients are sorted by the raw UTF-8 bytes of their account identity fingerprint in ascending bytewise lexicographic order. Duplicate account fingerprints and duplicate KEM public-key fingerprints are invalid.

For each recipient, the stored account fingerprint and identity public value are checked against the local identity. The reader recomputes the domain-separated KEM public-key fingerprint using the recipient's local KEM public key and compares it with the 32-byte value in the payload before decapsulation.

The account fingerprint is not the KEM public-key fingerprint. The KEM public key itself is not serialized in the container.

### 11.5 Metadata Digest

After encoding the complete fixed header and CBOR payload, V4 computes:

~~~text
metadataDigest =
  SHA-256(
    ASCII("MajikFile/MJKB/V4/metadata-digest/v1")
    || 0x00
    || header[21]
    || payloadBytes
  )
~~~

This binds the exact fixed header and complete payload bytes, including the nonce base, public file metadata, recipient list, KEM encapsulations, and CEK wrappers.

### 11.6 Record Framing

Every V4 body record begins with a 13-byte record header:

| Relative offset | Length | Encoding | Field |
|---:|---:|---|---|
| 0 | 1 | Unsigned byte | Record type |
| 1 | 8 | Unsigned big-endian | Record counter |
| 9 | 4 | Unsigned big-endian | Ciphertext length, including tag |

The defined record types are:

| Value | Name | Purpose |
|---:|---|---|
| 0x01 | Data chunk | Authenticated transformed-stream bytes |
| 0x02 | Final manifest | Authenticated encrypted stream summary |

Unknown record types MUST be rejected.

A data record is:

~~~text
0x01 || U64BE(chunkIndex) || U32BE(ciphertextLength) || ciphertextAndTag
~~~

The first chunk index is zero, and every following data index MUST increment by one. Each non-final chunk decrypts to exactly 1,048,576 bytes. The final data chunk may contain 1–1,048,576 bytes. Empty data chunks are forbidden. Ciphertext length includes the 16-byte GCM tag.

### 11.7 Chunk and Manifest Authentication

For a data record at counter i:

~~~text
chunkAAD =
  ASCII("MajikFile/MJKB/V4/chunk-aad/v1")
  || 0x00
  || metadataDigest[32]
  || U64BE(i)
  || U32BE(ciphertextLength)
~~~

For the final manifest at counter chunkCount:

~~~text
manifestAAD =
  ASCII("MajikFile/MJKB/V4/manifest-aad/v1")
  || 0x00
  || metadataDigest[32]
  || U64BE(chunkCount)
  || U32BE(ciphertextLength)
~~~

Ciphertext length includes the 16-byte authentication tag. The record kind is domain-separated through the different AAD prefix.

The 12-byte nonce for a data chunk or manifest uses the V4 nonce schedule described in §12. The content CEK MUST be fresh per container; record counters MUST NOT wrap or repeat.

### 11.8 Encrypted Final Manifest

Exactly one encrypted final manifest MUST follow all data records. Its record type is 0x02, and its counter equals the number of data chunks.

After decryption, the manifest is one deterministic-CBOR map containing exactly five entries:

| Key | CBOR type | Meaning |
|---:|---|---|
| 0 | Unsigned integer | Manifest schema version; exactly 1 |
| 1 | Unsigned integer | Number of data chunks |
| 2 | Unsigned integer | Original plaintext byte length |
| 3 | Unsigned integer | Total transformed-stream byte length |
| 4 | Byte string, 32 bytes | SHA-256 digest of original, uncompressed plaintext |

Manifest plaintext is limited to 4,096 bytes. Its ciphertext length is 17–4,112 bytes, including the GCM tag.

A reader MUST compare the manifest's chunk count and lengths with the observed stream and MUST independently hash the actual original plaintext. The manifest digest is not a substitute for hashing the bytes being decrypted.

The manifest is mandatory and final. The file MUST end immediately after its encrypted payload. A missing manifest, second manifest, truncated record, invalid or repeated counter, unknown record type, or trailing byte is a terminal error. EOF without a successfully authenticated manifest is never a successful decryption.

### 11.9 Compression

Compression occurs before chunk encryption. If the stream map's compression flag is false, the transformed stream is the original plaintext. If true, the transformed stream MUST be exactly one standard Zstandard frame, without an external dictionary, a second frame, a skippable frame, or trailing bytes.

The manifest's plaintext digest and original size refer to the original, uncompressed bytes. The transformed-stream length refers to the bytes actually supplied to the encrypted chunk writer.

### 11.10 Mode Invariants

- **Shared mode:** 1–33 recipient entries; one CEK; one ciphertext stream; each recipient has an independent authenticated CEK wrapper.
- **Per-recipient mode:** exactly one recipient entry in each output; every output uses an independent container ID, CEK, KEM encapsulation, wrapper nonce, stream nonce base, and ciphertext.
- The owner is an explicit recipient.
- A per-recipient container MUST NOT contain the identities or wrappers of other participants.

The detailed V4 wire contract, including exact key fingerprints and cryptographic transcripts, is maintained in [MJKB_V4_WIRE_SPEC.md](./docs/MJKB_V4_WIRE_SPEC.md).

---

## 12. V4 Key Schedule and Authentication Transcripts

This section summarizes the byte-level V4 cryptographic derivations. All preimages are exact byte concatenations. Implementations MUST NOT replace them with JSON serialization, CBOR serialization, delimiter joining, host-endian integers, or implicit string normalization.

### 12.1 Length Prefixes

- **LP16(x):** a two-byte unsigned big-endian byte length followed by x.
- **LP32(x):** a four-byte unsigned big-endian byte length followed by x.
- Lengths count bytes, not Unicode characters.

### 12.2 KEM Public-Key Fingerprint

The V4 KEM public-key fingerprint is:

~~~text
SHA-256(
  ASCII("MajikFile/MJKB/V4/KEM-PUBLIC-KEY/v1")
  || 0x00
  || LP16(UTF8(kemKeyId))
  || LP32(rawKemPublicKey)
)
~~~

The fingerprint is 32 bytes. For the initial suite, the KEM KeyId is pq:ml-kem-768.

### 12.3 Recipient Wrapping Key

Generate a fresh random 32-byte CEK for the container. For each recipient, encapsulate to the recipient's validated KEM public key and derive a 32-byte wrapping key using HKDF-SHA-256:

- IKM: raw KEM shared-secret bytes.
- Salt: the 16 raw bytes of the container ID.
- Output length: 32 bytes.
- Info:

~~~text
ASCII("MajikFile/MJKB/V4/recipient-wrap-key/v1")
|| 0x00
|| 0x04
|| LP16(UTF8(suiteId))
|| containerId[16]
|| LP16(UTF8(identityFingerprint))
|| LP16(UTF8(identityPublicKey))
|| LP16(UTF8(kemKeyId))
|| kemKeyFingerprint[32]
|| SHA-256(encapsulation)[32]
~~~

The KEM shared secret MUST be used only as HKDF input keying material. It MUST NOT be used directly as an AEAD key.

### 12.4 CEK Wrapper

The wrapper associated data is:

~~~text
wrapperAAD =
  ASCII("MajikFile/MJKB/V4/recipient-wrap-aad/v1")
  || 0x00
  || 0x04
  || LP16(UTF8(suiteId))
  || containerId[16]
  || LP16(UTF8(identityFingerprint))
  || LP16(UTF8(identityPublicKey))
  || LP16(UTF8(kemKeyId))
  || kemKeyFingerprint[32]
  || SHA-256(encapsulation)[32]
  || LP16(UTF8(wrappingAlgorithmId))
~~~

Encrypt the 32-byte CEK with AES-256-GCM using the derived wrapping key, a fresh 12-byte wrapper nonce, and this AAD. Store the 32-byte ciphertext followed by the 16-byte tag.

A wrapper MUST fail authentication if transplanted to another container, suite, recipient identity, KEM key, encapsulation, or wrapping algorithm. Wrapper failure is terminal and MUST NOT reveal whether the cause was a wrong identity, modified metadata, invalid encapsulation, or altered CEK wrapper.

### 12.5 Stream Nonce Schedule

For unsigned 64-bit counter i encoded big-endian:

~~~text
nonce(i) = nonceBase[0..4] || (nonceBase[4..12] XOR U64BE(i))
~~~

Data chunks use counters 0 through chunkCount−1. The final manifest uses counter chunkCount. The first four bytes are unchanged. The last eight bytes are XORed with the counter.

Wrapping nonces are independent 12-byte random values and do not use this content-stream counter schedule.

---

## 13. Parsing, Decryption, and Plaintext Publication

### 13.1 Version Dispatch

A reader MUST:

1. Confirm that the input is long enough to contain the magic bytes and version.
2. Validate the exact MJKB magic.
3. Read the format version at offset 4.
4. Select the corresponding version-specific parser.
5. Reject unsupported versions.
6. Treat a parse or cryptographic failure under the declared version as terminal.

A reader MUST NOT try another version after selecting the declared version. In particular, a V4 parse or authentication failure MUST NOT trigger a legacy JSON reader.

### 13.2 V1/V2 Decryption

A V1/V2 reader parses the bounded JSON payload, recovers the recipient AES key using the legacy single- or group-recipient path, and authenticates/decrypts the complete ciphertext in one AES-256-GCM operation.

Only after the GCM tag succeeds may the implementation decompress the resulting bytes according to that version's compression rules. Applications MUST continue treating V1/V2 metadata as unauthenticated even after a successful body decrypt.

### 13.3 V3 Decryption

A V3 reader validates the JSON payload and stream parameters, recovers the legacy content key, and processes the sequential chunk records. It authenticates each chunk with its derived nonce and AAD, then authenticates and checks the final cleartext manifest.

When compression is enabled, the reader MUST complete decompression and verify the final plaintext byte count and digest. Truncation, counter/length mismatch, failed authentication, missing manifest, or trailing bytes MUST fail the operation.

### 13.4 V4 Decryption

A V4 reader MUST:

1. Validate the fixed header and exact V4 version byte.
2. Bound and read the declared CBOR payload.
3. Decode exactly one deterministic-CBOR schema-1 item.
4. Validate all schema fields, mode invariants, recipient uniqueness, identifiers, and lengths.
5. Resolve the exact suite.
6. Select the recipient by account identity fingerprint and validate the public identity and local KEM public-key fingerprint.
7. Decapsulate and derive the wrapping key.
8. Authenticate and recover the CEK using the exact wrapper AAD.
9. Compute the metadata digest from the exact header and payload bytes.
10. Authenticate and stage sequential chunk records.
11. Authenticate the final encrypted manifest.
12. Verify observed chunk count, transformed-stream length, original plaintext length, decompression completion, and SHA-256 digest.
13. Publish plaintext only after all required checks succeed.

### 13.5 Transactional Publication

Streaming decryption MUST NOT publish partially authenticated plaintext as a successfully decrypted file.

A streaming reader SHOULD write to a quarantined or transactional staging sink. The sink is committed only after the final manifest, digest, size, decompression, and end-of-input checks all pass. On failure, staged plaintext MUST be discarded. Where an atomic commit is unavailable, the API MUST keep the output explicitly incomplete until a final success result is available.

---

## 14. Compatibility and Migration

### 14.1 Reader and Writer Matrix

| Format | Current writer | Current reader | Compatibility role |
|---|---|---|---|
| V1 | None | Yes | Historical whole-buffer files |
| V2 | MajikFile.createV2() | Yes | Explicit legacy whole-buffer output |
| V3 | MajikFile.createV3() and V3 streaming APIs | Yes | Explicit legacy chunk-stream output |
| V4 | MajikFile.create() | Yes | Current default output |

### 14.2 Migration Is Decrypt-and-Re-Encrypt

Migration from V1, V2, or V3 to V4 is a decrypt-and-re-encrypt operation. It is not a version-byte edit or metadata-only rewrite.

A migration MUST:

1. Select the source reader using the source container's declared version.
2. Decrypt and authenticate the source according to that version's rules.
3. For V1/V2, explicitly account for the fact that outer JSON metadata was not bound to the source AES-GCM tag.
4. Create a new V4 container with a fresh container ID, CEK, nonce base, and recipient wrappers.
5. Verify the resulting V4 container before application-level publication.

V4 inputs are already current and MUST NOT be treated as predecessor migration inputs.

### 14.3 Source Signatures and Provenance

A signature associated with a legacy source container is evidence about that source artifact only. Migration to V4 changes the encrypted binary bytes. A source signature MUST NOT be represented as a signature over the new V4 container.

If the application requires a signature over the migrated artifact, it must create and verify a new signature over the new bytes using the separate Majik Signature layer.

### 14.4 Historical Fixtures

A historical compatibility fixture MUST retain its original bytes. Tests MUST NOT fabricate a historical file by changing the version byte of a newer container.

A provenance-backed fixture should record the source SDK/package version, source commit when available, exact byte length, SHA-256 digest, format version, generation source, metadata, recipient count, and test-only decryption material. Test-generated protocol vectors MUST be identified as generated vectors rather than historical release artifacts.

---

## 15. Security Considerations

### 15.1 Metadata Trust

- V1/V2 JSON metadata is not authenticated by the AES-GCM tag. Treat it as untrusted, even when ciphertext decryption succeeds.
- V3 binds the exact JSON payload hash into chunk and manifest authentication. Its manifest is authenticated but visible.
- V4 binds the exact header and CBOR payload through a metadata digest used in authenticated key wrappers and stream records. Its final manifest is encrypted and authenticated.

### 15.2 Recipient Identity and Trust

Possession of an embedded recipient fingerprint or public identity value is not, by itself, proof that the identity belongs to a trusted person or organization. Applications MUST resolve or validate recipient identity through their trusted identity/key-management layer.

The V4 account identity fingerprint and KEM public-key fingerprint have different meanings and derivations. An implementation MUST verify each for its intended purpose.

### 15.3 Nonce and Key Reuse

A fresh CEK MUST be generated for every V4 container. V3/V4 stream counters MUST be unique under their content key. V4 wrapper nonces MUST be independently generated. Implementations MUST fail closed on counter exhaustion and MUST NOT reuse a nonce under the same AES-GCM key.

### 15.4 Error Handling and Secret Lifetimes

Implementations SHOULD avoid exposing distinguishable details for recipient-wrapper authentication failures. KEM shared secrets, CEKs, wrapping keys, and intermediate plaintext buffers SHOULD be best-effort zeroized as soon as they are no longer needed.

Private identity material MUST remain under the control of the recipient's key-management layer. It MUST NOT be copied into container metadata, logs, or remote requests.

### 15.5 Compression and Resource Exhaustion

Compressed input can expand substantially. Readers MUST apply bounded decompression, enforce output limits, and reject malformed, concatenated, or trailing Zstandard data where the version's stream profile forbids it. Authenticated manifest values are consistency checks; they do not authorize unbounded allocation.

### 15.6 No Downgrade Fallback

The format byte is authoritative. Once a parser selects a version, malformed payloads or failed authentication MUST cause rejection. An implementation MUST NOT reinterpret the same bytes as another version in an attempt to make decryption succeed.

### 15.7 Cryptographic Review and Interoperability

A wire specification and implementation test suite do not, by themselves, constitute an independent cryptographic audit. The TypeScript repository publishes the versioned shared corpus at `test/fixtures/mjkb-v4/conformance-vectors.json`; the TypeScript conformance suite consumes those exact bytes. The Rust implementation now provides V4 readers, writers, a version-aware facade, and a native CLI, while consumption of this shared corpus and malformed-input parity remain separate gates. Do not claim byte-for-byte cross-language conformance until both implementations pass the same positive and negative vectors.

---

## 16. Resource Limits

Protocol limits and caller resource policies serve different purposes. A reader MUST enforce the protocol's structural limits and SHOULD apply stricter local limits appropriate to its execution environment.

Important current limits include:

| Item | Legacy V1–V3 | V4 |
|---|---:|---:|
| JSON / CBOR payload | 1 MiB JSON parser ceiling | 4 MiB CBOR maximum |
| Recipients | V1/V2 parser: 1–101 group entries | Shared: 1–33; per-recipient: exactly 1 |
| Filename | V1/V2 parser ceiling: 16 KiB UTF-8; V3 limit is implementation-specific | 1,024 UTF-8 bytes |
| MIME type | V1/V2 parser ceiling: 4 KiB UTF-8; V3 limit is implementation-specific | 255 UTF-8 bytes |
| Chunk size | V3: 64 KiB–8 MiB | Exactly 1 MiB |
| Data chunk count | V3 stream implementation limits apply | At most 2³²−1 |
| Manifest | V3 fixed 56-byte clear manifest plus tag | At most 4,096-byte plaintext encrypted manifest |

V4 also bounds nesting depth to 4, total CBOR items to 4,096, KEM encapsulation length to 65,536 bytes, identity fingerprint and identity public-value UTF-8 lengths to 256 bytes each, and suite/algorithm identifiers to 128 UTF-8 bytes.

V4 uses unsigned 64-bit fields for byte counts. Those field widths do not require an implementation to accept arbitrarily large plaintext. Readers MUST enforce local input, output, transformed-byte, and decompression limits.

The TypeScript in-memory **MajikFile.decrypt()** facade applies a default 100 MiB plaintext ceiling for V4. The composable streaming APIs accept caller-supplied resource ceilings; applications SHOULD set them for untrusted input. An optional decompression expansion-ratio policy does not replace an absolute output-size limit.

---

## 17. MIME Type and File Extension

The canonical file extension is:

~~~text
.mjkb
~~~

The registered media type is:

~~~text
application/vnd.majikah.bundle
~~~

The extension and media type identify the general MJKB container family. They do not identify a particular protocol version; the version byte inside the binary is authoritative.

---

## 18. Reference Constants and Implementation Status

The principal format constants currently used by the TypeScript implementation are:

~~~text
MJKB_MAGIC                 = ASCII "MJKB"
MJKB_VERSION_LEGACY        = 0x01
MJKB_VERSION_V2            = 0x02
MJKB_VERSION_V3            = 0x03
MJKB_VERSION               = 0x04
MJKB_SUPPORTED_VERSIONS    = [0x01, 0x02, 0x03, 0x04]
MJKB_HEADER_LENGTH         = 21 bytes
MJKB_V3_STREAM_SUITE       = "AES-256-GCM-CHUNKED-1"
MJKB_V4_PAYLOAD_SCHEMA     = 1
MJKB_V4_CHUNK_SIZE         = 1,048,576 bytes
MJKB_V4_MAX_PAYLOAD_BYTES  = 4,194,304 bytes
~~~

These names summarize the current implementation and are not a substitute for the exact field definitions above or in the version-specific wire documents.

### 18.1 TypeScript Implementation

The TypeScript SDK writes V4 by default and reads all four protocol versions. The V2 and V3 compatibility writers remain explicit APIs. V1 remains read-only.

### 18.2 Rust and Cross-Language Status

The companion `Majikah/majik-file-rust` repository implements V4 deterministic CBOR, recipient wrapping, authenticated streaming, shared/per-recipient containers, a version-aware public facade, and a native CLI. CI exercises bidirectional TypeScript/Rust CLI cross-decryption for shared and per-recipient cases with compressed and uncompressed content. Both repositories consume the same V4 fixture corpus. These tests establish interoperability for the exercised paths; broader malformed-input parity, provenance-backed historical V1/V2/V3 fixtures, and independent cryptographic review remain open.

An implementation MUST NOT advertise exhaustive cross-language conformance solely because it follows this document or passes generated-container round trips. Claims must identify the exact shared fixtures, positive and negative cases, and CLI interoperability paths exercised by both implementations.

---

## 19. Non-Goals

MJKB is an encrypted file-container format. By itself, it does not provide:

- user authentication, account login, or key recovery;
- public-key trust, identity proofing, or recipient authorization policy;
- a digital signature or non-repudiation claim;
- key storage, private-key persistence, or hardware security module management;
- file upload, synchronization, storage-provider integration, or access-control lists;
- archive extraction, directory traversal rules, or filesystem metadata preservation;
- a guarantee that a recipient's identity is trusted merely because its metadata appears in a container; or
- proof that a file has not been copied, deleted, or replaced outside the container.

Applications may combine MJKB with the separate Majik Key identity layer, Majik Signature detached signatures, trusted timestamping, storage controls, and application-level authorization policies. Those systems retain their own specifications and trust responsibilities.
