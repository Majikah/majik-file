# Majik File

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

![npm](https://img.shields.io/npm/v/@majikah/majik-file) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-file) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-file)](https://badge.socket.dev/npm/package/@majikah/majik-file) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

[![IANA MJKB](https://img.shields.io/badge/IANA-vnd.majikah.bundle-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.bundle)

**Majik File** is a TypeScript library for creating, reading, migrating, and streaming versioned encrypted file containers in the Majik Binary Container format (MJKB).

New files created with MajikFile.create() use **MJKB V4**: deterministic-CBOR metadata, ML-KEM-768 recipient key establishment, HKDF-SHA-256 key derivation, AES-256-GCM authenticated encryption, chunked records, and an authenticated final manifest. Existing MJKB V1–V3 files remain readable.

The published package targets Node.js 22.12 or newer and includes a command-line interface. It does not create accounts, persist keys, upload files, or depend on a storage provider; your application supplies identity material and handles storage.

[![Click here for the full API reference](https://img.shields.io/badge/Click_here_for_the_full_API_reference-EA7F05?style=for-the-badge)](./API_REFERENCE.md)

---

## Install

~~~bash
npm install @majikah/majik-file
~~~

Requires Node.js 22.12 or later. The package is written in TypeScript and publishes declaration files. Installing it also installs the `mjkb` command-line executable.

## Command-line interface

Run the CLI without installing it globally or in the current project:

~~~bash
npx @majikah/majik-file --help
npx @majikah/majik-file encrypt ./report.pdf --key ./owner.mjkkey
npx @majikah/majik-file decrypt ./report.pdf.mjkb --key ./recipient.mjkkey
npx @majikah/majik-file inspect ./report.pdf.mjkb
~~~

You can also install the package in a project and run its local executable with `npx mjkb`, or install it globally to use `mjkb` directly. See the [CLI guide](./CLI_README.md) for each installation method.

The CLI accepts encrypted Majik Key JSON and native `.mjkkey` account files. It supports streaming V4 operations and V1–V3 compatibility reads. See the [CLI guide](./CLI_README.md) for commands, passphrase handling, limits, and security behavior.

[![Full CLI guide](https://img.shields.io/badge/Read_the_Full_CLI_Guide-EA7F05?style=for-the-badge)](./CLI_README.md)

## Quick start

The application supplies public identity material from its trusted key-management layer. The owner is an explicit recipient.

~~~ts
import {
  MajikFile,
  type MajikFileEncryptionIdentity,
} from "@majikah/majik-file";

const owner: MajikFileEncryptionIdentity = {
  publicKey,       // Majik Key account public identity
  fingerprint,     // Majik Key account fingerprint
  mlKemPublicKey,  // ML-KEM-768 public key bytes
};

const file = await MajikFile.create({
  data: new Uint8Array(await sourceFile.arrayBuffer()),
  userId,
  identity: owner,
  originalName: sourceFile.name,
  mimeType: sourceFile.type || undefined,
});

// Store the encrypted binary and metadata record independently.
const encryptedBlob = file.toMJKB();
const record = file.toJSON();
~~~

Decrypt with the recipient's local private identity:

~~~ts
const plaintext = await MajikFile.decrypt(encryptedBlob, {
  fingerprint,
  mlKemSecretKey,
});
~~~

The decryption method returns the complete plaintext in a Uint8Array. For MJKB V4, this in-memory facade enforces a default 100 MiB plaintext limit; pass `maxBytes` to set an explicit application ceiling. Use the streaming namespace for larger, bounded-memory workflows.

## Protocol and compatibility

| Format | New writes | Reads | Notes |
|---|---:|---:|---|
| MJKB V4 | Default | Yes | Deterministic CBOR and authenticated chunk/manifest stream |
| MJKB V3 | Compatibility only | Yes | Versioned chunk-stream format |
| MJKB V2 | Compatibility only | Yes | Legacy whole-buffer format |
| MJKB V1 | No current writer | Yes | Historical format |

Use createV2() or createV3() only when an existing consumer requires those formats. Normal application code should use create().

V1 and V2 authenticate the encrypted body, but their JSON metadata is not bound to the AES-GCM tag. A successful decrypt does not establish that their filename, MIME type, compression fields, or recipient metadata are authentic. Migration reports this limitation in its provenance.

## Streaming

The high-level create() facade returns an instance containing the complete encrypted binary in memory. For bounded-memory V4 processing, use the composable streaming APIs in the exported MJKBV4 namespace. Decryption requires a transactional staging sink; plaintext is committed only after the authenticated final manifest, digest, lengths, decompression, and end-of-input checks succeed. Direct V4 streaming readers require callers to set `maxBytes` for untrusted input; `maxExpansionRatio` is an optional additional compression-bomb policy.

The older encryptReaderToWriter() and decryptReaderToWriter() functions are **MJKB V3 compatibility APIs**, not V4 writers/readers.

## Utilities

The `@majikah/majik-file/utils` subpath provides MajikKey-to-identity conversion, identity normalization, and V1–V3 to V4 migration helpers. It also lets `MajikFile.create()` and migration options accept `MajikKey` instances directly. See the [API reference](./API_REFERENCE.md#majikkey-inputs-and-the-utilities-subpath) for examples and key-lifecycle notes.

## Documentation

- [Developer installation guide](./INSTALLATION_GUIDE.md) — copyable examples for encryption, decryption, 25 separate recipient files, and large-file streaming.
- [API reference](./API_REFERENCE.md) — public classes, identities, migration, signatures, streaming, and advanced exports.
- [Agent instructions](./AGENTS.md) — repository architecture, security constraints, and development rules.
- [Documentation index](./docs/README.md) — protocol, compatibility, handler, and security documents.
- [MJKB V4 wire specification](./docs/MJKB_V4_WIRE_SPEC.md) — exact header, CBOR schema, key schedule, records, and manifest.
- [MJKB V1 legacy specification](./docs/MJKB_V1_LEGACY_SPEC.md) — historical V1 format.
- [Compatibility guide](./docs/COMPATIBILITY.md) — reader support, migration behavior, and fixture provenance.
- [Security review](./docs/SECURITY_REVIEW.md) — implementation boundaries and independent review checklist.
- [Majik Message migration notes](./docs/MAJIK_MESSAGE_MIGRATION.md) — downstream attachment rollout and storage migration guidance.
- [V4 release checklist](./docs/MJKB_V4_RELEASE_CHECKLIST.md) — hardening gates, benchmark rehearsal, and release procedure.
- [Contributing](./CONTRIBUTING.md) — development setup and validation commands.

## Implementation status

The TypeScript facade writes V4 by default and reads V1–V4. The companion Rust SDK now has tested V4 interoperability for shared and per-recipient containers in both directions, including raw and compressed inputs; both repositories consume the same fixture-v3 bytes. See the Rust [interoperability notes](https://github.com/Majikah/majik-file-rust#interoperability) for the tested cases and the [V4 release checklist](./docs/MJKB_V4_RELEASE_CHECKLIST.md) for remaining gates.

Cross-language agreement and green CI do not constitute an independent cryptographic audit. Stable V4 release readiness remains blocked on the independent review and other open gates documented in the [security review](./docs/SECURITY_REVIEW.md) and [V4 release checklist](./docs/MJKB_V4_RELEASE_CHECKLIST.md).

## Contributing

If you want to contribute or help extend support to more platforms or file formats, reach out via email. All contributions are welcome!

---

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

**Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)
**GitHub**: [https://github.com/Majikah](https://github.com/Majikah)
**Project Repository**: [https://github.com/Majikah/majik-file](https://github.com/Majikah/majik-file)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)

