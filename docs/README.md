# Documentation

This directory contains protocol, compatibility, cryptographic-handler, and security-review material.

| Document | Purpose |
|---|---|
| [MJKB V4 Wire Specification](./MJKB_V4_WIRE_SPEC.md) | Normative V4 byte layout, deterministic-CBOR profile, suite, key schedule, records, and manifest. |
| [MJKB V1 Legacy Specification](./MJKB_V1_LEGACY_SPEC.md) | Historical V1 JSON/binary format retained for compatibility work. |
| [Compatibility](./COMPATIBILITY.md) | V1–V4 reader behavior, migration, legacy metadata integrity, and fixture provenance. |
| [Majik Message migration notes](./MAJIK_MESSAGE_MIGRATION.md) | Integration guidance for downstream Majik Message and MajikMessageFile consumers. |
| [V4 Release Checklist](./MJKB_V4_RELEASE_CHECKLIST.md) | Release gates, benchmark rehearsal, artifact checks, and version/tag procedure. |
| [Cryptographic Handler Contracts](./CRYPTO_HANDLER_CONTRACTS.md) | Public KEM, AEAD, KDF, hash, compression, and suite extension contracts. |
| [Security Review](./SECURITY_REVIEW.md) | Current implementation boundaries, threat considerations, and independent review checklist. |

The user-facing API is documented in the root [API_REFERENCE.md](../API_REFERENCE.md). Start with the root [README](../README.md) for installation and the minimal create/decrypt workflow.


For application developers, start with the root [INSTALLATION_GUIDE.md](../INSTALLATION_GUIDE.md) for complete TypeScript/Node.js examples and the root [CLI_README.md](../CLI_README.md) for command-line usage. Repository contributors and automated agents should also read [AGENTS.md](../AGENTS.md).
