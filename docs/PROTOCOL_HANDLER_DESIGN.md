# MJKB Protocol Handler Architecture

The TypeScript SDK now routes V1, V2, and V3 containers through explicit,
version-scoped protocol handlers under `src/protocol/`.

## Dispatch contract

The dispatcher first validates the `MJKB` magic and reads the single declared
version byte. It selects exactly one handler, then asks that handler to parse
the container and decrypt it. The parser must return the same version that was
selected by dispatch.

Unknown versions fail as unsupported. Invalid magic or an undersized header
fails as a format error. No parsing, authentication, key, or decompression
failure triggers a retry with another version. This prevents an attacker from
turning a declared format failure into implicit downgrade negotiation.

## Version ownership

- **V1** is read-only. It keeps the historical `c` field and MIME-based
  compression inference, plus the existing recipient-key recovery behavior.
- **V2** retains whole-buffer AES-GCM, the explicit `z` compression flag,
  optional `ca` codec identifier, and the explicit `createV2()` compatibility
  writer.
- **V3** retains the chunked streaming reader, per-record authentication, and
  authenticated final manifest.

V1 and V2 currently share a legacy whole-buffer decryption helper because
their cryptographic body and recipient key recovery are compatible. Their
version-specific handlers still validate their own declared version before
calling that helper. V3 remains on its dedicated streaming reader.

The low-level shared header/payload codec remains in `src/core/mjkb-codec.ts`;
version handlers provide the protocol boundary around it. This avoids changing
legacy field parsing or serialized bytes while establishing separate protocol
ownership for subsequent hardening and migration work.

## Current limitations

This scaffolding does not add MJKB V4, CBOR, new crypto adapters, a runtime
suite registry, distribution modes, or CLI operations. Frozen historical
binary fixtures are still required; the current dispatcher tests include
runtime-generated legacy V1/V2 cases and a V3 round-trip, but these are not a
substitute for provenance-backed artifacts from released builds.
