# Contributing

## Requirements

- Node.js 22.12 or later.
- npm and the repository lockfile.
- Rust stable with the wasm32-unknown-unknown target.
- wasm-pack for building the legacy AES-GCM WASM component.

CI validates Node.js 22 and 24. Rust/WASM tooling is required because the package build and test lifecycle generate the legacy streaming-GCM WASM artifact.

## Setup

~~~bash
git clone https://github.com/Majikah/majik-file.git
cd majik-file
npm ci
~~~

## Local validation

~~~bash
# TypeScript typecheck (pretypecheck builds legacy GCM WASM)
npm run typecheck

# Unit and integration tests (pretest builds legacy GCM WASM)
npm test

# Full package build, including WASM and declaration output
npm run build

# Rust streaming AES-GCM core tests
cargo test --manifest-path rust/legacy-gcm/Cargo.toml
~~~

CI runs typecheck, tests, and build with Node 22 and Node 24. The workflow also installs the Rust WASM target and wasm-pack.

There is currently no dedicated npm lint script. The CI workflow invokes npm run lint --if-present, which does not run a linter unless one is configured.

## Development guidance

- Preserve V1/V2/V3 read compatibility. Add new writes to V4 by default unless an explicitly versioned compatibility API is required.
- Update the normative V4 wire specification before changing wire fields, identifiers, transcripts, nonce schedule, record framing, manifest, or deterministic-CBOR behavior.
- Update API_REFERENCE.md and public JSDoc when exported signatures or behavior change. Keep the README focused on installation, one quick start, and links.
- Update docs/COMPATIBILITY.md when reader behavior, migration, or fixture evidence changes.
- Update docs/SECURITY_REVIEW.md when security boundaries, test evidence, or review gates change.
- Add tests for malformed inputs, resource limits, tampering, downgrade behavior, cancellation, and cleanup when relevant.
- Never describe generated test vectors as historical files from released builds.
- Never describe automated tests, fuzz smoke runs, or internal reviews as an independent security audit.

## Pull requests

Use the repository pull request template. Keep changes scoped, document compatibility impact, and report exact commands and CI evidence. Do not combine a protocol wire change with unrelated API cleanup unless they are inseparable.

## Release script caution

The npm run package script builds the package, bumps the patch version, and pushes a commit and tag. It is not a local validation command; do not run it as part of ordinary development or pull-request checks.
