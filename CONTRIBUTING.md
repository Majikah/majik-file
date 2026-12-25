# Contributing

## Requirements

- Node.js 22.12 or later.
- npm.

The TypeScript package build, tests, and npm publication do not require Rust, a WASM target, or `wasm-pack`.

## Setup

~~~bash
git clone https://github.com/Majikah/majik-file.git
cd majik-file
npm ci
~~~

## Local validation

~~~bash
# TypeScript typecheck
npm run typecheck

# Unit and integration tests
npm test

# Compile the library and the mjkb CLI
npm run build

# Full release rehearsal
npm run release:check
~~~

CI runs typecheck, tests, package build, CLI entrypoint checks, and the V4 benchmark on Node.js 22 and 24.

There is currently no dedicated npm lint script. The CI workflow invokes `npm run lint --if-present`, which does not run a linter unless one is configured.

## Development guidance

- Preserve V1/V2/V3 read compatibility. Add new writes to V4 by default unless an explicitly versioned compatibility API is required.
- V1/V2 are whole-buffer AES-GCM formats. Keep their compatibility decrypt and migration paths bounded by explicit in-memory limits; do not introduce provisional-plaintext streaming without a separately reviewed design.
- V3 retains authenticated chunk-stream compatibility and streaming migration.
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

The current `package.json` does not define an `npm run package` script. Do not rely on older instructions that describe an automatic patch bump and Git push/tag operation. `npm run release:check` is a local validation rehearsal: it builds, typechecks, runs tests, and performs `npm pack --dry-run`; it does not publish a release or create a tag. Publishing and tagging are separate, intentional release steps.


## Repository instructions and developer examples

Read [AGENTS.md](./AGENTS.md) before making repository changes. It records the architecture, protocol boundaries, security rules, and documentation expectations for automated agents and contributors.

Use [INSTALLATION_GUIDE.md](./INSTALLATION_GUIDE.md) as the user-facing source for copyable examples. Keep its examples synchronized with the public exports and current in-memory and streaming limits.
