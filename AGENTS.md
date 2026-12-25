# Agent Instructions

These instructions apply to automated coding agents and contributors working in this repository.

## Project overview

Majik File is a TypeScript ES module package for creating, reading, migrating, and streaming encrypted files in the Majik Binary Container format (MJKB). New containers use MJKB V4 by default. The reader retains V1–V4 compatibility.

The package requires Node.js 22.12 or newer. The TypeScript build and test suite do not require Rust, WebAssembly, or wasm-pack.

## Repository map

- `src/index.ts` defines the public root exports.
- `src/majik-file.ts` contains the high-level `MajikFile` API for in-memory creation, decryption, inspection, serialization, and migration.
- `src/core/` contains shared types, validation, errors, utilities, deterministic CBOR, cryptographic contracts/registries, and stream primitives.
- `src/protocol/` contains version-specific protocol handlers. Keep V1, V2, and V3 compatibility handling separate from the V4 CBOR/container reader.
- `src/protocol/v4/` contains V4 headers, metadata, record framing, recipient key wrapping, container orchestration, and authenticated streaming.
- `src/utils/` contains Majik Key identity conversion and migration helpers.
- `src/cli/` defines the Commander CLI and executable.
- `src/cli-core/` contains CLI file I/O, account loading/unlocking, command operations, result types, and output formatting.
- `test/` contains unit, integration, compatibility, CLI, streaming, and conformance tests.
- `docs/` contains protocol, compatibility, migration, cryptographic-handler, and security-review documents.

## Public API and protocol rules

- Use `MajikFile.create()` for normal new writes. It creates shared-mode MJKB V4 containers.
- Preserve V1–V3 read compatibility. V1 is read-only; V2 and V3 writers are explicit compatibility APIs.
- Read the binary format version from the MJKB header. Do not infer it from an application JSON record's `schema_version`.
- The high-level `MajikFile.create()` and `MajikFile.decrypt()` methods buffer the complete file data. Use the composite `MJKBV4` APIs for bounded-memory streaming.
- The in-memory V4 create/decrypt path has a 100 MiB default limit. Direct streaming readers require the caller to choose an application-appropriate absolute `maxBytes` limit for untrusted input.
- V4 shared mode supports at most 33 participants including the owner. The owner is always an explicit recipient.
- V4 per-recipient outputs are separate containers. Do not confuse distribution of one file to many people with encrypting a different file for each person.
- The CLI V1–V3 compatibility paths have a 128 MiB encrypted-input limit. This CLI-specific limit does not apply to the public V4 streaming API.

## Security-sensitive work

- Never log, serialize, upload, or place private ML-KEM keys, content-encryption keys (CEKs), KEM shared secrets, wrapping keys, or plaintext in metadata.
- Encryption needs recipient public identity and ML-KEM public-key material only. Decryption needs the intended recipient's unlocked local private key.
- Keep identity trust and recipient-authorization decisions in the consuming application. Majik File encrypts to the identities it is given; it does not prove that those identities are trusted.
- V4 streaming decryption must stage plaintext and publish it only after recipient-wrapper authentication, record authentication, final-manifest validation, digest/length checks, decompression finalization, and exact end-of-input checks.
- A streaming decrypt sink must implement `write`, `commit`, and `abort`. On failure or cancellation, discard unpublished plaintext.
- Keep resource ceilings explicit. Do not treat a sender-declared file size as permission to allocate or write unlimited data.
- JavaScript secret cleanup is best-effort. Never promise that garbage-collected copies are securely erased.
- V1/V2 JSON metadata is not authenticated by its AES-GCM body tag. Preserve this distinction when inspecting, validating, or migrating legacy files.
- Inspection and non-authenticated validation are structural operations. Do not describe them as proof of ciphertext integrity or signature validity.
- Encryption does not automatically provide a digital signature or prove recipient identity. Majik Signature is a separate layer.

## CLI guidance

The package publishes one CLI executable named `mjkb`.

Run it without installing the package in the project or globally:

~~~bash
npx @majikah/majik-file --help
npx @majikah/majik-file encrypt ./report.pdf --key ./owner.mjkkey
~~~

After installing the package in a project, use `npx mjkb`. After a global installation, use `mjkb` directly. Do not document `npx mjkb` as the no-install invocation.

Passphrases must never be placed in command-line arguments. Preserve the supported hidden prompt, `MAJIK_FILE_PASSPHRASE`, and `--passphrase-stdin` input paths.

## Documentation rules

- Keep `README.md` focused on the project overview, quick installation, concise CLI and API examples, and links to detailed guides.
- Keep `INSTALLATION_GUIDE.md` beginner-friendly. Explain terms in ordinary language and use exact, copyable examples that match the current public API.
- Keep `CLI_README.md` synchronized with the actual CLI commands, options, defaults, limits, and output behavior.
- Update `API_REFERENCE.md` and public JSDoc when public exports or signatures change.
- Update `MJKB_SPEC.md` and `docs/MJKB_V4_WIRE_SPEC.md` before changing wire fields, identifiers, key schedules, transcripts, nonce schedules, record framing, manifests, or deterministic-CBOR behavior.
- Update `docs/COMPATIBILITY.md` when reader support, migration behavior, or historical-fixture evidence changes.
- Update `docs/SECURITY_REVIEW.md` when security boundaries, implementation evidence, or open review gates change. Do not describe internal tests, fuzz smoke runs, CI, or internal review as an independent cryptographic audit.
- Keep cross-language status statements consistent with the Rust companion repository. State exactly which fixture and CLI interoperability cases are exercised; do not overstate exhaustive conformance.
- Never describe generated test vectors as provenance-backed historical files from released builds.
- Prefer links to detailed guides over copying long reference sections into the README.

## Development and verification

Install dependencies:

~~~bash
npm ci
~~~

Run the relevant checks before reporting changes:

~~~bash
npm run typecheck
npm test
npm run build
npm run release:check
~~~

The repository does not currently define a dedicated lint script. Do not claim lint passed merely because CI invokes `npm run lint --if-present`.

Do not run `npm run package` during ordinary development or pull-request validation. The release script builds the package, bumps the patch version, and pushes a commit and tag.

Keep changes focused. Do not modify generated output under `dist/`, package metadata, lockfiles, release workflows, or the MJKB wire format unless the task explicitly requires it. For documentation-only work, change Markdown files only.

## Pull request expectations

- Summarize user-visible documentation changes and list the affected files.
- State clearly whether source code, package metadata, tests, or workflows changed.
- Report only verification commands actually executed. Distinguish documentation review from runtime verification.
- Preserve security caveats and compatibility notes when simplifying explanations.
