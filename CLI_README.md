# Majik File CLI

The `mjkb` command is the Node.js command-line interface for inspecting and operating on Majik Key Binary (MJKB) files. It is a thin adapter over the public Majik File APIs; it does not implement separate cryptographic primitives.

## Requirements and installation

- Node.js **22.12 or newer**.
- A local Majik Key account file in encrypted JSON or native `.mjkkey` format.
- A terminal for interactive passphrase entry, or an explicit environment/stdin source for non-interactive use.

### Run without installing the package

The package publishes one executable named `mjkb`. npm can infer this executable from the package's single `bin` entry, so you do not need a global or project installation:

~~~bash
npx @majikah/majik-file --help
npx @majikah/majik-file encrypt ./report.pdf --key ./owner.mjkkey
~~~

npx may ask for permission to download the package into its cache the first time. Add `--yes` before the package name to accept the prompt automatically:

~~~bash
npx --yes @majikah/majik-file --help
~~~

### Install in a project

Install the package as a project dependency:

~~~bash
npm install @majikah/majik-file
~~~

Then `npx mjkb` runs the project's local executable. A global installation is not required:

~~~bash
npx mjkb --help
~~~

### Install globally

Install globally only when you want `mjkb` available on your PATH in every project:

~~~bash
npm install --global @majikah/majik-file
mjkb --help
~~~

The command examples below use `npx @majikah/majik-file` so they work without a prior installation. Replace that prefix with `npx mjkb` for a project installation, or `mjkb` after a global installation.

## Commands

### Encrypt

~~~bash
npx @majikah/majik-file encrypt <input> --key <owner-account> [options]
~~~

Creates an MJKB V4 container. Shared distribution is the default: one ciphertext stream is encrypted once and the content key is wrapped for the owner and each additional recipient.

| Option | Description |
|---|---|
| `--key <path>` | Required owner Majik Key JSON or `.mjkkey` file. |
| `--recipient <path>` | Additional recipient account. Repeat the option to add recipients. |
| `--distribution <mode>` | `shared` (default) or `per-recipient`. |
| `-o, --output <path>` | Output file for shared mode, output directory for per-recipient mode. |
| `--compress` | Apply the MJKB V4 Zstandard streaming profile. |
| `--concurrency <count>` | Per-recipient output concurrency, from 1 to 4. |
| `--max-bytes <bytes>` | Refuse inputs larger than the supplied byte count. |
| `--overwrite` | Allow replacing existing output files. |
| `--json` | Emit machine-readable result JSON. |

Per-recipient distribution creates one independent V4 container for the owner and one for each additional recipient. Each output has its own content key and container-specific cryptographic material. The destination directory defaults to `<absolute-input-path>.recipients`; filenames are derived from recipient fingerprints.

Examples:

~~~bash
# Shared ciphertext; owner is an explicit recipient.
npx @majikah/majik-file encrypt ./report.pdf --key ./owner.mjkkey \
  --recipient ./legal.mjkkey --recipient ./finance.mjkkey

# Independent encrypted output for every participant.
npx @majikah/majik-file encrypt ./report.pdf --key ./owner.mjkkey \
  --recipient ./reviewer.mjkkey \
  --distribution per-recipient --output ./deliveries --compress
~~~

### Decrypt

~~~bash
npx @majikah/majik-file decrypt <input.mjkb> --key <recipient-account> [options]
~~~

Decrypts MJKB V1–V4. MJKB V4 is streamed into a temporary output file beside the destination. On POSIX systems, the file uses owner-only mode (`0600`); on Windows, access is governed by the output directory's inherited ACLs. The file is atomically published only after the recipient wrapper, encrypted records, final manifest, digest, length checks, decompression, and end-of-input checks succeed.

V1–V3 use the existing legacy convenience decrypt path and are limited to **128 MiB of encrypted input** by the CLI. Their plaintext is zeroized after the atomic output write completes.

| Option | Description |
|---|---|
| `--key <path>` | Required recipient Majik Key account. |
| `-o, --output <path>` | Plaintext destination. Defaults to the input filename without the trailing `.mjkb` extension, beside the input file. |
| `--passphrase-stdin` | Read the key passphrase from the first line of stdin. |
| `--max-bytes <bytes>` | Optional maximum plaintext size, including for streamed V4 decryption. |
| `--overwrite` | Allow replacing the destination file. |
| `--json` | Emit machine-readable result JSON. |

### Inspect

~~~bash
npx @majikah/majik-file inspect <input.mjkb> [--json]
~~~

Reads public metadata without requiring a private key or decrypting the content. V4 inspection reads only the fixed header and bounded deterministic-CBOR metadata, so it does not need to buffer the whole container. Legacy V1–V3 inspection is limited to 128 MiB of encrypted input.

Inspection is structural only. It does not authenticate encrypted records, verify the final V4 manifest, or verify an attached MJKS signature. The result reports this boundary explicitly.

### Validate

~~~bash
npx @majikah/majik-file validate <input.mjkb> [--verify-with <recipient-account>] [options]
~~~

Without `--verify-with`, this parses the container's public header/metadata only. It is not proof of ciphertext integrity.

With `--verify-with`, the CLI unlocks the specified recipient key and performs full decryption/authentication. V4 plaintext is streamed into a discard sink and is never written to disk. V1–V3 plaintext is held in memory only for the bounded compatibility check and zeroized afterward.

An attached MJKS signature is reported but **not cryptographically verified** by this command. AEAD authentication and signature verification are separate operations.

| Option | Description |
|---|---|
| `--verify-with <path>` | Optional recipient account used for authenticated decryption. |
| `--passphrase-stdin` | Read the verification key passphrase from stdin. |
| `--max-bytes <bytes>` | Optional plaintext byte limit. |
| `--json` | Emit machine-readable result JSON. |

### Migrate

~~~bash
npx @majikah/majik-file migrate <input.mjkb> --source-key <account> --target-key <account> [options]
~~~

Authenticates and decrypts an MJKB V1–V3 file using the source recipient account, then writes a new MJKB V4 shared container for the target owner and any additional recipients. The original input is not modified.

- `--source-key <path>` is the account authorized to decrypt the existing file and must be unlocked.
- `--target-key <path>` supplies the public identity and ML-KEM-768 public key for the new container; it does not need unlocking.
- `--recipient <path>` may be repeated to include additional V4 recipients.
- `--passphrase-stdin` applies to the source account.
- `-o, --output <path>` selects the new container path.
- `--max-bytes <bytes>` caps the legacy source/decryption input.
- `--overwrite` allows replacing an existing output.
- `--json` emits migration provenance.

This CLI currently uses the in-memory V1–V3 migration API and therefore caps the encrypted input at 128 MiB. The returned provenance distinguishes source authentication and the historical metadata-binding limitations. A preserved source signature is recorded as unverified evidence; it is not copied as a signature over the new V4 container.

### Algorithms

~~~bash
npx @majikah/majik-file algorithms [--json]
~~~

Lists the KEM, AEAD, KDF, hash, compression, and V4 suite handlers registered by the current build, along with the supported container versions and distribution modes. Registry entries describe what this build exposes; the list is not a claim that every reserved or experimental algorithm is enabled.

## Passphrase handling

Passphrases are **never accepted as command-line arguments**. Use one of these sources:

1. `--passphrase-stdin` reads one line from stdin.
2. `MAJIK_FILE_PASSPHRASE` supplies the passphrase from the environment.
3. Otherwise, the CLI asks for it through a hidden terminal prompt.

For example:

~~~bash
# The first line of stdin is the passphrase; it is not echoed by the shell command.
printf '%s\n' "$MAJIK_FILE_PASSPHRASE" | mjkb decrypt ./file.mjkb \
  --key ./recipient.mjkkey --passphrase-stdin
~~~

Avoid putting passphrases directly in shell command text, arguments, or scripts committed to source control. Environment variables can also be exposed to other processes under some operating-system and deployment configurations; use the hidden prompt or a protected secret-delivery mechanism when appropriate.

## File and memory behavior

- File outputs are staged beside their destination. POSIX files use owner-only permissions (`0600`); Windows access is governed by inherited ACLs, so use a destination directory with an appropriate restrictive ACL for sensitive files.
- Existing files are not replaced unless `--overwrite` is explicitly supplied.
- V4 encrypt/decrypt/verify paths use streaming APIs; the decrypt and verify sinks do not publish provisional plaintext.
- V1–V3 inspect/decrypt/migrate use a bounded in-memory compatibility path with a 128 MiB encrypted-input cap.
- Inspect and non-authenticated validate do not prove content integrity.
- Neither inspect nor validate verifies detached MJKS signatures.
- The CLI does not upload files, contact a remote key service, or persist private key material.

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | Command completed successfully. |
| `1` | Operation or I/O failure. |
| `2` | Invalid command syntax or invalid user-supplied option. |
| `130` | User cancellation. |
