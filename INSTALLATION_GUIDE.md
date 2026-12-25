# Developer Installation and Usage Guide

This guide shows how to add Majik File to a Node.js application and use it to encrypt, decrypt, and distribute files. The examples use the public TypeScript API and the existing MJKB V4 implementation.

## 1. Before you start

You need:

- Node.js 22.12 or newer.
- npm.
- A Majik Key account for the owner and each recipient.
- An existing key-management flow in your application that can provide those accounts.

Majik File handles the encrypted file container. It does not create user accounts, load or save private keys, unlock accounts, upload files, or decide which people should be trusted. Your application remains responsible for those parts.

## 2. Install the package

Install Majik File in your application:

~~~bash
npm install @majikah/majik-file
~~~

If your application also imports Majik Key types or uses Majik Key directly, install it as a direct dependency:

~~~bash
npm install @majikah/majik-file @majikah/majik-key
~~~

Import the public API:

~~~ts
import {
  MajikFile,
  MJKBV4,
  majikKeyToEncryptionIdentity,
  majikKeyToRecipient,
  majikKeyToDecryptionIdentity,
} from "@majikah/majik-file";

import type { MajikKey } from "@majikah/majik-key";
~~~

The package is published as an ES module and includes TypeScript declarations.

## 3. Prepare the keys

Your application obtains the owner's and recipients' Majik Key instances from its existing key-management layer. The examples below accept those instances as function arguments. This keeps account loading and passphrase handling inside your application.

Convert an account into the public identity used for encryption:

~~~ts
const ownerIdentity = majikKeyToEncryptionIdentity(ownerKey);
const recipient = majikKeyToRecipient(recipientKey);
~~~

Encryption only needs public identity material. The owner and recipient Majik Key accounts may be locked while creating a file.

To decrypt, the intended recipient must have their account unlocked:

~~~ts
const decryptIdentity = majikKeyToDecryptionIdentity(recipientKey);
~~~

The decryption identity contains private ML-KEM key material. Keep it local. Do not put it in a database record, file metadata, logs, or a request sent to another service. Lock the account through your key-management layer when its work is complete.

The application-level `userId` passed to `MajikFile.create()` is a record owner identifier. It is not a replacement for a Majik Key public identity or fingerprint.

## 4. Encrypt one file

The normal create method is the easiest way to encrypt an ordinary-sized file. It writes MJKB V4 by default. The owner is always included as a recipient; the `recipients` array adds other people who can decrypt the file.

This Node.js example reads a file, encrypts it, and saves the resulting `.mjkb` container:

~~~ts
import { readFile, writeFile } from "node:fs/promises";
import { basename } from "node:path";

import {
  MajikFile,
  majikKeyToEncryptionIdentity,
  majikKeyToRecipient,
} from "@majikah/majik-file";
import type { MajikKey } from "@majikah/majik-key";

export async function encryptFile(
  sourcePath: string,
  destinationPath: string,
  ownerUserId: string,
  ownerKey: MajikKey,
  recipientKey: MajikKey,
): Promise<void> {
  const sourceBytes = new Uint8Array(await readFile(sourcePath));

  const encryptedFile = await MajikFile.create({
    data: sourceBytes,
    userId: ownerUserId,
    identity: majikKeyToEncryptionIdentity(ownerKey),
    recipients: [majikKeyToRecipient(recipientKey)],
    originalName: basename(sourcePath),
  });

  const metadataRecord = encryptedFile.toJSON();
  const encryptedBlob = encryptedFile.toMJKB();
  const encryptedBytes = new Uint8Array(await encryptedBlob.arrayBuffer());

  // "wx" prevents this example from replacing an existing destination.
  await writeFile(destinationPath, encryptedBytes, { flag: "wx" });
  await writeFile(
    destinationPath + ".json",
    JSON.stringify(metadataRecord, null, 2),
    { flag: "wx" },
  );
}
~~~

Call the function with Majik Key accounts supplied by your application:

~~~ts
await encryptFile(
  "./documents/report.pdf",
  "./encrypted/report.pdf.mjkb",
  applicationUserId,
  ownerKey,
  recipientKey,
);
~~~

The function saves two separate artifacts: the encrypted binary returned by `toMJKB()` and the metadata-only record returned by `toJSON()`. Store them using the storage arrangement chosen by your application. The metadata record does not contain the encrypted binary or private keys.

## 5. Decrypt one file

The recipient must unlock their own Majik Key account before decrypting. The result is returned as bytes, so your application can save it, display it, or pass it to another operation.

~~~ts
import { readFile, writeFile } from "node:fs/promises";

import {
  MajikFile,
  majikKeyToDecryptionIdentity,
} from "@majikah/majik-file";
import type { MajikKey } from "@majikah/majik-key";

export async function decryptFile(
  sourcePath: string,
  destinationPath: string,
  recipientKey: MajikKey,
): Promise<void> {
  const encryptedBytes = new Uint8Array(await readFile(sourcePath));

  // recipientKey must already be unlocked.
  const plaintext = await MajikFile.decrypt(
    encryptedBytes,
    majikKeyToDecryptionIdentity(recipientKey),
  );

  await writeFile(destinationPath, plaintext, { flag: "wx" });
}
~~~

The in-memory create and decrypt methods hold the complete file data in memory. The in-memory creation API has a default 100 MiB file-size limit, and the V4 in-memory decrypt method has a default 100 MiB plaintext limit. Set an explicit limit that matches your application's memory policy:

~~~ts
const plaintext = await MajikFile.decrypt(
  encryptedBytes,
  majikKeyToDecryptionIdentity(recipientKey),
  { maxBytes: 100 * 1024 * 1024 },
);
~~~

Use the streaming API below for files that should not be loaded entirely into memory.

## 6. Encrypt 25 different files for 25 different people (different input per person)

When each person should receive a different file, create a separate container for each file-and-person pair. Do not put all 25 recipients into one shared container in this case: a shared container is for one file that every listed recipient is allowed to decrypt.

This example expects recipient keys in the same order as files named `person-01.pdf` through `person-25.pdf`. It processes them one at a time, so it does not keep all 25 plaintext files in memory together.

~~~ts
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { basename } from "node:path";

import {
  MajikFile,
  majikKeyToEncryptionIdentity,
  majikKeyToRecipient,
} from "@majikah/majik-file";
import type { MajikKey } from "@majikah/majik-key";

export async function encrypt25IndividualFiles(
  ownerUserId: string,
  ownerKey: MajikKey,
  recipientKeys: readonly MajikKey[],
): Promise<void> {
  if (recipientKeys.length !== 25) {
    throw new Error("Exactly 25 recipient keys are required.");
  }

  const ownerIdentity = majikKeyToEncryptionIdentity(ownerKey);
  await mkdir("./encrypted", { recursive: true });

  for (let index = 0; index < recipientKeys.length; index += 1) {
    const number = String(index + 1).padStart(2, "0");
    const sourcePath = "./files/person-" + number + ".pdf";
    const destinationPath = "./encrypted/person-" + number + ".pdf.mjkb";
    const recipientKey = recipientKeys[index];

    if (!recipientKey) {
      throw new Error("Missing recipient key at index " + index);
    }

    const sourceBytes = new Uint8Array(await readFile(sourcePath));
    const encryptedFile = await MajikFile.create({
      data: sourceBytes,
      userId: ownerUserId,
      identity: ownerIdentity,
      recipients: [majikKeyToRecipient(recipientKey)],
      originalName: basename(sourcePath),
      mimeType: "application/pdf",
    });

    const encryptedBlob = encryptedFile.toMJKB();
    const encryptedBytes = new Uint8Array(await encryptedBlob.arrayBuffer());
    await writeFile(destinationPath, encryptedBytes, { flag: "wx" });
  }
}
~~~

The owner and the matching person are the only recipients added to each output. The owner remains an explicit recipient as required by V4. Use the streaming workflow later in this guide for any individual file that is too large for the in-memory method.

### When one file should become a separate encrypted file for each person

There is a built-in option for this different use case: `--distribution per-recipient`. It takes **one input file** and creates one independently encrypted container for each participant. It does not accept a different source file for each recipient.

For example, this command distributes the same announcement to the owner and 24 other people, producing 25 separate encrypted containers. Add `--recipient` once for each of the 24 additional accounts:

~~~bash
npx @majikah/majik-file encrypt ./files/announcement.pdf \
  --key ./owner.mjkkey \
  --recipient ./person-02.mjkkey \
  --recipient ./person-03.mjkkey \
  --recipient ./person-04.mjkkey \
  --recipient ./person-05.mjkkey \
  --recipient ./person-06.mjkkey \
  --recipient ./person-07.mjkkey \
  --recipient ./person-08.mjkkey \
  --recipient ./person-09.mjkkey \
  --recipient ./person-10.mjkkey \
  --recipient ./person-11.mjkkey \
  --recipient ./person-12.mjkkey \
  --recipient ./person-13.mjkkey \
  --recipient ./person-14.mjkkey \
  --recipient ./person-15.mjkkey \
  --recipient ./person-16.mjkkey \
  --recipient ./person-17.mjkkey \
  --recipient ./person-18.mjkkey \
  --recipient ./person-19.mjkkey \
  --recipient ./person-20.mjkkey \
  --recipient ./person-21.mjkkey \
  --recipient ./person-22.mjkkey \
  --recipient ./person-23.mjkkey \
  --recipient ./person-24.mjkkey \
  --recipient ./person-25.mjkkey \
  --distribution per-recipient \
  --output ./deliveries \
  --concurrency 4 \
  --json
~~~

The command writes one `.mjkb` file per participant into `./deliveries`. Its JSON result includes an `outputs` array with each file's path, recipient fingerprint, and byte counts. Use `--concurrency` to choose between one and four simultaneous outputs.

The owner is always included. In this example, the owner plus 24 additional recipients means 25 outputs. Supplying 25 additional recipients would produce 26 outputs.

**Why the earlier loop is still needed for 25 different source files:** the CLI accepts one input path. The SDK's `encryptMjkbV4PerRecipientDistribution()` helper also creates separate outputs from a common source: its `sourceFactory` is called for each participant, and it checks that every output has the same original-file digest. If the source bytes differ between participants, the operation fails. For a different input file assigned to each person, pair each file with its intended recipient as in the first example above.

### One file shared with 25 people

When all 25 people should receive the same file, create one shared container instead. The owner is included automatically, so 25 additional recipients fit within the V4 limit of 33 total participants.

~~~ts
const encryptedFile = await MajikFile.create({
  data: sourceBytes,
  userId: ownerUserId,
  identity: majikKeyToEncryptionIdentity(ownerKey),
  recipients: recipientKeys.map(majikKeyToRecipient),
  originalName: "announcement.pdf",
  mimeType: "application/pdf",
});
~~~

This creates one encrypted content stream with a separate authenticated key wrapper for each authorized person. It does not create 25 different files.

## 7. Encrypt a large file without loading it all into memory

For large files, use the composite MJKB V4 streaming API. It reads from disk and writes the encrypted container to another stream. It processes bounded chunks instead of assembling the complete plaintext and encrypted file in memory.

The example writes to a temporary file in the destination directory. It publishes the completed container only after encryption succeeds. The hard-link step also prevents replacing an existing destination on file systems that support hard links.

~~~ts
import { createReadStream, createWriteStream } from "node:fs";
import { randomUUID } from "node:crypto";
import { link, mkdir, rm, stat } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { Readable, Writable } from "node:stream";
import { finished } from "node:stream/promises";

import {
  MJKBV4,
  majikKeyToEncryptionIdentity,
  majikKeyToRecipient,
} from "@majikah/majik-file";
import type { MajikKey } from "@majikah/majik-key";

export async function encryptLargeFile(
  sourcePath: string,
  destinationPath: string,
  mimeType: string,
  ownerKey: MajikKey,
  recipientKey: MajikKey,
): Promise<void> {
  await mkdir(dirname(destinationPath), { recursive: true });

  const sourceInfo = await stat(sourcePath, { bigint: true });
  const temporaryPath = join(
    dirname(destinationPath),
    "." + basename(destinationPath) + "." + randomUUID() + ".part",
  );

  const output = createWriteStream(temporaryPath, {
    flags: "wx",
    mode: 0o600,
  });

  try {
    const source = Readable.toWeb(
      createReadStream(sourcePath),
    ) as ReadableStream<Uint8Array>;

    const destination = Writable.toWeb(output) as WritableStream<Uint8Array>;

    await MJKBV4.encryptMjkbV4SharedContainer(
      source,
      destination,
      {
        owner: majikKeyToEncryptionIdentity(ownerKey),
        recipients: [majikKeyToRecipient(recipientKey)],
        file: {
          name: basename(sourcePath),
          mimeType,
          originalSize: sourceInfo.size,
        },
      },
      {
        maxBytes: sourceInfo.size,
        compressionApplied: false,
      },
    );

    await finished(output);
    await link(temporaryPath, destinationPath);
    await rm(temporaryPath, { force: true });
  } catch (error) {
    output.destroy();
    await finished(output).catch(() => undefined);
    await rm(temporaryPath, { force: true });
    throw error;
  }
}
~~~

Set `compressionApplied: true` when compression is useful for your files. Already-compressed formats such as JPEG, MP4, ZIP, and many PDFs usually gain little from additional compression, so `false` is a sensible default for those files. The source size is declared as a `bigint` and checked against the bytes actually read; if the source changes while it is being encrypted, the operation fails.

The temporary file is created beside the final destination so both paths are on the same file system. The output directory must permit file creation and hard links. On POSIX systems, the temporary file is created with owner-only permissions. On Windows, access follows the destination directory's inherited ACLs. If your storage system does not support hard links, use its own atomic, no-overwrite publish operation.

## 8. Decrypt a large file with transactional output

Streaming decryption must not expose partially authenticated plaintext as a completed file. The sink below writes to a private staging file and publishes it only when the V4 reader calls `commit()` after checking the recipient wrapper, encrypted records, final manifest, digest, lengths, decompression, and end of input.

~~~ts
import { createReadStream, createWriteStream } from "node:fs";
import {
  link,
  mkdir,
  mkdtemp,
  rm,
} from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { Readable } from "node:stream";
import { finished } from "node:stream/promises";

import {
  MJKBV4,
  majikKeyToDecryptionIdentity,
} from "@majikah/majik-file";
import type { MajikKey } from "@majikah/majik-key";

async function createTransactionalFileSink(outputPath: string) {
  const outputDirectory = dirname(outputPath);
  await mkdir(outputDirectory, { recursive: true });

  const stagingDirectory = await mkdtemp(
    join(outputDirectory, "." + basename(outputPath) + "-"),
  );
  const stagingPath = join(stagingDirectory, basename(outputPath));
  const output = createWriteStream(stagingPath, {
    flags: "wx",
    mode: 0o600,
  });

  let committed = false;

  return {
    async write(bytes: Uint8Array): Promise<void> {
      await new Promise<void>((resolve, reject) => {
        output.write(bytes, (error) => {
          if (error) reject(error);
          else resolve();
        });
      });
    },

    async commit(): Promise<void> {
      output.end();
      await finished(output);

      // link() fails when outputPath already exists; it does not overwrite it.
      await link(stagingPath, outputPath);
      committed = true;
      // The final file is published. A leftover private staging directory is safe to clean up later.
      await rm(stagingDirectory, { recursive: true, force: true }).catch(() => undefined);
    },

    async abort(_reason: unknown): Promise<void> {
      if (committed) return;

      output.destroy();
      await finished(output).catch(() => undefined);
      await rm(stagingDirectory, { recursive: true, force: true });
    },
  };
}

export async function decryptLargeFile(
  sourcePath: string,
  destinationPath: string,
  recipientKey: MajikKey,
): Promise<void> {
  const source = Readable.toWeb(
    createReadStream(sourcePath),
  ) as ReadableStream<Uint8Array>;

  const staging = await createTransactionalFileSink(destinationPath);

  await MJKBV4.decryptMjkbV4SharedContainer(
    source,
    staging,
    majikKeyToDecryptionIdentity(recipientKey),
    {
      // Choose the largest plaintext your application is willing to store.
      maxBytes: 50n * (1024n ** 3n),
    },
  );
}
~~~

The recipient account must be unlocked before calling this function. For a per-recipient container, call `decryptMjkbV4PerRecipientContainer()` instead of `decryptMjkbV4SharedContainer()`. The selected reader must match the container's distribution mode.

Choose `maxBytes` based on your application's storage and resource policy. The streaming API does not choose a universal output limit for you. When accepting compressed, untrusted files, you may also set `maxTransformedBytes` and `maxExpansionRatio` as additional limits. Keep an absolute `maxBytes` ceiling in place.

## 9. Shared and per-recipient delivery

Majik File supports two ways to distribute a V4 file:

| Mode | What is created | When to use it |
|---|---|---|
| Shared | One encrypted stream with one authenticated key wrapper per participant. | Several people may all access the same file. |
| Per-recipient | A separate encrypted container, content key, and ciphertext stream for each participant. | Each output must be isolated and must not reveal the other recipients. |

The in-memory `MajikFile.create()` method creates shared containers. For large-file fan-out of the same file, use `MJKBV4.encryptMjkbV4PerRecipientDistribution()`. It requires a fresh source and a distinct destination for each output, plus a `cleanupOutput` callback so completed outputs can be removed if a later recipient fails. It checks that every source factory produced the same plaintext bytes. The operation supports at most 33 participants including the owner and at most four simultaneous outputs.

## 10. Important safety and storage notes

- New files are MJKB V4. Existing MJKB V1–V3 files remain readable. V2 and V3 writers are compatibility options; V1 has no current writer.
- File names, MIME types, and the recipient list are public container metadata. Do not place secrets in them.
- Encryption uses recipients' public ML-KEM material. Decryption requires the intended recipient's local private ML-KEM key.
- Majik File does not decide whether a recipient is trustworthy. Your application must validate identities and permissions before encrypting for them.
- Encryption does not automatically sign a file. Use the separate Majik Signature API when a digital signature is required, and verify signatures independently.
- V1 and V2 authenticate the encrypted body, but their JSON metadata is not bound to the AES-GCM authentication tag. Treat legacy names, MIME types, and recipient metadata as untrusted until checked against a trusted application record.
- JavaScript memory cleanup is best-effort. Do not claim that garbage-collected copies of private key material are guaranteed to be erased.
- Do not publish staged plaintext from a streaming decrypt operation before its commit step succeeds.

## 11. Command-line quick reference

You can run the CLI without installing it globally or in the current project:

~~~bash
npx @majikah/majik-file --help
npx @majikah/majik-file encrypt ./report.pdf --key ./owner.mjkkey
npx @majikah/majik-file decrypt ./report.pdf.mjkb --key ./recipient.mjkkey
~~~

For all command options, passphrase handling, legacy limits, inspection, validation, and migration, see [CLI_README.md](./CLI_README.md).

## 12. Further reading

- [README](./README.md) — project overview and short quick start.
- [API reference](./API_REFERENCE.md) — public classes, types, migration, signatures, and streaming APIs.
- [CLI guide](./CLI_README.md) — all CLI commands and operational behavior.
- [MJKB V4 wire specification](./docs/MJKB_V4_WIRE_SPEC.md) — exact V4 binary format.
- [Compatibility guide](./docs/COMPATIBILITY.md) — V1–V4 reading and migration behavior.
- [Security review](./docs/SECURITY_REVIEW.md) — implementation boundaries and open security-review gates.
- [Contributing guide](./CONTRIBUTING.md) — local development and validation.
