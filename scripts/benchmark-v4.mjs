#!/usr/bin/env node
/**
 * Reproducible MJKB V4 end-to-end benchmark.
 *
 * Run after npm run build:
 *   npm run benchmark:v4 -- --large-mib 256 --output benchmark-results/manual.json
 *
 * Small files are measured in memory. Large files use Node file streams and a
 * transactional file staging sink so the benchmark does not buffer plaintext
 * or the complete encrypted container in memory. Compression is disabled to
 * isolate the container's crypto/framing/stream I/O cost; compression behavior
 * is covered by the protocol test suite.
 */
import { createHash } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import {
  mkdir,
  mkdtemp,
  open,
  rename,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { cpus, platform, arch, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { Readable, Writable } from "node:stream";
import { finished } from "node:stream/promises";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import {
  decryptMjkbV4SharedContainer,
  encryptMjkbV4SharedContainer,
} from "../dist/protocol/v4/container.js";

const RECIPIENT_COUNTS = [1, 10, 33];
const SMALL_FILE_SIZES = [
  { label: "small-4KiB", bytes: 4 * 1024 },
  { label: "small-1MiB", bytes: 1024 * 1024 },
];
const MIB = 1024 * 1024;

function parseArgs(argv) {
  let largeMiB = Number(process.env.MJKB_BENCH_LARGE_MIB ?? 64);
  let outputPath;
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--large-mib") {
      largeMiB = Number(argv[++index]);
    } else if (argument.startsWith("--large-mib=")) {
      largeMiB = Number(argument.slice("--large-mib=".length));
    } else if (argument === "--output") {
      outputPath = argv[++index];
    } else if (argument.startsWith("--output=")) {
      outputPath = argument.slice("--output=".length);
    } else {
      throw new Error("Unknown benchmark argument: " + argument);
    }
  }
  if (!Number.isSafeInteger(largeMiB) || largeMiB < 1 || largeMiB > 4096) {
    throw new Error("--large-mib must be an integer between 1 and 4096");
  }
  if (outputPath !== undefined && outputPath.length === 0) {
    throw new Error("--output requires a file path");
  }
  return { largeMiB, outputPath };
}

function makeIdentities(count) {
  const identities = [];
  const started = performance.now();
  for (let index = 0; index < count; index += 1) {
    const pair = ml_kem768.keygen();
    const publicIdentity = {
      fingerprint: "benchmark:recipient-" + index,
      publicKey: "did:majik:benchmark-" + index,
      mlKemPublicKey: pair.publicKey,
    };
    identities.push({
      publicIdentity,
      fullIdentity: {
        ...publicIdentity,
        mlKemSecretKey: pair.secretKey,
      },
    });
  }
  return {
    identities,
    keyGenerationMs: Number((performance.now() - started).toFixed(2)),
  };
}

async function* deterministicSource(totalBytes) {
  let state = 0x4d4a4b42;
  let emitted = 0;
  while (emitted < totalBytes) {
    const length = Math.min(64 * 1024, totalBytes - emitted);
    const chunk = new Uint8Array(length);
    for (let index = 0; index < length; index += 1) {
      state ^= state << 13;
      state ^= state >>> 17;
      state ^= state << 5;
      chunk[index] = state & 0xff;
    }
    emitted += length;
    yield chunk;
  }
}

function containerInput(identities, recipientCount, size) {
  const participants = identities.slice(0, recipientCount);
  return {
    owner: participants[0].publicIdentity,
    recipients: participants.slice(1).map((identity) => identity.publicIdentity),
    file: {
      name: "benchmark-" + recipientCount + "-recipients.bin",
      mimeType: "application/octet-stream",
      originalSize: BigInt(size),
    },
  };
}

function streamOptions(size) {
  return {
    maxBytes: BigInt(size),
    maxTransformedBytes: BigInt(size),
  };
}

function makeHashStaging() {
  const hash = createHash("sha256");
  let bytes = 0;
  let committed = false;
  let aborted = false;
  return {
    sink: {
      write(chunk) {
        hash.update(chunk);
        bytes += chunk.byteLength;
      },
      commit() {
        committed = true;
      },
      abort() {
        aborted = true;
      },
    },
    finish() {
      return {
        bytes,
        sha256: hash.digest("hex"),
        committed,
        aborted,
      };
    },
  };
}

function concatChunks(chunks) {
  const total = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

function hex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function timing(bytes, elapsedMs) {
  const safeElapsed = Math.max(elapsedMs, 0.001);
  return {
    elapsedMs: Number(elapsedMs.toFixed(2)),
    throughputMiBPerSecond: Number(
      ((bytes / MIB / safeElapsed) * 1000).toFixed(2),
    ),
  };
}

function verifyRoundTrip(expectedBytes, encrypted, decrypted, staged) {
  if (!staged.committed || staged.aborted) {
    throw new Error("Benchmark decryption did not commit its staging sink");
  }
  if (staged.bytes !== expectedBytes || decrypted.originalBytes !== BigInt(expectedBytes)) {
    throw new Error("Benchmark plaintext byte count did not match the input");
  }
  const expectedDigest = hex(encrypted.contentDigest);
  if (hex(decrypted.contentDigest) !== expectedDigest || staged.sha256 !== expectedDigest) {
    throw new Error("Benchmark plaintext digest did not match the V4 stream digest");
  }
}

async function benchmarkSmall(identities, recipientCount, size, label) {
  const input = containerInput(identities, recipientCount, size);
  const chunks = [];
  const destination = new WritableStream({
    write(chunk) {
      chunks.push(chunk.slice());
    },
  });

  const encryptStarted = performance.now();
  const encrypted = await encryptMjkbV4SharedContainer(
    deterministicSource(size),
    destination,
    input,
    streamOptions(size),
  );
  const encryptMs = performance.now() - encryptStarted;
  const container = concatChunks(chunks);

  const staging = makeHashStaging();
  const decryptStarted = performance.now();
  const decrypted = await decryptMjkbV4SharedContainer(
    container,
    staging.sink,
    identities[0].fullIdentity,
    streamOptions(size),
  );
  const decryptMs = performance.now() - decryptStarted;
  const staged = staging.finish();
  verifyRoundTrip(size, encrypted, decrypted, staged);

  return {
    kind: label,
    fileBytes: size,
    recipients: recipientCount,
    containerBytes: container.byteLength,
    encrypt: timing(size, encryptMs),
    decrypt: timing(size, decryptMs),
  };
}

async function createFileStaging(stagePath, finalPath) {
  const handle = await open(stagePath, "wx", 0o600);
  const hash = createHash("sha256");
  let bytes = 0;
  let closed = false;
  let committed = false;
  let aborted = false;
  return {
    sink: {
      async write(chunk) {
        if (closed || committed || aborted) {
          throw new Error("Benchmark staging sink is no longer writable");
        }
        let offset = 0;
        while (offset < chunk.byteLength) {
          const result = await handle.write(
            chunk,
            offset,
            chunk.byteLength - offset,
            null,
          );
          if (result.bytesWritten <= 0) {
            throw new Error("Benchmark staging file stopped accepting bytes");
          }
          offset += result.bytesWritten;
        }
        hash.update(chunk);
        bytes += chunk.byteLength;
      },
      async commit() {
        if (closed || committed || aborted) {
          throw new Error("Benchmark staging sink cannot be committed");
        }
        await handle.sync();
        await handle.close();
        closed = true;
        await rename(stagePath, finalPath);
        committed = true;
      },
      async abort() {
        aborted = true;
        if (!closed) {
          await handle.close().catch(() => undefined);
          closed = true;
        }
        await rm(stagePath, { force: true });
      },
    },
    finish() {
      return {
        bytes,
        sha256: hash.digest("hex"),
        committed,
        aborted,
      };
    },
  };
}

async function benchmarkLarge(identities, recipientCount, size) {
  const directory = await mkdtemp(join(tmpdir(), "mjkb-v4-benchmark-"));
  const encryptedPath = join(directory, "encrypted.mjkb");
  const stagedPath = join(directory, "plaintext.staged");
  const plaintextPath = join(directory, "plaintext.bin");
  try {
    const input = containerInput(identities, recipientCount, size);
    const encryptedFile = createWriteStream(encryptedPath, {
      flags: "wx",
      mode: 0o600,
    });
    const destination = Writable.toWeb(encryptedFile);

    const encryptStarted = performance.now();
    const encrypted = await encryptMjkbV4SharedContainer(
      deterministicSource(size),
      destination,
      input,
      streamOptions(size),
    );
    await finished(encryptedFile);
    const encryptMs = performance.now() - encryptStarted;
    const containerBytes = (await stat(encryptedPath)).size;

    const sourceFile = createReadStream(encryptedPath);
    const source = Readable.toWeb(sourceFile);
    const staging = await createFileStaging(stagedPath, plaintextPath);
    const decryptStarted = performance.now();
    const decrypted = await decryptMjkbV4SharedContainer(
      source,
      staging.sink,
      identities[0].fullIdentity,
      streamOptions(size),
    );
    await finished(sourceFile);
    const decryptMs = performance.now() - decryptStarted;
    const staged = staging.finish();
    const plaintextBytes = (await stat(plaintextPath)).size;
    if (plaintextBytes !== size) {
      throw new Error("Large benchmark staging file had an unexpected length");
    }
    verifyRoundTrip(size, encrypted, decrypted, staged);

    return {
      kind: "large-streamed",
      fileBytes: size,
      recipients: recipientCount,
      containerBytes,
      encrypt: timing(size, encryptMs),
      decrypt: timing(size, decryptMs),
    };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

async function main() {
  const { largeMiB, outputPath } = parseArgs(process.argv.slice(2));
  const { identities, keyGenerationMs } = makeIdentities(33);
  const measurements = [];
  const largeBytes = largeMiB * MIB;

  try {
    await benchmarkSmall(identities, 1, 4 * 1024, "warmup");

    for (const file of SMALL_FILE_SIZES) {
      for (const recipientCount of RECIPIENT_COUNTS) {
        measurements.push(
          await benchmarkSmall(
            identities,
            recipientCount,
            file.bytes,
            file.label,
          ),
        );
      }
    }

    for (const recipientCount of RECIPIENT_COUNTS) {
      measurements.push(
        await benchmarkLarge(identities, recipientCount, largeBytes),
      );
    }

    const report = {
      benchmark: "MJKB V4 shared-container round trip",
      generatedAt: new Date().toISOString(),
      node: process.version,
      platform: platform(),
      architecture: arch(),
      cpu: cpus()[0]?.model ?? "unknown",
      keyGenerationMs,
      largeStreamMiB: largeMiB,
      recipientCounts: RECIPIENT_COUNTS,
      compression: "disabled (measures encryption/framing/I/O without zstd)",
      note: "Diagnostic benchmark only; values are not security or release thresholds.",
      measurements,
    };

    const serialized = JSON.stringify(report, null, 2) + "\n";
    if (outputPath) {
      const destination = resolve(outputPath);
      await mkdir(dirname(destination), { recursive: true });
      await writeFile(destination, serialized, { mode: 0o600 });
    }
    process.stdout.write(serialized);
  } finally {
    for (const identity of identities) {
      identity.fullIdentity.mlKemSecretKey.fill(0);
    }
  }
}

main().catch((error) => {
  process.stderr.write(
    (error instanceof Error ? error.stack ?? error.message : String(error)) + "\n",
  );
  process.exitCode = 1;
});
