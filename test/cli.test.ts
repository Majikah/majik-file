import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createCli } from "../src/cli/index.js";
import {
  createAtomicFileOutput,
  readBytes,
  readPrefix,
  writeAtomicFile,
} from "../src/cli-core/io.js";
import { CliError, UsageError, exitCodeFor } from "../src/cli-core/errors.js";

describe("mjkb CLI command surface", () => {
  it("registers the expected command set under the mjkb executable name", () => {
    const cli = createCli();
    expect(cli.name()).toBe("mjkb");
    expect(cli.commands.map((command) => command.name())).toEqual([
      "encrypt",
      "decrypt",
      "inspect",
      "validate",
      "migrate",
      "algorithms",
    ]);
  });

  it("maps usage errors and cancellation to stable exit codes", () => {
    expect(exitCodeFor(new UsageError("bad option"))).toBe(2);
    expect(exitCodeFor(new CliError("I/O failed"))).toBe(1);
    expect(exitCodeFor({ code: "ABORT_ERR" })).toBe(130);
  });
});

describe("CLI bounded file I/O", () => {
  let directory: string;

  beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), "majik-file-cli-"));
  });

  afterEach(async () => {
    await rm(directory, { recursive: true, force: true });
  });

  it("reads a bounded byte file and an exact prefix range", async () => {
    const path = join(directory, "input.bin");
    await writeFile(path, Uint8Array.of(1, 2, 3, 4, 5));

    expect(await readBytes(path, 5)).toEqual(Uint8Array.of(1, 2, 3, 4, 5));
    expect(await readPrefix(path, 2, 2)).toEqual(Uint8Array.of(3, 4));
    await expect(readBytes(path, 4)).rejects.toThrow(/in-memory limit/);
  });

  it("publishes a complete output atomically", async () => {
    const path = join(directory, "output.bin");
    const output = await createAtomicFileOutput(path, false);
    await output.write(Uint8Array.of(9, 8, 7));
    await output.commit();

    expect(await readFile(path)).toEqual(Buffer.from([9, 8, 7]));
  });

  it.skipIf(process.platform === "win32")(
    "creates output with owner-only POSIX permissions",
    async () => {
      const path = join(directory, "owner-only.bin");
      const output = await createAtomicFileOutput(path, false);
      await output.write(Uint8Array.of(9, 8, 7));
      await output.commit();

      const info = await stat(path);
      expect(info.mode & 0o777).toBe(0o600);
    },
  );

  it("does not replace an existing file without explicit overwrite", async () => {
    const path = join(directory, "existing.bin");
    await writeFile(path, "original");

    const output = await createAtomicFileOutput(path, false);
    await output.write(new TextEncoder().encode("replacement"));
    await expect(output.commit()).rejects.toBeDefined();
    await output.abort();

    expect(await readFile(path, "utf8")).toBe("original");
  });

  it("replaces an existing destination only when overwrite is enabled", async () => {
    const path = join(directory, "replace.bin");
    await writeFile(path, "before");

    await writeAtomicFile(path, new TextEncoder().encode("after"), true);

    expect(await readFile(path, "utf8")).toBe("after");
  });
});
