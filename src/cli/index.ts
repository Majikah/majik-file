#!/usr/bin/env node
/**
 * Majik File command-line interface.
 *
 * The CLI is intentionally a thin adapter around the public Majik File API.
 * It must not implement cryptographic primitives or persist private key
 * material outside the caller's explicit local key files.
 */

import { createRequire } from "node:module";
import { Command } from "commander";

const require = createRequire(import.meta.url);
const { version } = require("../../package.json") as { version: string };

export function createCli(): Command {
  return new Command()
    .name("mjkb")
    .description("Create, inspect, validate, migrate, and decrypt Majik Key Binary containers.")
    .version(version, "-V, --version", "Print the CLI version.")
    .showHelpAfterError()
    .addHelpText(
      "after",
      `
Examples:
  mjkb --help
  mjkb --version

Use "mjkb <command> --help" for command-specific options.
`,
    );
}

export async function runCli(argv: readonly string[] = process.argv): Promise<void> {
  await createCli().parseAsync([...argv]);
}

const invokedPath = process.argv[1];
if (invokedPath && createRequire(import.meta.url).resolve("./index.js") === invokedPath) {
  runCli().catch((error: unknown) => {
    const message = error instanceof Error ? error.message : "Unknown CLI error";
    process.stderr.write(`mjkb: ${message}\n`);
    process.exitCode = 1;
  });
}
