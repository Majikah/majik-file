#!/usr/bin/env node
/**
 * Majik File command-line interface.
 *
 * The CLI is a thin Node.js adapter around the public Majik File protocol API.
 * It does not implement its own cryptographic primitives.
 */
import { realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { Command } from "commander";

import { printFailure } from "../cli-core/index.js";

const require = createRequire(import.meta.url);
const { version } = require("../../package.json") as { version: string };

export function createCli(): Command {
  return new Command()
    .name("mjkb")
    .description("Create, inspect, validate, migrate, and decrypt Majik Key Binary containers.")
    .version(version, "-V, --version", "Print the CLI version.")
    .showHelpAfterError()
    .showSuggestionAfterError()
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
if (invokedPath) {
  try {
    if (realpathSync(invokedPath) === fileURLToPath(import.meta.url)) {
      runCli().catch((error: unknown) => printFailure(error));
    }
  } catch {
    // Importing this module from tests or another application must not execute it.
  }
}
