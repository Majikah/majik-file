#!/usr/bin/env node
/**
 * Majik File command-line interface.
 *
 * Usage:
 *   mjkb encrypt ./document.pdf --key ./owner.mjkkey
 *   mjkb inspect ./document.pdf.mjkb
 *
 * Passphrases are supplied by a hidden TTY prompt, MAJIK_FILE_PASSPHRASE,
 * or --passphrase-stdin. They are never accepted as command-line arguments.
 */
import { realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { Command, CommanderError, Option } from "commander";

import {
  UsageError,
  printFailure,
  printJsonResult,
  printResult,
  runDecrypt,
  runEncrypt,
  runInspect,
  runMigrate,
  runValidate,
  runAlgorithms,
  type EncryptOptions,
  type DecryptOptions,
  type InspectOptions,
  type MigrateOptions,
  type ValidateOptions,
} from "../cli-core/index.js";

type RawOptions = Record<string, unknown>;

const require = createRequire(import.meta.url);
const { version } = require("../../package.json") as { version: string };

function parsePositiveInteger(value: string, label: string): number {
  if (!/^[0-9]+$/.test(value)) {
    throw new UsageError(`${label} must be a positive integer.`);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new UsageError(`${label} must be a positive safe integer.`);
  }
  return parsed;
}

function parseConcurrency(value: string): number {
  const parsed = parsePositiveInteger(value, "--concurrency");
  if (parsed > 4) throw new UsageError("--concurrency must be between 1 and 4.");
  return parsed;
}

function bool(options: RawOptions, name: string): boolean {
  return options[name] === true;
}

function optionalString(options: RawOptions, name: string): string | undefined {
  const value = options[name];
  return typeof value === "string" ? value : undefined;
}

function stringArray(options: RawOptions, name: string): string[] {
  const value = options[name];
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
}

function maxBytes(options: RawOptions): number | undefined {
  const value = options.maxBytes;
  if (typeof value !== "string") return undefined;
  return parsePositiveInteger(value, "--max-bytes");
}

async function execute(
  operation: () => Promise<import("../cli-core/types.js").CliResult>,
  json: boolean,
): Promise<void> {
  try {
    const result = await operation();
    if (json) printJsonResult(result);
    else printResult(result);
    process.exitCode = result.ok ? 0 : 1;
  } catch (error) {
    printFailure(error, json);
    return;
  }
}

function buildEncryptOptions(input: string, options: RawOptions): EncryptOptions {
  const distribution = optionalString(options, "distribution") ?? "shared";
  if (distribution !== "shared" && distribution !== "per-recipient") {
    throw new UsageError("--distribution must be shared or per-recipient.");
  }
  return {
    input,
    key: optionalString(options, "key")!,
    recipients: stringArray(options, "recipient"),
    distribution,
    output: optionalString(options, "output"),
    overwrite: bool(options, "overwrite"),
    compress: bool(options, "compress"),
    concurrency: options.concurrency as number | undefined ?? 1,
    maxBytes: maxBytes(options),
    json: bool(options, "json"),
  };
}

/** Exported so tests can exercise the real Commander command tree. */
export function createCli(): Command {
  const program = new Command();
  program
    .name("mjkb")
    .description("Encrypt, decrypt, inspect, validate, and migrate Majik Key Binary containers.")
    .version(version, "-V, --version", "Print the CLI version.")
    .exitOverride()
    .showHelpAfterError()
    .showSuggestionAfterError()
    .addHelpText(
      "after",
      `
Quick start:
  mjkb encrypt ./report.pdf --key ./owner.mjkkey
  mjkb decrypt ./report.pdf.mjkb --key ./recipient.mjkkey
  mjkb inspect ./report.pdf.mjkb
  mjkb validate ./report.pdf.mjkb
  mjkb algorithms

Encryption defaults to MJKB V4 shared-container mode. Use
--distribution per-recipient to create independent outputs. Legacy V1–V3
decrypt and migration use a bounded in-memory compatibility path.

Passphrases are never accepted as arguments:
  MAJIK_FILE_PASSPHRASE  environment variable
  --passphrase-stdin     read the first stdin line

Exit codes: 0 success · 1 operation failure · 2 usage error · 130 cancelled.
`,
    );

  program
    .command("encrypt <input>")
    .description("Encrypt a file into MJKB V4 (shared mode by default).")
    .requiredOption("--key <path>", "Owner Majik Key JSON or .mjkkey account.")
    .option("--recipient <path>", "Additional recipient key; repeat for multiple recipients.", (value, previous: string[]) => [...previous, value], [])
    .addOption(new Option("--distribution <mode>", "Recipient distribution model.")
      .choices(["shared", "per-recipient"])
      .default("shared"))
    .option("-o, --output <path>", "Output file in shared mode, or output directory in per-recipient mode.")
    .option("--overwrite", "Allow replacing existing output files.")
    .option("--compress", "Compress the source stream with the MJKB V4 Zstandard profile.")
    .addOption(new Option("--concurrency <count>", "Parallel per-recipient outputs (1–4).")
      .argParser(parseConcurrency)
      .default(1))
    .option("--max-bytes <bytes>", "Reject input files larger than this many bytes.")
    .option("--json", "Emit machine-readable JSON.")
    .action(async (input: string, options: RawOptions) => {
      const parsed = buildEncryptOptions(input, options);
      await execute(() => runEncrypt(parsed), parsed.json);
    });

  program
    .command("decrypt <input>")
    .description("Decrypt MJKB V1–V4 to a plaintext file.")
    .requiredOption("--key <path>", "Recipient Majik Key JSON or .mjkkey account.")
    .option("-o, --output <path>", "Plaintext output path (defaults to the input filename without .mjkb).")
    .option("--overwrite", "Allow replacing an existing output file.")
    .option("--passphrase-stdin", "Read the account passphrase from the first line of stdin.")
    .option("--max-bytes <bytes>", "Maximum plaintext size; V4 is streamed within this limit.")
    .option("--json", "Emit machine-readable JSON.")
    .action(async (input: string, options: RawOptions) => {
      const parsed: DecryptOptions = {
        input,
        key: optionalString(options, "key")!,
        output: optionalString(options, "output"),
        overwrite: bool(options, "overwrite"),
        passphraseStdin: bool(options, "passphraseStdin"),
        maxBytes: maxBytes(options),
        json: bool(options, "json"),
      };
      await execute(() => runDecrypt(parsed), parsed.json);
    });

  program
    .command("inspect <input>")
    .description("Read container metadata without decrypting or authenticating content.")
    .option("--json", "Emit machine-readable JSON.")
    .action(async (input: string, options: RawOptions) => {
      const parsed: InspectOptions = { input, json: bool(options, "json") };
      await execute(() => runInspect(parsed), parsed.json);
    });

  program
    .command("validate <input>")
    .description("Validate public structure; optionally authenticate using a recipient key.")
    .option("--verify-with <path>", "Unlock this recipient key and fully decrypt into a discard sink.")
    .option("--passphrase-stdin", "Read the account passphrase from the first line of stdin.")
    .option("--max-bytes <bytes>", "Maximum plaintext size for authenticated validation.")
    .option("--json", "Emit machine-readable JSON.")
    .action(async (input: string, options: RawOptions) => {
      const parsed: ValidateOptions = {
        input,
        verifyWith: optionalString(options, "verifyWith"),
        passphraseStdin: bool(options, "passphraseStdin"),
        maxBytes: maxBytes(options),
        json: bool(options, "json"),
      };
      await execute(() => runValidate(parsed), parsed.json);
    });

  program
    .command("migrate <input>")
    .description("Authenticate a legacy MJKB V1–V3 file and re-encrypt it as V4.")
    .requiredOption("--source-key <path>", "Majik Key authorized to decrypt the legacy input.")
    .requiredOption("--target-key <path>", "Public Majik Key identity that owns the new V4 container.")
    .option("--recipient <path>", "Additional target recipient account; repeat for multiple.", (value, previous: string[]) => [...previous, value], [])
    .option("-o, --output <path>", "V4 output path.")
    .option("--overwrite", "Allow replacing the output file.")
    .option("--passphrase-stdin", "Read the source account passphrase from the first line of stdin.")
    .option("--max-bytes <bytes>", "Maximum legacy input/plaintext size for this in-memory migration.")
    .option("--json", "Emit machine-readable JSON.")
    .action(async (input: string, options: RawOptions) => {
      const parsed: MigrateOptions = {
        input,
        sourceKey: optionalString(options, "sourceKey")!,
        targetKey: optionalString(options, "targetKey")!,
        recipients: stringArray(options, "recipient"),
        output: optionalString(options, "output"),
        overwrite: bool(options, "overwrite"),
        passphraseStdin: bool(options, "passphraseStdin"),
        maxBytes: maxBytes(options),
        json: bool(options, "json"),
      };
      await execute(() => runMigrate(parsed), parsed.json);
    });

  program
    .command("algorithms")
    .description("List the cryptographic handlers and protocol suites registered by this build.")
    .option("--json", "Emit machine-readable JSON.")
    .action(async (options: RawOptions) => {
      const json = bool(options, "json");
      await execute(() => runAlgorithms(json), json);
    });

  return program;
}

export async function runCli(argv: readonly string[] = process.argv): Promise<void> {
  try {
    await createCli().parseAsync([...argv]);
  } catch (error) {
    if (error instanceof CommanderError && error.code === "commander.helpDisplayed") {
      return;
    }
    if (error instanceof CommanderError) {
      process.exitCode =
        error.code === "commander.version" ? 0 : 2;
      return;
    }
    throw error;
  }
}

const invokedPath = process.argv[1];
if (invokedPath) {
  try {
    if (realpathSync(invokedPath) === fileURLToPath(import.meta.url)) {
      runCli().catch((error: unknown) => {
        printFailure(error);
      });
    }
  } catch {
    // Importing this module from tests or another application must not execute it.
  }
}
