/**
 * Secret prompts for the mjkb CLI.
 *
 * Passphrases are never accepted as command-line arguments. They may be
 * supplied through MAJIK_FILE_PASSPHRASE, --passphrase-stdin, or a hidden TTY
 * prompt (in that order).
 */
import { createInterface } from "node:readline/promises";
import { CliError, UsageError } from "./errors.js";
import { readStdinLine } from "./io.js";

export const ENV_PASSPHRASE = "MAJIK_FILE_PASSPHRASE";
const MAX_SECRET_CHARS = 4096;

export function isInteractive(): boolean {
  return Boolean(process.stdin.isTTY);
}

export function readHidden(prompt: string): Promise<string> {
  const input = process.stdin;
  if (!input.isTTY || typeof input.setRawMode !== "function") {
    throw new CliError(
      `A terminal prompt is unavailable. Set ${ENV_PASSPHRASE} or use --passphrase-stdin.`,
    );
  }

  return new Promise((resolve, reject) => {
    let value = "";
    let finished = false;

    const cleanup = (): void => {
      if (finished) return;
      finished = true;
      input.removeListener("data", onData);
      input.setRawMode(false);
      input.pause();
      process.stderr.write("\n");
    };

    const onData = (chunk: Buffer | string): void => {
      for (const character of chunk.toString("utf8")) {
        if (character === "\u0003") {
          cleanup();
          reject(new CliError("Operation cancelled.", 130));
          return;
        }
        if (character === "\r" || character === "\n" || character === "\u0004") {
          cleanup();
          resolve(value);
          return;
        }
        if (character === "\u0008" || character === "\u007f") {
          value = value.slice(0, -1);
          continue;
        }
        if (character < " ") continue;
        if (value.length >= MAX_SECRET_CHARS) {
          cleanup();
          reject(new CliError(`Passphrase exceeds ${MAX_SECRET_CHARS} characters.`));
          return;
        }
        value += character;
      }
    };

    try {
      input.setRawMode(true);
      input.resume();
      input.on("data", onData);
      process.stderr.write(prompt);
    } catch (error) {
      cleanup();
      reject(error);
    }
  });
}

function validatePassphrase(value: string): string {
  if (value.length === 0) throw new UsageError("Passphrase must not be empty.");
  if (value.length > MAX_SECRET_CHARS) {
    throw new CliError(`Passphrase exceeds ${MAX_SECRET_CHARS} characters.`);
  }
  return value;
}

export async function getPassphrase(passphraseStdin = false): Promise<string> {
  if (passphraseStdin) {
    const value = await readStdinLine(MAX_SECRET_CHARS * 4);
    return validatePassphrase(value);
  }

  const fromEnv = process.env[ENV_PASSPHRASE];
  if (fromEnv) return validatePassphrase(fromEnv);

  if (!isInteractive()) {
    throw new CliError(
      `A passphrase is required. Set ${ENV_PASSPHRASE} or pipe one line with --passphrase-stdin.`,
    );
  }

  return validatePassphrase(await readHidden("Majik Key passphrase: "));
}

export async function confirmDestructive(message: string, yes: boolean): Promise<void> {
  if (yes) return;
  if (!isInteractive()) {
    throw new UsageError(`${message} Re-run with --yes to confirm in a non-interactive session.`);
  }
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    const answer = await rl.question(`${message} Continue? [y/N] `);
    if (answer.trim().toLowerCase() !== "y") throw new CliError("Operation cancelled.", 130);
  } finally {
    rl.close();
  }
}
