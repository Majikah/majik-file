import { errorMessage, exitCodeFor, CliError } from "./errors.js";
import type { CliResult } from "./types.js";

function jsonStringify(value: unknown): string {
  return JSON.stringify(value, (_key, item: unknown) =>
    typeof item === "bigint" ? item.toString() : item, 2);
}

export function printJsonResult(result: CliResult): void {
  process.stdout.write(jsonStringify(result) + "\n");
}

export function printResult(result: CliResult, stream: "stdout" | "stderr" = "stdout"): void {
  const target = stream === "stderr" ? process.stderr : process.stdout;
  target.write(`${result.ok ? "OK" : "FAILED"}  ${result.command}: ${result.message}\n`);
  for (const [key, value] of Object.entries(result)) {
    if (["ok", "command", "message"].includes(key) || value === undefined) continue;
    target.write(`  ${key}: ${typeof value === "string" ? value : jsonStringify(value)}\n`);
  }
}

export function printFailure(error: unknown, json = false): void {
  const exitCode = exitCodeFor(error);
  const code =
    error instanceof CliError
      ? error.name === "UsageError" ? "USAGE_ERROR" : "CLI_ERROR"
      : typeof error === "object" && error !== null && "code" in error
        ? String((error as { code: unknown }).code)
        : "OPERATION_FAILED";
  const message = errorMessage(error);
  if (json) {
    process.stderr.write(jsonStringify({ ok: false, error: { code, message }, exitCode }) + "\n");
  } else {
    process.stderr.write(`mjkb: ${message}\n`);
  }
  process.exitCode = exitCode;
}
