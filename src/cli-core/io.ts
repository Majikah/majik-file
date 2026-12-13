/**
 * Bounded Node.js filesystem helpers and transactional output staging.
 *
 * Secret-bearing output uses owner-only POSIX mode bits (0600 for files and
 * 0700 for directories) where supported. On Windows, Node.js does not apply
 * POSIX permission bits; access is governed by inherited filesystem ACLs.
 * Existing destinations are never replaced unless --overwrite is explicitly passed.
 */
import { randomUUID } from "node:crypto";
import {
  link,
  mkdir,
  open,
  rename,
  rm,
  stat,
  unlink,
  type FileHandle,
} from "node:fs/promises";
import { createReadStream } from "node:fs";
import { dirname, extname, resolve, sep } from "node:path";

import { CliError } from "./errors.js";

export const MAX_CLI_BUFFER_BYTES = 128 * 1024 * 1024;
export const MAX_CLI_KEY_BYTES = 16 * 1024 * 1024 + 128;
export const MAX_CLI_STDIN_LINE_BYTES = 16 * 1024;

export function resolveCliPath(path: string): string {
  if (typeof path !== "string" || path.trim() === "") {
    throw new CliError("A non-empty file path is required.");
  }
  return resolve(process.cwd(), path);
}

export async function fileInfo(path: string): Promise<{ size: number; isFile: boolean }> {
  try {
    const info = await stat(resolveCliPath(path));
    return { size: info.size, isFile: info.isFile() };
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    throw new CliError(
      code === "ENOENT"
        ? `Input file not found: "${path}".`
        : `Cannot inspect "${path}": ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

/** Read one regular file into memory only when it fits the caller's hard limit. */
export async function readBytes(
  path: string,
  maxBytes = MAX_CLI_BUFFER_BYTES,
): Promise<Uint8Array> {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) {
    throw new CliError("The configured input byte limit is invalid.");
  }

  const absolute = resolveCliPath(path);
  let handle: FileHandle | undefined;
  try {
    handle = await open(absolute, "r");
    const info = await handle.stat();
    if (!info.isFile()) throw new CliError(`Cannot read "${path}": expected a regular file.`);
    if (!Number.isSafeInteger(info.size) || info.size < 0 || info.size > maxBytes) {
      throw new CliError(
        `Input "${path}" exceeds the ${maxBytes}-byte in-memory limit. Use a streaming operation where supported.`,
      );
    }

    const buffer = Buffer.alloc(info.size);
    let offset = 0;
    while (offset < info.size) {
      const { bytesRead } = await handle.read(buffer, offset, info.size - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    return new Uint8Array(buffer.subarray(0, offset));
  } catch (error) {
    if (error instanceof CliError) throw error;
    throw new CliError(
      `Cannot read "${path}": ${(error as NodeJS.ErrnoException).code === "ENOENT"
        ? "file not found"
        : error instanceof Error ? error.message : String(error)}`,
      1,
      { cause: error },
    );
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

/** Read exactly a bounded byte range without loading the rest of a large file. */
export async function readPrefix(
  path: string,
  length: number,
  position = 0,
): Promise<Uint8Array> {
  if (!Number.isSafeInteger(length) || length < 0 ||
      !Number.isSafeInteger(position) || position < 0) {
    throw new CliError("Invalid file prefix range.");
  }
  const handle = await open(resolveCliPath(path), "r");
  try {
    const output = Buffer.alloc(length);
    let offset = 0;
    while (offset < length) {
      const { bytesRead } = await handle.read(output, offset, length - offset, position + offset);
      if (bytesRead === 0) throw new CliError("Input file is truncated.");
      offset += bytesRead;
    }
    return new Uint8Array(output);
  } finally {
    await handle.close();
  }
}

/** Return an async-iterable source suitable for MJKB V4 streaming APIs. */
export function openReadStream(
  path: string,
  range?: { readonly end?: number },
): AsyncIterable<Uint8Array> {
  const options = range?.end === undefined
    ? { highWaterMark: 1024 * 1024 }
    : { start: 0, end: range.end, highWaterMark: 1024 * 1024 };
  return createReadStream(resolveCliPath(path), options) as AsyncIterable<Uint8Array>;
}

export async function ensureDirectory(path: string): Promise<string> {
  const absolute = resolveCliPath(path);
  await mkdir(absolute, { recursive: true, mode: 0o700 });
  const info = await stat(absolute);
  if (!info.isDirectory()) throw new CliError(`Output path is not a directory: "${path}".`);
  return absolute;
}

export interface AtomicFileOutput {
  readonly path: string;
  /** Stream writer; close publishes the completed file atomically. */
  readonly writable: WritableStream<Uint8Array>;
  /** Transactional sink methods used by authenticated V4 decryption. */
  write(bytes: Uint8Array): Promise<void>;
  commit(): Promise<void>;
  abort(reason?: unknown): Promise<void>;
}

async function writeAll(handle: FileHandle, bytes: Uint8Array): Promise<void> {
  let offset = 0;
  while (offset < bytes.byteLength) {
    const { bytesWritten } = await handle.write(
      bytes,
      offset,
      bytes.byteLength - offset,
      null,
    );
    if (bytesWritten <= 0) throw new CliError("A file write made no forward progress.");
    offset += bytesWritten;
  }
}

/**
 * Create an unpublished sibling file and expose a transactional writer.
 * A no-overwrite publish uses link()+unlink(), avoiding a check-then-rename race.
 */
export async function createAtomicFileOutput(
  path: string,
  overwrite: boolean,
): Promise<AtomicFileOutput> {
  const absolute = resolveCliPath(path);
  await mkdir(dirname(absolute), { recursive: true, mode: 0o700 });

  const temporary = resolve(
    dirname(absolute),
    `.mjkb-output-${randomUUID()}.tmp`,
  );
  let handle = await open(temporary, "wx", 0o600);
  let finalised = false;
  let aborted = false;

  const discard = async (): Promise<void> => {
    if (finalised || aborted) return;
    aborted = true;
    await handle.close().catch(() => undefined);
    await rm(temporary, { force: true }).catch(() => undefined);
  };

  const commit = async (): Promise<void> => {
    if (finalised) return;
    if (aborted) throw new CliError("Cannot publish an aborted output file.");
    await handle.sync();
    await handle.close();
    if (overwrite) {
      await rename(temporary, absolute);
    } else {
      await link(temporary, absolute);
      await unlink(temporary);
    }
    finalised = true;
  };

  const write = async (bytes: Uint8Array): Promise<void> => {
    if (!(bytes instanceof Uint8Array)) throw new CliError("Output chunks must be Uint8Array values.");
    if (finalised || aborted) throw new CliError("Output file is no longer writable.");
    await writeAll(handle, bytes);
  };

  const writable = new WritableStream<Uint8Array>({
    write,
    close: commit,
    abort: discard,
  });

  return {
    path: absolute,
    writable,
    write,
    commit,
    abort: async () => discard(),
  };
}

export async function writeAtomicFile(
  path: string,
  bytes: Uint8Array,
  overwrite: boolean,
): Promise<void> {
  const output = await createAtomicFileOutput(path, overwrite);
  try {
    await output.write(bytes);
    await output.commit();
  } catch (error) {
    await output.abort(error);
    throw error;
  }
}

export async function removeFile(path: string): Promise<void> {
  await rm(resolveCliPath(path), { force: true });
}

export async function resolveOutputFile(
  output: string | undefined,
  defaultName: string,
): Promise<string> {
  if (!output) return resolve(process.cwd(), defaultName);
  const absolute = resolveCliPath(output);
  const trailingSeparator = output.endsWith("/") || output.endsWith(sep);
  if (trailingSeparator) return resolve(absolute, defaultName);
  try {
    if ((await stat(absolute)).isDirectory()) return resolve(absolute, defaultName);
  } catch {
    // A non-existing path is treated as a filename.
  }
  return extname(absolute) === "" ? `${absolute}.mjkb` : absolute;
}

export function safeFilePart(value: string, maximum = 64): string {
  const safe = value
    .normalize("NFKD")
    .replace(/[^A-Za-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, maximum);
  return safe || "recipient";
}

export async function readStdinLine(maxBytes = MAX_CLI_STDIN_LINE_BYTES): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    const newline = buffer.indexOf(0x0a);
    const part = newline >= 0 ? buffer.subarray(0, newline) : buffer;
    total += part.byteLength;
    if (total > maxBytes) throw new CliError(`Standard input line exceeds ${maxBytes} bytes.`);
    if (part.byteLength > 0) chunks.push(part);
    if (newline >= 0) break;
  }
  return Buffer.concat(chunks, total).toString("utf8").replace(/\r$/, "");
}
