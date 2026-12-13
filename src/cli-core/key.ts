/** Load and use Majik Key accounts as local encryption/decryption identities. */
import { MajikKey } from "@majikah/majik-key";
import type {
  MajikFileEncryptionIdentity,
  MajikFileRecipient,
} from "../core/types.js";
import { CliError } from "./errors.js";
import { MAX_CLI_KEY_BYTES, readBytes, resolveCliPath } from "./io.js";
import { getPassphrase } from "./prompt.js";
import {
  majikKeyToDecryptionIdentity,
  majikKeyToEncryptionIdentity,
  majikKeyToRecipient,
} from "../utils/identity.js";

const MJKKEY_MAGIC = Uint8Array.of(0x4d, 0x4a, 0x4b, 0x4b, 0x45, 0x59);

export interface LoadedKey {
  readonly key: MajikKey;
  readonly path: string;
}

function hasMJKKEYMagic(bytes: Uint8Array): boolean {
  return bytes.byteLength >= MJKKEY_MAGIC.byteLength &&
    MJKKEY_MAGIC.every((value, index) => bytes[index] === value);
}

/**
 * Load encrypted Majik Key JSON or a native .mjkkey file.
 * Parsing never unlocks an account; callers unlock only for secret-key use.
 */
export async function loadKeyFile(path: string): Promise<LoadedKey> {
  const absolute = resolveCliPath(path);
  const bytes = await readBytes(absolute, MAX_CLI_KEY_BYTES);
  try {
    let key: MajikKey;
    if (absolute.toLowerCase().endsWith(".mjkkey") || hasMJKKEYMagic(bytes)) {
      key = await MajikKey.fromMJKKEY(bytes);
    } else {
      const json = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      key = MajikKey.fromJSON(json);
    }
    return { key, path: absolute };
  } catch (error) {
    throw new CliError(
      `Unable to load Majik Key "${absolute}": ${error instanceof Error ? error.message : String(error)}`,
      1,
      { cause: error },
    );
  } finally {
    bytes.fill(0);
  }
}

function wrapKeyConversion<T>(operation: () => T): T {
  try {
    return operation();
  } catch (error) {
    throw new CliError(
      error instanceof Error ? error.message : "Unable to convert Majik Key identity.",
      1,
      { cause: error },
    );
  }
}

export function toEncryptionIdentity(key: MajikKey): MajikFileEncryptionIdentity {
  return wrapKeyConversion(() => majikKeyToEncryptionIdentity(key));
}

export function toRecipient(key: MajikKey): MajikFileRecipient {
  return wrapKeyConversion(() => majikKeyToRecipient(key));
}

export async function unlockKey(
  key: MajikKey,
  options: { readonly passphraseStdin?: boolean } = {},
): Promise<void> {
  if (key.isUnlocked) return;
  const passphrase = await getPassphrase(Boolean(options.passphraseStdin));
  try {
    await key.unlock(passphrase);
  } catch (error) {
    throw new CliError(
      "Unable to unlock the Majik Key account. The passphrase may be incorrect or the account may be corrupted.",
      1,
      { cause: error },
    );
  }
}

export function toV4DecryptIdentity(key: MajikKey): {
  readonly fingerprint: string;
  readonly publicKey: string;
  readonly mlKemPublicKey: Uint8Array;
  readonly mlKemSecretKey: Uint8Array;
} {
  return wrapKeyConversion(() => majikKeyToDecryptionIdentity(key));
}

/** Best-effort zeroizing lock; must not replace the active command result/error. */
export function lockKey(key: MajikKey): void {
  try {
    if (key.isUnlocked) key.lock();
  } catch {
    // Preserve the original command result.
  }
}
