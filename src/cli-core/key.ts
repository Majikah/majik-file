/** Load and use Majik Key accounts as local encryption/decryption identities. */
import { MajikKey, KeyId } from "@majikah/majik-key";
import type {
  MajikFileEncryptionIdentity,
  MajikFileRecipient,
} from "../core/types.js";
import { CliError } from "./errors.js";
import { MAX_CLI_KEY_BYTES, readBytes, resolveCliPath } from "./io.js";
import { getPassphrase } from "./prompt.js";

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

export function toEncryptionIdentity(key: MajikKey): MajikFileEncryptionIdentity {
  if (!key.hasKey(KeyId.ML_KEM_768)) {
    throw new CliError("The selected Majik Key account does not contain pq:ml-kem-768.");
  }
  return {
    publicKey: key.publicKeyBase64,
    fingerprint: key.fingerprint,
    mlKemPublicKey: key.getPublicKey(KeyId.ML_KEM_768),
  };
}

export function toRecipient(key: MajikKey): MajikFileRecipient {
  const identity = toEncryptionIdentity(key);
  return {
    fingerprint: identity.fingerprint,
    publicKey: identity.publicKey,
    mlKemPublicKey: identity.mlKemPublicKey,
  };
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
  if (key.isLocked) throw new CliError("The Majik Key account must be unlocked first.");
  if (!key.hasKey(KeyId.ML_KEM_768)) {
    throw new CliError("The selected Majik Key account does not contain pq:ml-kem-768.");
  }
  return {
    fingerprint: key.fingerprint,
    publicKey: key.publicKeyBase64,
    mlKemPublicKey: key.getPublicKey(KeyId.ML_KEM_768),
    mlKemSecretKey: key.getPrivateKey(KeyId.ML_KEM_768),
  };
}

/** Best-effort zeroizing lock; must not replace the active command result/error. */
export function lockKey(key: MajikKey): void {
  try {
    if (key.isUnlocked) key.lock();
  } catch {
    // Preserve the original command result.
  }
}
