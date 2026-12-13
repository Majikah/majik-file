/**
 * Convert Majik Key accounts and identity-shaped inputs into Majik File's
 * explicit encryption, recipient, and decryption identity contracts.
 *
 * Encryption requires only public ML-KEM material. Decryption requires an
 * unlocked account because it needs the local ML-KEM secret key.
 */
import {
  KeyId,
  MajikKey,
  MajikKeyError,
} from "@majikah/majik-key";

import { MajikFileError } from "../core/error.js";
import { MajikFileValidator } from "../core/validator.js";
import type {
  MajikFileDecryptIdentity,
  MajikFileDecryptionIdentity,
  MajikFileEncryptionIdentity,
  MajikFileEncryptionIdentityInput,
  MajikFileIdentity,
  MajikFileRecipient,
  MajikFileRecipientInput,
} from "../core/types.js";

function assertFingerprint(value: unknown, label: string): asserts value is string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw MajikFileError.invalidInput(`${label} is required`);
  }
}

function assertPublicIdentity(value: unknown, label: string): asserts value is string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw MajikFileError.invalidInput(`${label} must be a non-empty string`);
  }
}

/**
 * Parse a MajikKey into public Majik File encryption identity material.
 *
 * The account may be locked: encryption uses only the public identity and
 * ML-KEM-768 public key. This function never reads private-key material.
 */
export function majikKeyToEncryptionIdentity(
  key: MajikKey,
): MajikFileEncryptionIdentity {
  if (!(key instanceof MajikKey)) {
    throw MajikFileError.invalidInput("A MajikKey instance is required");
  }
  if (!key.hasKey(KeyId.ML_KEM_768)) {
    throw MajikFileError.invalidInput(
      "The MajikKey account does not contain pq:ml-kem-768",
    );
  }

  const identity: MajikFileEncryptionIdentity = {
    publicKey: key.publicKeyBase64,
    fingerprint: key.fingerprint,
    mlKemPublicKey: key.getPublicKey(KeyId.ML_KEM_768),
  };
  return normalizeMajikFileEncryptionIdentity(identity);
}

/**
 * Parse an unlocked MajikKey into complete Majik File decryption identity
 * material. The returned secret-key reference is owned by the MajikKey store;
 * do not mutate or zeroize it directly. Lock the account to clear it.
 *
 * @throws MajikKeyError when the account is locked.
 */
export function majikKeyToDecryptionIdentity(key: MajikKey): MajikFileIdentity {
  if (!(key instanceof MajikKey)) {
    throw MajikFileError.invalidInput("A MajikKey instance is required");
  }
  if (key.isLocked) {
    throw new MajikKeyError("Key is locked", "MajikKey");
  }
  if (!key.hasKey(KeyId.ML_KEM_768)) {
    throw new MajikKeyError(
      "MajikKey account does not contain pq:ml-kem-768",
      "MajikKey",
    );
  }

  const publicIdentity = majikKeyToEncryptionIdentity(key);
  const identity: MajikFileIdentity = {
    ...publicIdentity,
    mlKemSecretKey: key.getPrivateKey(KeyId.ML_KEM_768),
  };
  return normalizeMajikFileDecryptionIdentity(identity) as MajikFileIdentity;
}

/** Convert a MajikKey account into the public recipient shape. */
export function majikKeyToRecipient(key: MajikKey): MajikFileRecipient {
  const identity = majikKeyToEncryptionIdentity(key);
  return {
    fingerprint: identity.fingerprint,
    publicKey: identity.publicKey,
    mlKemPublicKey: identity.mlKemPublicKey,
  };
}

/**
 * Normalize either a MajikKey or an existing public identity object.
 *
 * A MajikKey can be locked for this operation because encryption must never
 * require the account's private ML-KEM key.
 */
export function normalizeMajikFileEncryptionIdentity(
  input: MajikFileEncryptionIdentityInput,
): MajikFileEncryptionIdentity {
  const candidate = input instanceof MajikKey
    ? majikKeyToEncryptionIdentity(input)
    : input;

  if (!candidate || typeof candidate !== "object") {
    throw MajikFileError.invalidInput("An encryption identity is required");
  }
  assertFingerprint(candidate.fingerprint, "identity.fingerprint");
  assertPublicIdentity(candidate.publicKey, "identity.publicKey");
  MajikFileValidator.assertMlKemPublicKey(
    candidate.mlKemPublicKey,
    "identity.mlKemPublicKey",
  );

  return {
    publicKey: candidate.publicKey,
    fingerprint: candidate.fingerprint,
    mlKemPublicKey: candidate.mlKemPublicKey,
  };
}

/**
 * Normalize either a MajikKey or an existing decrypt identity object.
 *
 * A MajikKey must be unlocked. Bare fingerprint + ML-KEM secret-key objects
 * remain supported for compatibility; optional public fields are preserved
 * so V4 can perform its stronger recipient binding checks when available.
 */
export function normalizeMajikFileDecryptionIdentity(
  input: MajikFileDecryptIdentity,
): MajikFileDecryptionIdentity {
  if (!input) {
    throw MajikFileError.invalidInput("identity is required for decryption");
  }

  const candidate = input instanceof MajikKey
    ? majikKeyToDecryptionIdentity(input)
    : input;

  if (!candidate || typeof candidate !== "object") {
    throw MajikFileError.invalidInput("A decryption identity is required");
  }
  assertFingerprint(candidate.fingerprint, "identity.fingerprint");
  MajikFileValidator.assertMlKemSecretKey(
    candidate.mlKemSecretKey,
    "identity.mlKemSecretKey",
  );

  const maybePublic = candidate as Partial<MajikFileEncryptionIdentity>;
  const normalized: MajikFileDecryptionIdentity = {
    fingerprint: candidate.fingerprint,
    mlKemSecretKey: candidate.mlKemSecretKey,
    ...(maybePublic.publicKey === undefined
      ? {}
      : { publicKey: maybePublic.publicKey }),
    ...(maybePublic.mlKemPublicKey === undefined
      ? {}
      : { mlKemPublicKey: maybePublic.mlKemPublicKey }),
  };
  if (normalized.publicKey !== undefined) {
    assertPublicIdentity(normalized.publicKey, "identity.publicKey");
  }
  if (normalized.mlKemPublicKey !== undefined) {
    MajikFileValidator.assertMlKemPublicKey(
      normalized.mlKemPublicKey,
      "identity.mlKemPublicKey",
    );
  }
  return normalized;
}

/** Normalize either a MajikKey or a public recipient object. */
export function normalizeMajikFileRecipient(
  input: MajikFileRecipientInput,
  fieldName = "recipient",
): MajikFileRecipient {
  const candidate = input instanceof MajikKey
    ? majikKeyToRecipient(input)
    : input;
  if (!candidate || typeof candidate !== "object") {
    throw MajikFileError.invalidInput(`${fieldName} is required`);
  }
  assertFingerprint(candidate.fingerprint, `${fieldName}.fingerprint`);
  assertPublicIdentity(candidate.publicKey, `${fieldName}.publicKey`);
  MajikFileValidator.assertMlKemPublicKey(
    candidate.mlKemPublicKey,
    `${fieldName}.mlKemPublicKey`,
  );
  return {
    fingerprint: candidate.fingerprint,
    publicKey: candidate.publicKey,
    mlKemPublicKey: candidate.mlKemPublicKey,
  };
}

/**
 * Purpose-selecting identity normalizer for integrations that share one
 * identity value across an encrypt/decrypt code path.
 */
export function normalizeMajikFileIdentity(
  input: MajikFileEncryptionIdentityInput,
  purpose: "encryption",
): MajikFileEncryptionIdentity;
export function normalizeMajikFileIdentity(
  input: MajikFileDecryptIdentity,
  purpose: "decryption",
): MajikFileDecryptionIdentity;
export function normalizeMajikFileIdentity(
  input: MajikFileEncryptionIdentityInput | MajikFileDecryptIdentity,
  purpose: "encryption" | "decryption",
): MajikFileEncryptionIdentity | MajikFileDecryptionIdentity {
  return purpose === "encryption"
    ? normalizeMajikFileEncryptionIdentity(input as MajikFileEncryptionIdentityInput)
    : normalizeMajikFileDecryptionIdentity(input as MajikFileDecryptIdentity);
}
