import type {
  ByteLengthConstraint,
  MaybePromise,
} from "../handler-types.js";

/** Stable namespace for authenticated-encryption algorithm identifiers. */
export type EncryptionAlgorithmId = \`aead:\${string}\`;

/** Byte-size requirements for one authenticated-encryption algorithm. */
export interface EncryptionHandlerSizes {
  readonly key: ByteLengthConstraint;
  readonly nonce: number;
  readonly tag: number;
}

/** Authenticated-encryption input. AAD is mandatory; use an empty array when absent. */
export interface EncryptionInput {
  readonly key: Uint8Array;
  readonly nonce: Uint8Array;
  readonly plaintext: Uint8Array;
  readonly associatedData: Uint8Array;
}

/** Authenticated-decryption input. Ciphertext includes the authentication tag. */
export interface DecryptionInput {
  readonly key: Uint8Array;
  readonly nonce: Uint8Array;
  readonly ciphertext: Uint8Array;
  readonly associatedData: Uint8Array;
}

/**
 * Stateless authenticated-encryption contract.
 *
 * The handler must authenticate associatedData and must never return
 * unauthenticated plaintext. decrypt() returns null on authentication
 * failure; malformed input or unsupported parameters may throw.
 *
 * Ciphertext is the primitive's complete wire output, including its tag.
 * Implementations receive caller-owned byte arrays but must not retain key
 * bytes after the operation completes.
 */
export interface EncryptionHandler<
  Id extends EncryptionAlgorithmId = EncryptionAlgorithmId,
> {
  readonly id: Id;
  readonly name: string;
  readonly standard: string;
  readonly sizes: EncryptionHandlerSizes;

  encrypt(input: EncryptionInput): MaybePromise<Uint8Array>;

  decrypt(input: DecryptionInput): MaybePromise<Uint8Array | null>;
}
