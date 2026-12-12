import type { MaybePromise } from "../handler-types.js";

/** Stable namespace for key-derivation algorithm identifiers. */
export type KDFAlgorithmId = \`kdf:\${string}\`;

/** Explicit HKDF-style derivation inputs. */
export interface KeyDerivationInput {
  readonly inputKeyMaterial: Uint8Array;
  readonly salt: Uint8Array;
  readonly info: Uint8Array;
  readonly length: number;
}

/**
 * Stateless key-derivation contract.
 *
 * info must carry protocol-specific domain separation. Callers must use
 * different contexts for content-encryption keys, recipient wrapping keys,
 * and any future purpose-specific keys. Implementations must reject invalid
 * output lengths and must not retain input key material.
 */
export interface KeyDerivationHandler<
  Id extends KDFAlgorithmId = KDFAlgorithmId,
> {
  readonly id: Id;
  readonly name: string;
  readonly standard: string;

  derive(input: KeyDerivationInput): MaybePromise<Uint8Array>;
}
