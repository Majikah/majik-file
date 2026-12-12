import type { KeyId, KeyStatus } from "@majikah/majik-key";
import type {
  ByteLengthConstraint,
  MaybePromise,
} from "../handler-types.js";

/** Public/secret key, encapsulation, and shared-secret sizes for one KEM. */
export interface KEMHandlerSizes {
  readonly publicKey: ByteLengthConstraint;
  readonly secretKey: ByteLengthConstraint;
  readonly encapsulation: ByteLengthConstraint;
  readonly sharedSecret: ByteLengthConstraint;
}

/** Inputs for recipient-key encapsulation. */
export interface KEMEncapsulateInput {
  readonly publicKey: Uint8Array;
}

/** Inputs for recipient-key decapsulation. */
export interface KEMDecapsulateInput {
  readonly encapsulation: Uint8Array;
  readonly secretKey: Uint8Array;
}

/** Result of KEM encapsulation. Shared-secret bytes are ephemeral secret material. */
export interface KEMEncapsulationResult {
  readonly encapsulation: Uint8Array;
  readonly sharedSecret: Uint8Array;
}

/**
 * Stateless contract for one Key Encapsulation Mechanism.
 *
 * keyId is a permanent identifier owned by Majik Key. A handler may only be
 * registered when KEY_ALGORITHMS[keyId] has purpose === "kem",
 * implemented === true, and an allowed maturity status. Reserved or
 * signature-purpose KeyIds must never be accepted as KEMs.
 *
 * Implementations receive key bytes per operation and must not retain keys or
 * shared secrets on the handler instance. KEM shared-secret length is
 * algorithm-specific; protocol code must pass the returned bytes to the
 * selected KDF rather than assuming a 32-byte result.
 *
 * Invalid input encodings may throw. Some KEMs intentionally use implicit
 * rejection for ciphertexts that are the correct length but invalid; callers
 * must authenticate the derived key through the selected AEAD before
 * releasing plaintext.
 */
export interface KEMHandler<Id extends KeyId = KeyId> {
  readonly keyId: Id;
  readonly name: string;
  readonly standard: string;
  readonly status: KeyStatus;
  readonly sizes: KEMHandlerSizes;

  encapsulate(
    input: KEMEncapsulateInput,
  ): MaybePromise<KEMEncapsulationResult>;

  decapsulate(input: KEMDecapsulateInput): MaybePromise<Uint8Array>;
}
