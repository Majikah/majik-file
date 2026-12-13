import {
  KeyId,
  KEY_ALGORITHMS,
  mlKemDecapsulate,
  mlKemEncapsulate,
} from "@majikah/majik-key";
import { MajikFileError } from "../../error.js";
import { assertByteArray } from "../registry-utils.js";
import { secureFill } from "../zeroize.js";
import type {
  KEMDecapsulateInput,
  KEMEncapsulateInput,
  KEMHandler,
} from "./handler.js";

const definition = KEY_ALGORITHMS[KeyId.ML_KEM_768];

/**
 * ML-KEM-768 adapter backed by Majik Key's registered primitive. KeyId,
 * standard, maturity, and implementation status remain authoritative in
 * Majik Key rather than being duplicated in Majik File.
 */
export const ML_KEM_768_HANDLER: KEMHandler<typeof KeyId.ML_KEM_768> =
  Object.freeze({
    keyId: KeyId.ML_KEM_768,
    name: "ML-KEM-768",
    standard: definition.standard,
    status: definition.status,
    sizes: Object.freeze({
      publicKey: 1184,
      secretKey: 2400,
      encapsulation: 1088,
      sharedSecret: 32,
    }),

    encapsulate({ publicKey }: KEMEncapsulateInput) {
      assertByteArray(publicKey, "ML-KEM-768 publicKey");
      if (publicKey.byteLength !== 1184) {
        throw MajikFileError.invalidInput(
          `ML-KEM-768 public key must be 1184 bytes (got ${publicKey.byteLength})`,
        );
      }

      const result = mlKemEncapsulate(publicKey);
      if (
        !(result.cipherText instanceof Uint8Array) ||
        result.cipherText.byteLength !== 1088 ||
        !(result.sharedSecret instanceof Uint8Array) ||
        result.sharedSecret.byteLength !== 32
      ) {
        if (result.sharedSecret instanceof Uint8Array) {
          secureFill(result.sharedSecret);
        }
        throw MajikFileError.encryptionFailed(
          new TypeError("Majik Key returned invalid ML-KEM-768 output sizes"),
        );
      }

      return {
        encapsulation: result.cipherText,
        sharedSecret: result.sharedSecret,
      };
    },

    decapsulate({ encapsulation, secretKey }: KEMDecapsulateInput) {
      assertByteArray(encapsulation, "ML-KEM-768 encapsulation");
      assertByteArray(secretKey, "ML-KEM-768 secretKey");
      if (encapsulation.byteLength !== 1088) {
        throw MajikFileError.invalidInput(
          `ML-KEM-768 encapsulation must be 1088 bytes (got ${encapsulation.byteLength})`,
        );
      }
      if (secretKey.byteLength !== 2400) {
        throw MajikFileError.invalidInput(
          `ML-KEM-768 secret key must be 2400 bytes (got ${secretKey.byteLength})`,
        );
      }

      const sharedSecret = mlKemDecapsulate(encapsulation, secretKey);
      if (!(sharedSecret instanceof Uint8Array) || sharedSecret.byteLength !== 32) {
        if (sharedSecret instanceof Uint8Array) secureFill(sharedSecret);
        throw MajikFileError.decryptionFailed(
          "Majik Key returned an invalid ML-KEM-768 shared-secret length",
        );
      }
      return sharedSecret;
    },
  });
