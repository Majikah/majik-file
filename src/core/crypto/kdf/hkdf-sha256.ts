import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { MajikFileError } from "../../error.js";
import { secureFill } from "../zeroize.js";
import { assertByteArray, assertPositiveInteger } from "../registry-utils.js";
import type {
  KeyDerivationHandler,
  KeyDerivationInput,
} from "./handler.js";

export const HKDF_SHA256_ID = "kdf:hkdf-sha256" as const;
export const HKDF_SHA256_HASH_LENGTH = 32;
export const HKDF_SHA256_MAX_OUTPUT_BYTES = 255 * HKDF_SHA256_HASH_LENGTH;

/**
 * RFC 5869 HKDF-SHA-256 adapter. The extracted PRK is explicitly wiped after
 * expansion. Protocol callers remain responsible for domain-separated info.
 */
export const HKDF_SHA256_HANDLER: KeyDerivationHandler<typeof HKDF_SHA256_ID> =
  Object.freeze({
    id: HKDF_SHA256_ID,
    name: "HKDF-SHA-256",
    standard: "RFC 5869",

    derive(input: KeyDerivationInput): Uint8Array {
      assertByteArray(input.inputKeyMaterial, "HKDF inputKeyMaterial");
      assertByteArray(input.salt, "HKDF salt");
      assertByteArray(input.info, "HKDF info");
      assertPositiveInteger(input.length, "HKDF output length");

      if (input.inputKeyMaterial.byteLength === 0) {
        throw MajikFileError.invalidInput("HKDF inputKeyMaterial must not be empty");
      }
      if (input.length > HKDF_SHA256_MAX_OUTPUT_BYTES) {
        throw MajikFileError.invalidInput(
          `HKDF-SHA-256 output cannot exceed ${HKDF_SHA256_MAX_OUTPUT_BYTES} bytes`,
        );
      }

      const pseudorandomKey = extract(
        sha256,
        input.inputKeyMaterial,
        input.salt,
      );
      try {
        return expand(
          sha256,
          pseudorandomKey,
          input.info,
          input.length,
        );
      } finally {
        secureFill(pseudorandomKey);
      }
    },
  });
