import { AES } from "@stablelib/aes";
import { GCM } from "@stablelib/gcm";
import { MajikFileError } from "../../error.js";
import { assertByteArray } from "../registry-utils.js";
import type {
  DecryptionInput,
  EncryptionHandler,
  EncryptionInput,
} from "./handler.js";

export const AES_256_GCM_ID = "aead:aes-256-gcm" as const;
export const AES_256_GCM_KEY_BYTES = 32;
export const AES_256_GCM_NONCE_BYTES = 12;
export const AES_256_GCM_TAG_BYTES = 16;

function validateCommon(
  key: Uint8Array,
  nonce: Uint8Array,
  associatedData: Uint8Array,
): void {
  assertByteArray(key, "AES-256-GCM key");
  assertByteArray(nonce, "AES-256-GCM nonce");
  assertByteArray(associatedData, "AES-256-GCM associatedData");
  if (key.byteLength !== AES_256_GCM_KEY_BYTES) {
    throw MajikFileError.invalidInput(
      `AES-256-GCM key must be ${AES_256_GCM_KEY_BYTES} bytes (got ${key.byteLength})`,
    );
  }
  if (nonce.byteLength !== AES_256_GCM_NONCE_BYTES) {
    throw MajikFileError.invalidInput(
      `AES-256-GCM nonce must be ${AES_256_GCM_NONCE_BYTES} bytes (got ${nonce.byteLength})`,
    );
  }
}

/** AES-256-GCM handler with mandatory AAD support and explicit state cleanup. */
export const AES_256_GCM_HANDLER: EncryptionHandler<typeof AES_256_GCM_ID> =
  Object.freeze({
    id: AES_256_GCM_ID,
    name: "AES-256-GCM",
    standard: "NIST SP 800-38D",
    sizes: Object.freeze({
      key: AES_256_GCM_KEY_BYTES,
      nonce: AES_256_GCM_NONCE_BYTES,
      tag: AES_256_GCM_TAG_BYTES,
    }),

    encrypt(input: EncryptionInput): Uint8Array {
      validateCommon(input.key, input.nonce, input.associatedData);
      assertByteArray(input.plaintext, "AES-256-GCM plaintext");

      const aes = new AES(input.key);
      let gcm: GCM | undefined;
      try {
        gcm = new GCM(aes);
        return gcm.seal(input.nonce, input.plaintext, input.associatedData);
      } finally {
        gcm?.clean();
        aes.clean();
      }
    },

    decrypt(input: DecryptionInput): Uint8Array | null {
      validateCommon(input.key, input.nonce, input.associatedData);
      assertByteArray(input.ciphertext, "AES-256-GCM ciphertext");
      if (input.ciphertext.byteLength < AES_256_GCM_TAG_BYTES) {
        throw MajikFileError.invalidInput(
          "AES-256-GCM ciphertext must include a 16-byte authentication tag",
        );
      }

      const aes = new AES(input.key);
      let gcm: GCM | undefined;
      try {
        gcm = new GCM(aes);
        return gcm.open(
          input.nonce,
          input.ciphertext,
          input.associatedData,
        );
      } finally {
        gcm?.clean();
        aes.clean();
      }
    },
  });
