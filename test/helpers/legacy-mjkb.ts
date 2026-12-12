import type {
  MajikFileEncryptionIdentity,
  MajikFileRecipient,
} from "../../src/core/types";
import {
  AES_KEY_LEN,
  IV_LENGTH,
  MJKB_VERSION_LEGACY,
} from "../../src/core/crypto/constants";
import {
  aesGcmEncrypt,
  generateRandomBytes,
  mlKemEncapsulate,
} from "../../src/core/crypto/crypto-provider";
import { MajikCompressor } from "../../src/core/compressor/majik-compressor";
import { MJKB_MAGIC } from "../../src/core/mjkb-codec";
import { arrayToBase64 } from "../../src/core/utils";

type LegacyV1Payload =
  | {
      mlKemCipherText: string;
      n: string | null;
      m: string | null;
      c: string | null;
    }
  | {
      keys: Array<{
        fingerprint: string;
        mlKemCipherText: string;
        encryptedAesKey: string;
      }>;
      n: string | null;
      m: string | null;
      c: string | null;
    };

function encodeLegacyV1(
  iv: Uint8Array,
  payload: LegacyV1Payload,
  ciphertext: Uint8Array,
): Uint8Array {
  const encodedPayload = new TextEncoder().encode(JSON.stringify(payload));
  if (encodedPayload.byteLength === 0 || encodedPayload.byteLength > 0xffff_ffff) {
    throw new RangeError("Legacy V1 test payload length is invalid");
  }

  const headerLength = 4 + 1 + IV_LENGTH + 4;
  const output = new Uint8Array(
    headerLength + encodedPayload.byteLength + ciphertext.byteLength,
  );

  output.set(Uint8Array.from(MJKB_MAGIC), 0);
  output[4] = MJKB_VERSION_LEGACY;
  output.set(iv, 5);
  new DataView(output.buffer).setUint32(17, encodedPayload.byteLength, false);
  output.set(encodedPayload, headerLength);
  output.set(ciphertext, headerLength + encodedPayload.byteLength);
  return output;
}

function xorBytes(left: Uint8Array, right: Uint8Array): Uint8Array {
  if (left.byteLength !== right.byteLength) {
    throw new RangeError("Legacy V1 test key inputs must have equal lengths");
  }
  const output = new Uint8Array(left.byteLength);
  for (let i = 0; i < left.byteLength; i++) output[i] = left[i] ^ right[i];
  return output;
}

/**
 * Build a V1 single-recipient record at runtime using the historical wire
 * layout and real ML-KEM/AES-GCM/Zstandard operations. This is a compatibility
 * test builder, not a frozen historical binary fixture.
 */
export async function buildLegacyV1Single(
  identity: MajikFileEncryptionIdentity,
  plaintext: Uint8Array,
  originalName = "legacy-v1.txt",
  mimeType = "text/plain",
): Promise<Uint8Array> {
  const compressed = await MajikCompressor.compress(plaintext, 3);
  const iv = generateRandomBytes(IV_LENGTH);
  const encapsulated = mlKemEncapsulate(identity.mlKemPublicKey);

  try {
    const ciphertext = aesGcmEncrypt(encapsulated.sharedSecret, iv, compressed);
    return encodeLegacyV1(
      iv,
      {
        mlKemCipherText: arrayToBase64(encapsulated.cipherText),
        n: originalName,
        m: mimeType,
        c: "user_upload",
      },
      ciphertext,
    );
  } finally {
    encapsulated.sharedSecret.fill(0);
    compressed.fill(0);
  }
}

/**
 * Build a V1 group record with the legacy per-recipient XOR CEK wrapping.
 * This exists only to prove the V1 reader continues to recover historical
 * group keys. New protocol code must never use this construction.
 */
export async function buildLegacyV1Group(
  owner: MajikFileEncryptionIdentity,
  recipients: readonly MajikFileRecipient[],
  plaintext: Uint8Array,
  originalName = "legacy-v1-group.txt",
  mimeType = "text/plain",
): Promise<Uint8Array> {
  const members = [
    {
      fingerprint: owner.fingerprint,
      mlKemPublicKey: owner.mlKemPublicKey,
    },
    ...recipients.map((recipient) => ({
      fingerprint: recipient.fingerprint,
      mlKemPublicKey: recipient.mlKemPublicKey,
    })),
  ];

  const compressed = await MajikCompressor.compress(plaintext, 3);
  const iv = generateRandomBytes(IV_LENGTH);
  const cek = generateRandomBytes(AES_KEY_LEN);

  try {
    const keys = members.map((member) => {
      const encapsulated = mlKemEncapsulate(member.mlKemPublicKey);
      try {
        const wrappedKey = xorBytes(cek, encapsulated.sharedSecret);
        try {
          return {
            fingerprint: member.fingerprint,
            mlKemCipherText: arrayToBase64(encapsulated.cipherText),
            encryptedAesKey: arrayToBase64(wrappedKey),
          };
        } finally {
          wrappedKey.fill(0);
        }
      } finally {
        encapsulated.sharedSecret.fill(0);
      }
    });

    const ciphertext = aesGcmEncrypt(cek, iv, compressed);
    return encodeLegacyV1(
      iv,
      {
        keys,
        n: originalName,
        m: mimeType,
        c: "user_upload",
      },
      ciphertext,
    );
  } finally {
    cek.fill(0);
    compressed.fill(0);
  }
}
