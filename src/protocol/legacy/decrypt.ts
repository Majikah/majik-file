import { aesGcmDecrypt } from "../../core/crypto/crypto-provider.js";
import { COMPRESSION_SUITE } from "../../core/crypto/constants.js";
import { MajikFileError } from "../../core/error.js";
import {
  hasCompressionAlg,
  hasCompressionFlag,
  resolveAesKeyFromPayload,
} from "../../core/mjkb-codec.js";
import { ZSTD_CODEC } from "../../core/compressor/majik-compressor.js";
import { secureFill } from "../../core/crypto/zeroize.js";
import { shouldCompressMime } from "../../core/utils.js";
import type {
  CompressionCodec,
  DecodedMjkb,
  DecryptCompressionOptions,
} from "../../core/types.js";
import type {
  ProtocolDecryptIdentity,
  ProtocolDecryptResult,
} from "../protocol-handler.js";

function resolveDecompressionCodec(
  algorithm: string,
  options?: DecryptCompressionOptions,
): CompressionCodec {
  if (algorithm === COMPRESSION_SUITE.alg) return ZSTD_CODEC;
  const match = options?.compressors?.find((codec) => codec.alg === algorithm);
  if (!match) throw MajikFileError.unsupportedCompressionAlg(algorithm);
  return match;
}

/**
 * Shared legacy whole-buffer AEAD implementation. It is invoked only by the
 * V1 and V2 handlers after their own version-specific parse checks.
 * Historical V1 MIME inference and V2's explicit compression flag remain
 * unchanged. Legacy recipient-key recovery is intentionally confined here.
 */
export async function decryptLegacyWholeBuffer(
  decoded: DecodedMjkb,
  identity: ProtocolDecryptIdentity,
  options?: DecryptCompressionOptions,
): Promise<ProtocolDecryptResult> {
  const { iv, payload, ciphertext } = decoded;
  const aesKey = resolveAesKeyFromPayload(payload, identity);
  let decrypted: Uint8Array | null;
  try {
    decrypted = aesGcmDecrypt(aesKey, iv, ciphertext);
  } finally {
    secureFill(aesKey);
  }

  if (!decrypted) {
    throw MajikFileError.decryptionFailed(
      "Decryption failed — wrong key or corrupted .mjkb file",
    );
  }

  const shouldDecompress = hasCompressionFlag(payload)
    ? payload.z
    : shouldCompressMime(payload.m);

  if (!shouldDecompress) {
    return { bytes: decrypted, payload };
  }

  const algorithm = hasCompressionAlg(payload)
    ? payload.ca
    : COMPRESSION_SUITE.alg;
  const codec = resolveDecompressionCodec(algorithm, options);
  const bytes = await codec.decompress(decrypted);
  secureFill(decrypted);
  return { bytes, payload };
}
