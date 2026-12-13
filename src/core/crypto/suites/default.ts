import { KeyId } from "@majikah/majik-key";
import {
  HASH_ALGORITHM_ID,
  HASH_HANDLER_REGISTRY,
} from "../hash/index.js";
import { KEM_HANDLER_REGISTRY } from "../kem/registry.js";
import { ENCRYPTION_HANDLER_REGISTRY } from "../encryption/registry.js";
import { KEY_DERIVATION_HANDLER_REGISTRY } from "../kdf/registry.js";
import { COMPRESSION_CODEC_REGISTRY } from "../compression/registry.js";
import { AES_256_GCM_ID } from "../encryption/aes-256-gcm.js";
import { HKDF_SHA256_ID } from "../kdf/hkdf-sha256.js";
import { ZSTD_CODEC } from "../../compressor/majik-compressor.js";
import { CryptoSuiteRegistry } from "./registry.js";
import type { CryptoSuiteV4 } from "./types.js";

/**
 * Provisional V4 stream profile identifier. Its authenticated record framing,
 * nonce schedule, and final-manifest encoding remain Phase 4 specification
 * decisions; registering the suite descriptor does not implement a writer.
 */
export const MJKB_V4_CHUNKED_STREAM_PROFILE =
  "stream:aes-256-gcm-chunked-v1" as const;

/**
 * Initial V4 suite baseline. The identifier remains provisional until the
 * wire-level suite grammar is frozen with TypeScript/Rust test vectors.
 */
export const DEFAULT_MJKB_V4_SUITE: CryptoSuiteV4 = Object.freeze({
  id: "suite:mjkb-v4-ml-kem-768-hkdf-sha256-aes-256-gcm-sha-256-zstd-chunked-v1",
  protocolVersion: 4,
  kemKeyId: KeyId.ML_KEM_768,
  kdf: HKDF_SHA256_ID,
  encryption: AES_256_GCM_ID,
  hash: HASH_ALGORITHM_ID.SHA_256,
  compression: ZSTD_CODEC.alg,
  stream: MJKB_V4_CHUNKED_STREAM_PROFILE,
});

export const CRYPTO_SUITE_REGISTRY = new CryptoSuiteRegistry(
  [DEFAULT_MJKB_V4_SUITE],
  {
    kems: KEM_HANDLER_REGISTRY,
    encryptions: ENCRYPTION_HANDLER_REGISTRY,
    kdfs: KEY_DERIVATION_HANDLER_REGISTRY,
    hashes: HASH_HANDLER_REGISTRY,
    compressions: COMPRESSION_CODEC_REGISTRY,
    streamProfiles: [MJKB_V4_CHUNKED_STREAM_PROFILE],
  },
);
