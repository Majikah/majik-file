/**
 * core/types/base.ts
 *
 * Types for the base, platform-agnostic MajikFile. Nothing in here knows
 * about chat, threads, R2, or any other Majikah-specific concept — that
 * all lives in core/types/message.ts, layered on top via MajikMessageFile.
 */

import type { CompressionLevel } from "./compressor/majik-compressor.js";
import type {
  MajikKey,
  MajikKeyAddress,
  MajikKeyFingerprint,
  MLKEM768RawPublicKey,
} from "@majikah/majik-key";
import { CRYPTO_SUITE, COMPRESSION_SUITE } from "./crypto/constants.js";

// ─── Compression Codec (pluggable compression) ─────────────────────────────

/**
 * Custom compression adapter for legacy MJKB V2 payloads.
 *
 * V4 schema 1 fixes the Zstandard codec, and the V3 compatibility stream
 * also standardizes Zstandard. Custom codecs are accepted only by the
 * explicit MajikFile.createV2() writer. Their stable alg identifier is
 * stored in the legacy payload and used to select a matching codec when
 * decrypting that legacy file.
 */
export interface CompressionCodec {
  /** Stable codec identifier used by legacy payloads and decrypt-time lookup. */
  alg: string;
  compress(
    bytes: Uint8Array,
    level?: CompressionLevel | number,
  ): Promise<Uint8Array> | Uint8Array;
  decompress(bytes: Uint8Array): Promise<Uint8Array> | Uint8Array;
}

/**
 * Legacy compression-codec registry. The built-in zstd codec is always
 * tried first; `compressors` is only consulted when a legacy payload's
 * `ca` names another codec.
 */
export interface DecryptCompressionOptions {
  compressors?: CompressionCodec[];
}

/**
 * Resource controls for the complete-buffer MajikFile decrypt facade.
 *
 * For MJKB V4, maxBytes defaults to the library's 100 MiB file ceiling and is
 * enforced before plaintext is staged. Set a different explicit ceiling when
 * the application policy allows it. Larger files should use MJKBV4 streaming
 * APIs and supply limits appropriate for the destination and threat model.
 *
 * maxExpansionRatio is an optional additional compression-bomb guard. The
 * default output-size ceiling remains active even when no ratio is supplied.
 */
export interface MajikFileDecryptOptions extends DecryptCompressionOptions {
  /** Maximum original plaintext bytes. Defaults to 100 MiB for V4 in-memory decrypt. */
  maxBytes?: bigint | number;
  /** Optional ceiling for authenticated transformed stream bytes. */
  maxTransformedBytes?: bigint | number;
  /** Maximum accepted Zstandard window. Defaults to 128 MiB. */
  maxZstdWindowBytes?: bigint | number;
  /** Optional maximum output bytes per transformed input byte; integer >= 1. */
  maxExpansionRatio?: number;
}

// ─── Identities & Recipients ────────────────────────────────────────────────

/**
 * Public identity material sufficient to create an encrypted .mjkb.
 *
 * Encryption never needs the sender's ML-KEM secret key. Keeping this
 * contract separate lets issuers encrypt for pinned MUID recipients without
 * unlocking or copying any private key material into the encryption flow.
 */
export interface MajikFileEncryptionIdentity {
  publicKey: MajikKeyAddress;
  /** Majik Key account fingerprint (currently the SHA-256 fingerprint of its X25519 public key); not an ML-KEM public-key fingerprint. */
  fingerprint: MajikKeyFingerprint;
  /** ML-KEM-768 public key (1184 bytes) — used during encryption. */
  mlKemPublicKey: MLKEM768RawPublicKey;
}

/**
 * Full identity material for operations that require decryption.
 * The secret ML-KEM key remains local to the account and must never be
 * persisted in session metadata or sent to a storage service.
 */
export interface MajikFileIdentity extends MajikFileEncryptionIdentity {
  /** ML-KEM-768 secret key (2400 bytes) — used only during decryption. */
  mlKemSecretKey: Uint8Array;
}

/**
 * A recipient who can decrypt the file. Carries only the public key — the
 * secret key never leaves the recipient's device.
 */
export interface MajikFileRecipient {
  /** Majik Key account fingerprint used to identify the recipient in legacy MJKB entries; not an ML-KEM public-key fingerprint. */
  fingerprint: MajikKeyFingerprint;
  publicKey: MajikKeyAddress;
  /** ML-KEM-768 public key (1184 bytes). */
  mlKemPublicKey: MLKEM768RawPublicKey;
}

/**
 * Public encryption input accepted by create() and V4 migration targets.
 * A MajikKey can be locked because encryption needs only its public ML-KEM key.
 */
export type MajikFileEncryptionIdentityInput =
  | MajikKey
  | MajikFileEncryptionIdentity;

/** Inputs accepted where an additional public recipient is expected. */
export type MajikFileRecipientInput = MajikKey | MajikFileRecipient;

/**
 * Decryption identity fields. Public identity fields are optional to preserve
 * the legacy fingerprint + ML-KEM secret-key form; supplying them also enables
 * V4 recipient metadata binding checks.
 */
export interface MajikFileDecryptionIdentity {
  fingerprint: MajikKeyFingerprint;
  mlKemSecretKey: Uint8Array;
  publicKey?: MajikKeyAddress;
  mlKemPublicKey?: MLKEM768RawPublicKey;
}

/**
 * Union accepted by decrypt-related APIs. A MajikKey must be unlocked.
 * Plain identity objects may use the legacy minimal two-field shape.
 */
export type MajikFileDecryptIdentity =
  | MajikKey
  | MajikFileDecryptionIdentity;

// ─── Per-recipient key entry (group .mjkb) ──────────────────────────────────

/**
 * Per-recipient encrypted key entry stored inside a group .mjkb binary.
 * encryptedAesKey = groupAesKey XOR mlKemSharedSecret (32-byte XOR one-time-pad).
 */
export interface MajikFileGroupKey {
  /** Legacy Majik Key account fingerprint used to locate this recipient entry. */
  fingerprint: MajikKeyFingerprint;
  /** Base64-encoded ML-KEM-768 ciphertext (1088 bytes) for this recipient. */
  mlKemCipherText: string;
  /** Base64-encoded 32-byte encrypted AES key (groupAesKey XOR sharedSecret). */
  encryptedAesKey: string;
}

// ─── .mjkb Payload Types ─────────────────────────────────────────────────────
//
// Three payload generations coexist so existing files remain readable:
//
// v1 is legacy and infers compression from the old context + MIME policy.
// v2 uses the explicit z flag and the original whole-buffer AES-GCM layout.
// v3 retains the same recipient key material and adds the streaming suite,
// chunk size, and authenticated final-manifest contract.

export interface MjkbSinglePayloadV1 {
  mlKemCipherText: string;
  n: string | null;
  m: string | null;
  c: string | null;
}
export interface MjkbGroupPayloadV1 {
  keys: MajikFileGroupKey[];
  n: string | null;
  m: string | null;
  c: string | null;
}
export type MjkbPayloadV1 = MjkbSinglePayloadV1 | MjkbGroupPayloadV1;

export interface MjkbSinglePayloadV2 {
  mlKemCipherText: string;
  n: string | null;
  m: string | null;
  z: boolean;
  ca?: string;
}
export interface MjkbGroupPayloadV2 {
  keys: MajikFileGroupKey[];
  n: string | null;
  m: string | null;
  z: boolean;
  ca?: string;
}
export type MjkbPayloadV2 = MjkbSinglePayloadV2 | MjkbGroupPayloadV2;

/** v3 single-recipient stream payload. Property order mirrors Rust serde. */
export interface MjkbSinglePayloadV3 {
  mlKemCipherText: string;
  n: string | null;
  m: string | null;
  z: boolean;
  /** Omitted for the standard Zstandard streaming codec. */
  ca?: string;
  chunkSize: number;
  streamSuite: string;
}

/** v3 group stream payload. Property order mirrors Rust serde. */
export interface MjkbGroupPayloadV3 {
  keys: MajikFileGroupKey[];
  n: string | null;
  m: string | null;
  z: boolean;
  /** Omitted for the standard Zstandard streaming codec. */
  ca?: string;
  chunkSize: number;
  streamSuite: string;
}
export type MjkbPayloadV3 = MjkbSinglePayloadV3 | MjkbGroupPayloadV3;

/** Legacy v2 payload alias retained for the compatibility encoder. */
export type MjkbPayload = MjkbPayloadV2;

/** Any payload shape decodeMjkb() may return. */
export type AnyMjkbPayload = MjkbPayloadV1 | MjkbPayloadV2 | MjkbPayloadV3;

// ─── Decoded .mjkb Binary ────────────────────────────────────────────────────

/**
 * Parsed .mjkb header and body. For v1/v2, ciphertext is the single AES-GCM
 * ciphertext+tag. For v3, ciphertext is the chunk-record stream and final
 * authenticated manifest; use the streaming reader to decrypt it.
 */
export interface DecodedMjkb {
  version: number;
  /** Nonce / IV extracted from the binary header. */
  iv: Uint8Array;
  /** Single ciphertext for v1/v2; the complete record section for v3. */
  ciphertext: Uint8Array;
  payload: AnyMjkbPayload;
}

// ─── Record schema / kind ────────────────────────────────────────────────────

/**
 * Discriminator for polymorphic reads. Base MajikFile always stamps "file"
 * on records it creates directly; it's exported here as a named constant
 * for that purpose. The JSON field itself (MajikFileJSON.kind, below) is
 * typed as plain `string` rather than this literal — that's deliberate:
 * it lets MajikMessageFileJSON (and any future subclass JSON type) declare
 * its own narrower literal ("message_file", etc.) while still being
 * structurally assignable to MajikFileJSON when a subclass constructor
 * calls super(json, ...).
 */
export type MajikFileKind = "file";

// ─── MajikFileJSON ────────────────────────────────────────────────────────────

/**
 * Serialised representation of the base MajikFile. Contains only what's
 * needed to identify, describe, and decrypt the file — no storage/platform
 * fields. NOTE: the encrypted binary (_binary) is intentionally excluded;
 * it's a separate artifact (R2, disk, IndexedDB — base doesn't care).
 */
export interface MajikFileJSON {
  id: string;
  /**
   * Record schema version (see FILE_SCHEMA_VERSION). Always present on
   * records produced by this SDK. Legacy rows never had this field at
   * all — MajikFile.isLegacyJSON() checks for its absence.
   */
  schema_version: number;
  /** "file" on base records; subclasses stamp their own literal (e.g. "message_file"). */
  kind: string;
  /** Owner's user id. Ownership is a generic concept; kept in the base. */
  user_id: string;
  original_name: string | null;
  mime_type: string | null;
  /** Byte length of the raw plaintext before compression/encryption. */
  size_original: number;
  /** Byte length of the final encrypted .mjkb binary. */
  size_stored: number;
  /** SHA-256 hex digest of the original raw bytes (pre-compression) — dedup key. */
  file_hash: string;
  /**
   * Hex-encoded 12-byte AES-GCM IV — secondary record for audit/key-rotation;
   * decryption reads the authoritative IV from the .mjkb binary header.
   */
  encryption_iv: string;
  participants: MajikKeyAddress[];
  /** Self-describing crypto suite — see CRYPTO_SUITE. */
  kem_alg: string;
  cipher_alg: string;

  compression_level?: CompressionLevel | number;
  /**
   * Self-describing compression algorithm — see COMPRESSION_SUITE, and the
   * `ca` field on MjkbPayloadV2 (the binary carries the authoritative copy
   * of this; this JSON field exists for introspection/UI without needing
   * to decode the .mjkb binary). Absent on legacy/pre-existing records
   * means "zstd" — the only algorithm that existed before CompressionCodec.
   */
  compression_alg?: string;

  timestamp: string | null;
  last_update: string | null;
  /** base64 — MajikSignature.serialize() output. */
  signature: string | null;
}

/** Convenience default used when stamping new records. */
export const DEFAULT_CRYPTO_SUITE_FIELDS = {
  kem_alg: CRYPTO_SUITE.kemAlg,
  cipher_alg: CRYPTO_SUITE.cipherAlg,
} as const;

/** Convenience default used when stamping new records — mirrors DEFAULT_CRYPTO_SUITE_FIELDS. */
export const DEFAULT_COMPRESSION_SUITE_FIELDS = {
  compression_alg: COMPRESSION_SUITE.alg,
} as const;

// ─── CreateOptions ────────────────────────────────────────────────────────────

/** Options for creating a new MJKB V4 container or an explicit V2/V3 compatibility file. */
export interface MajikFileCreateOptions {
  /** Raw binary content of the file to encrypt. */
  data: Uint8Array | ArrayBuffer;
  /** Owner user id — used for ownership checks. */
  userId: string;
  /**
   * Identity of the file owner. For single-recipient files this is the
   * only recipient (self-encryption); for group files this is the sender.
   */
  identity: MajikFileEncryptionIdentityInput;
  /**
   * Additional recipients beyond the owner. When provided (length ≥ 1),
   * a group .mjkb is produced. When omitted/empty, single-recipient.
   */
  recipients?: MajikFileRecipientInput[];
  originalName?: string;
  mimeType?: string;
  /** Pre-computed UUID for the record. If omitted, a new UUID is generated. */
  id?: string;
  /** Bypass the MAX_FILE_SIZE_BYTES limit. @default false */
  bypassSizeLimit?: boolean;
    /** Zstandard compression level (1–22). The V4 writer defaults to level 6. */
  compressionLevel?: CompressionLevel | number;
  /** Custom legacy codec. Supported only by MajikFile.createV2(); V3 and V4 reject it. */
  compressor?: CompressionCodec;
}

// ─── File Stats ───────────────────────────────────────────────────────────────

/** Human-readable stats returned by MajikFile.getStats(). */
export interface MajikFileStats {
  id: string;
  originalName: string | null;
  mimeType: string | null;
  sizeOriginalHuman: string;
  sizeStoredHuman: string;
  /** Compression ratio as a percentage reduction. Clamped to 0 minimum. */
  compressionRatioPct: number;
  fileHash: string;
  isGroup: boolean;
  isSigned: boolean;
}

export interface FileSignature {
  signerId: string;
  timestamp: string;
  contentType?: string;
  contentHash: string;
}
