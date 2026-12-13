import {
  aesGcmEncrypt,
  generateRandomBytes,
  mlKemEncapsulate,
} from "./core/crypto/crypto-provider.js";
import {
  IV_LENGTH,
  AES_KEY_LEN,
  MAX_FILE_SIZE_BYTES,
  MAX_GROUP_RECIPIENTS,
  MJKB_SUPPORTED_VERSIONS,
  FILE_SCHEMA_VERSION,
  CRYPTO_SUITE,
  COMPRESSION_SUITE,
  MJKS_OVERHEAD,
  MJKS_MAGIC_LEN,
  MJKS_MAGIC,
} from "./core/crypto/constants.js";
import { MajikFileError } from "./core/error.js";
import { MajikFileValidator } from "./core/validator.js";
import { secureFill, withZeroize } from "./core/crypto/zeroize.js";
import {
  sha256Hex,
  formatBytes,
  arrayToBase64,
  generateUUID,
  normaliseToUint8Array,
  normaliseToUint8ArrayAsync,
  isMimeTypeInlineViewable,
  inferMimeTypeFromFilename,
  deriveFilename,
  deduplicateRecipients,
  shouldCompressMime,
  sha256Base64,
} from "./core/utils.js";
import {
  encodeMjkb,
  decodeMjkb,
  isMjkbGroupPayload,
} from "./core/mjkb-codec.js";
import {
  CompressionLevel,
  MajikCompressor,
  ZSTD_CODEC,
} from "./core/compressor/majik-compressor.js";
import { encryptBytesToMjkbV3 } from "./core/streaming.js";
import {
  decryptMjkbWithProtocol,
  inspectMjkbWithProtocol,
} from "./protocol/protocol-dispatcher.js";
import type { MjkbInspectionResult } from "./protocol/protocol-dispatcher.js";
import { MJKB_V4_FORMAT_VERSION } from "./core/crypto/transcripts/mjkb-v4.js";
import {
  decryptMjkbV4PerRecipientContainer,
  decryptMjkbV4SharedContainer,
  encryptMjkbV4SharedContainer,
} from "./protocol/v4/container.js";
import { parseMjkbV4Header } from "./protocol/v4/header.js";
import type { MjkbV4DecryptIdentity } from "./protocol/v4/recipient-key-handler.js";
import {
  isRecoverableMemoryPressure,
  migrateV1V2BlobToV4Stream,
  migrateV3BlobToV4Stream,
  prepareMjkbBlob,
} from "./protocol/migration/streaming.js";
import type { MajikFileV4MigrationSink } from "./protocol/migration/streaming.js";
import {
  normalizeMajikFileDecryptionIdentity,
  normalizeMajikFileEncryptionIdentity,
  normalizeMajikFileRecipient,
} from "./utils/identity.js";
import type {
  MajikFileJSON,
  MajikFileCreateOptions,
  MajikFileEncryptionIdentity,
  MajikFileEncryptionIdentityInput,
  MajikFileIdentity,
  MajikFileRecipient,
  MajikFileRecipientInput,
  MajikFileDecryptionIdentity,
  MajikFileGroupKey,
  MjkbPayload,
  AnyMjkbPayload,
  MajikFileStats,
  MajikFileDecryptIdentity,
  FileSignature,
  CompressionCodec,
  MajikFileDecryptOptions,
} from "./core/types.js";
/**
 * Keep Majik File's existing synchronous signature API on the explicit V1
 * protocol while adopting Majik Signature 2.x. V2 signature integration is
 * a separate API migration and must not silently change this contract.
 */
import {
  MajikSignature,
  MajikSignatureRecordV1,
  type MajikSignerPublicKeys,
  type VerificationResult,
} from "@majikah/majik-signature";
import {
  MajikKey,
  MajikKeyAddress,
  MajikKeyError,
  MajikKeyFingerprint,
} from "@majikah/majik-key";

/**
 * Platform-neutral encrypted file-container model.
 *
 * MajikFile creates and reads MJKB binary containers without depending on a
 * storage provider, messaging model, account service, or network endpoint.
 * New containers created by create() use MJKB V4; V1–V3 are retained as
 * version-specific compatibility readers, with explicit V2/V3 writers.
 *
 * V4 uses a fixed header, deterministic-CBOR metadata, ML-KEM-768 recipient
 * key establishment, HKDF-SHA-256 key derivation, AES-256-GCM authenticated
 * records, and an encrypted final manifest. The exact wire contract is in
 * docs/MJKB_V4_WIRE_SPEC.md.
 *
 * The class facade accepts and returns complete byte arrays. Its create()
 * method collects the encrypted V4 output in memory, and decrypt() returns
 * the complete plaintext in memory. Use the MJKBV4 streaming namespace for
 * bounded-memory storage integrations; decrypt sinks must remain unpublished
 * until the final manifest and all stream checks pass.
 *
 * The library does not persist or manage private keys. Encryption accepts
 * public identity material; decryption requires the recipient's local secret
 * key. No key material is serialized into MajikFileJSON.
 *
 * Instances are built through static factories and sealed after construction.
 * Object.seal() prevents adding or removing fields while allowing supported
 * mutation of existing signature, binary, and decrypted-cache fields.
 *
 * Subclasses may reuse the protected _encryptCore() pipeline and override
 * the protected preprocessing/compression-policy hooks. The base class
 * remains unaware of messaging or storage-specific concerns.
 *
 * Binary format version and JSON record schema version are independent:
 * MJKB V4 is the current binary format, while FILE_SCHEMA_VERSION describes
 * the persisted MajikFile metadata record shape.
 */

// ── Batch / stats types ───────────────────────────────────────────────────

export interface BatchDecryptResult<T extends MajikFile = MajikFile> {
  success: boolean;
  decrypted: T[];
  errors: Array<{ id: string; reason: string }>;
}

export interface BatchLockResult {
  locked: number;
  skipped: number; // signed-only files
}

/** Internal shape returned by _encryptCore() — consumed by create() in this class and its subclasses. */
export interface EncryptCoreResult {
  binary: Uint8Array;
  ivHex: string;
  fileHash: string;
  sizeOriginal: number;
  sizeStored: number;
  resolvedMimeType: string | null;
  participants: MajikKeyAddress[];
  isGroup: boolean;
  /** Compression profile used, if the selected format applied compression. */
  compressionAlg?: string;
}

/** Input shape for _encryptCore() — the crypto-pipeline-only subset of a create() call. */
export interface EncryptCoreInput {
  data: Uint8Array | ArrayBuffer;
  identity: MajikFileEncryptionIdentity;
  recipients: MajikFileRecipient[];
  originalName: string | null;
  mimeType: string | null;
  bypassSizeLimit: boolean;
  compressionLevel?: number;
  /** Custom legacy codec. Accepted only by the explicit V2 compatibility writer. */
  compressor?: CompressionCodec;
  /**
   * Opaque passthrough to `_preProcess()`. Base ignores it entirely. A
   * subclass that overrides `_preProcess()` and needs extra platform data
   * to decide how to preprocess (e.g. MajikMessageFile needs FileContext
   * to decide whether to convert an image to WebP) passes it here and
   * casts it back inside its own override. Kept as `unknown` rather than
   * a generic type parameter to avoid threading generics through the
   * entire static method hierarchy for a single, rarely-needed hook.
   */
  preProcessExtra?: unknown;
  /** Binary format to write. New writes default to V4; V2/V3 are compatibility-only. */
  formatVersion?: 2 | 3 | 4;
}

export interface MajikFileInspection extends MjkbInspectionResult {
  /** True when a structurally sized MJKS trailer is attached; the signature is not verified. */
  readonly signatureAttached: boolean;
}

/**
 * Options for automatic predecessor migration into the canonical MJKB V4
 * shared-container format. The source decrypting identity and destination
 * encryption identity are separate so an authorized recipient can migrate
 * into a new recipient set.
 */
export interface MajikFileV4MigrationOptions {
  readonly sourceIdentity: MajikFileDecryptIdentity;
  readonly targetIdentity: MajikFileEncryptionIdentityInput;
  readonly recipients?: MajikFileRecipientInput[];
  /** Override source metadata; undefined preserves the source value. */
  readonly originalName?: string | null;
  /** Override source metadata; undefined preserves the source value. */
  readonly mimeType?: string | null;
  /** Defaults to the MIME-based compression policy. */
  readonly compressionApplied?: boolean;
  readonly compressionLevel?: number;
  /** Defaults to the existing 100 MiB Majik File size ceiling. */
  readonly maxBytes?: bigint | number;
  readonly maxTransformedBytes?: bigint | number;
  readonly maxZstdWindowBytes?: bigint | number;
  readonly signal?: AbortSignal;
}

/** Explicit provenance for the source artifact and the new V4 container. */
export interface MajikFileMigrationProvenance {
  readonly sourceVersion: 1 | 2 | 3;
  readonly targetVersion: 4;
  /** SHA-256 of the exact original artifact, including an optional MJKS trailer. */
  readonly sourceArtifactSha256: string;
  /** SHA-256 of the encrypted MJKB body without an optional MJKS trailer. */
  readonly sourceContainerSha256: string;
  readonly sourcePlaintextSha256: string;
  readonly targetContainerSha256: string;
  readonly sourceDecryption: "authenticated";
  /**
   * Whether the clear source metadata is bound by the source version's AEAD.
   * V1/V2 use no GCM AAD, so their JSON metadata remains unauthenticated even
   * when the ciphertext/tag authenticates successfully.
   */
  readonly sourceMetadataIntegrity: "bound-to-source-aead" | "not-bound-to-source-aead";
  readonly sourceSignature: {
    readonly attached: boolean;
    /** Exact signature JSON bytes from the old trailer, retained as source evidence. */
    readonly rawBytes: Uint8Array | null;
    readonly parsed: MajikSignatureRecordV1 | null;
    readonly verification: "not-verified";
    readonly scope: "source-container-only";
  };
}

/** Newly encrypted V4 binary and its source-only provenance record. */
export interface MajikFileV4MigrationResult {
  readonly binary: Uint8Array;
  readonly provenance: MajikFileMigrationProvenance;
}

/** A restored record whose predecessor binary was reconstructed as MJKB V4. */
export interface MajikFileV4ReconstructionResult {
  readonly file: MajikFile;
  /** Null when the supplied source was already V4. */
  readonly provenance: MajikFileMigrationProvenance | null;
}

/** Adaptive migration controls for a replayable Blob source and transactional destination. */
export interface MajikFileAdaptiveV4MigrationOptions extends MajikFileV4MigrationOptions {
  /**
   * Maximum source Blob size for the in-memory convenience path.
   * Larger V3 files stream directly to the supplied destination.
   * @default 32 MiB
   */
  readonly maxInMemoryBytes?: number;
  /** Maximum old MJKS JSON trailer retained in memory. @default 1 MiB */
  readonly maxSignatureBytes?: number;
}

/** Result of the adaptive migration strategy selected for one Blob source. */
export interface MajikFileAdaptiveV4MigrationResult {
  readonly strategy: "in-memory" | "streaming" | "streaming-fallback";
  readonly provenance: MajikFileMigrationProvenance;
}

export type { MajikFileV4MigrationSink };
export class MajikFile {
  // ── Metadata ─────────────────────────────────────────────────────────────

  protected readonly _id: string;
  protected readonly _schemaVersion: number;
  protected readonly _kind: string;
  protected readonly _userId: string;
  protected readonly _originalName: string | null;
  protected readonly _mimeType: string | null;
  protected readonly _sizeOriginal: number;
  protected readonly _sizeStored: number;
  protected readonly _fileHash: string;
  protected readonly _encryptionIv: string;
  protected readonly _participants: MajikKeyAddress[];
  protected readonly _kemAlg: string;
  protected readonly _cipherAlg: string;

  protected readonly _compressionLevel?: CompressionLevel | number;

  protected readonly _timestamp: string | null;
  protected _lastUpdate: string | null;
  protected readonly _isGroup: boolean;

  protected _signature: string | null;

  /** Encrypted .mjkb binary. NOT serialised via toJSON() — lives wherever the caller stores it. */
  protected _binary: Uint8Array | null;

  /** Runtime-only decrypted cache. Zeroized (not just dropped) on secureLock(). */
  protected _decrypted?: Uint8Array;

  // ── Constructor ────────────────────────────────────────────────────────────

  /**
   * Protected — instances are built through static factories (create(),
   * fromJSON(), fromJSONWithBlob()) so `_sealInstance()` can run only once
   * every field, base and subclass, has actually been assigned.
   */
  protected constructor(
    json: MajikFileJSON,
    binary: Uint8Array | null,
    isGroup: boolean,
  ) {
    this._id = json.id;
    this._schemaVersion = json.schema_version;
    this._kind = json.kind;
    this._userId = json.user_id;
    this._originalName = json.original_name;
    this._mimeType = json.mime_type;
    this._sizeOriginal = json.size_original;
    this._sizeStored = json.size_stored;
    this._fileHash = json.file_hash;
    this._encryptionIv = json.encryption_iv;
    this._participants = json.participants;
    this._kemAlg = json.kem_alg;
    this._cipherAlg = json.cipher_alg;
    this._compressionLevel = json.compression_level;
    this._timestamp = json.timestamp;
    this._lastUpdate = json.last_update;
    this._binary = binary;
    this._isGroup = isGroup;
    this._signature = json.signature;
  }

  /**
   * Seals the instance so no new properties can be added/removed. Called
   * as the last step of every static factory — see class-level doc comment
   * for why this lives here instead of the constructor.
   */
  protected _sealInstance(): this {
    Object.seal(this);
    return this;
  }

  // ── Getters ───────────────────────────────────────────────────────────────

  get id(): string {
    return this._id;
  }
  get schemaVersion(): number {
    return this._schemaVersion;
  }
  get kind(): string {
    return this._kind;
  }
  get userId(): string {
    return this._userId;
  }
  get originalName(): string | null {
    return this._originalName;
  }
  get mimeType(): string | null {
    return this._mimeType;
  }
  get sizeOriginal(): number {
    return this._sizeOriginal;
  }
  get sizeStored(): number {
    return this._sizeStored;
  }
  get fileHash(): string {
    return this._fileHash;
  }
  get sizeKB(): number {
    return Math.round((this._sizeOriginal / 1024) * 1000) / 1000;
  }
  get sizeMB(): number {
    return Math.round((this._sizeOriginal / 1024 ** 2) * 1000) / 1000;
  }
  get sizeGB(): number {
    return Math.round((this._sizeOriginal / 1024 ** 3) * 1000) / 1000;
  }
  get sizeTB(): number {
    return Math.round((this._sizeOriginal / 1024 ** 4) * 1000) / 1000;
  }
  get encryptionIv(): string {
    return this._encryptionIv;
  }
  get kemAlg(): string {
    return this._kemAlg;
  }
  get cipherAlg(): string {
    return this._cipherAlg;
  }
  get participants(): MajikKeyAddress[] {
    return this._participants;
  }
  get timestamp(): string | null {
    return this._timestamp;
  }
  get lastUpdate(): string | null {
    return this._lastUpdate;
  }
  /** True if the encrypted .mjkb binary is loaded in memory. */
  get hasBinary(): boolean {
    return this._binary !== null;
  }
  /** True if this file was encrypted for multiple recipients. */
  get isGroup(): boolean {
    return this._isGroup;
  }
  /** True if this file was encrypted for a single recipient (the owner). */
  get isSingle(): boolean {
    return !this._isGroup;
  }
  get hasDecryptedFile(): boolean {
    return this._decrypted !== undefined;
  }
  /** The cached decrypted file, if decryptHydrate() has run this session. */
  get decryptedFile(): Uint8Array | undefined {
    return this._decrypted;
  }

  get compressionLevel(): number | null {
    return this._compressionLevel || null;
  }

  // ── SIGNATURE ─────────────────────────────────────────────────────────────

  /** Serialized base64 signature string. Stored as a plain text column. Null when unsigned. */
  get signatureRaw(): string | null {
    return this._signature;
  }

  /**
   * Deserialize and return the attached MajikSignature instance.
   * Returns null if no signature is attached or the stored value is malformed.
   */
  get signature(): MajikSignatureRecordV1 | null {
    if (!this._signature?.trim()) return null;
    try {
      return MajikSignatureRecordV1.deserialize(this._signature);
    } catch {
      return null;
    }
  }

  /** True if a structurally valid signature is attached. Does NOT cryptographically verify. */
  get isSigned(): boolean {
    return this._signature?.trim() ? true : false;
  }

  // ── EXTENSIBILITY HOOKS (overridden by subclasses) ────────────────────────

  /**
   * No-op by default — returns the input unchanged. MajikMessageFile
   * overrides this to convert certain FileContexts to WebP before
   * compression/encryption. See class-level doc comment for the dispatch
   * mechanism (late-bound static `this`).
   */
  protected static async _preProcess(
    raw: Uint8Array,
    mimeType: string | null,
    _extra?: unknown,
  ): Promise<{ bytes: Uint8Array; mimeType: string | null }> {
    return { bytes: raw, mimeType };
  }

  /**
   * Mime-only compression policy by default. A subclass may override to
   * fold in additional context, but the base default alone is what makes
   * legacy v1 binaries (which lack the `z` flag) decodable without the
   * base layer needing to know what a FileContext is.
   */
  protected static _resolveCompressionPolicy(mimeType: string | null): boolean {
    return shouldCompressMime(mimeType);
  }

  // ── ENCRYPT CORE (shared by create() here and in every subclass) ─────────

  /**
   * Hash → preprocess (hook) → compress (policy hook) → encrypt →
   * encode .mjkb. Called directly (not inherited via create()) by every
   * subclass's own create() implementation, since each layers different
   * extra fields on top of the result.
   *
   * Zeroization: every derived secret (ML-KEM shared secrets, the random
   * group AES key) is wiped immediately after use via withZeroize()/
   * secureFill(), in a `finally` so cleanup survives an early throw.
   *
   * @throws MajikFileError on validation or crypto failure.
   */
  protected static async _encryptCore(
    input: EncryptCoreInput,
  ): Promise<EncryptCoreResult> {
    const raw = normaliseToUint8Array(input.data);

    MajikFileValidator.assertNonEmptyData(raw.byteLength);
    MajikFileValidator.assertSizeWithinLimit(
      raw.byteLength,
      MAX_FILE_SIZE_BYTES,
      input.bypassSizeLimit,
    );
    if (!input.identity?.fingerprint?.trim()) {
      throw MajikFileError.invalidInput("identity.fingerprint is required");
    }
    MajikFileValidator.assertMlKemPublicKey(
      input.identity.mlKemPublicKey,
      "identity.mlKemPublicKey",
    );
    for (let i = 0; i < input.recipients.length; i++) {
      const r = input.recipients[i];
      if (!r.fingerprint?.trim()) {
        throw MajikFileError.invalidInput(
          `recipients[${i}].fingerprint is required`,
        );
      }
      MajikFileValidator.assertMlKemPublicKey(
        r.mlKemPublicKey,
        `recipients[${i}].mlKemPublicKey`,
      );
    }

    try {
      // Hash the ORIGINAL bytes — before any preprocessing/compression —
      // so dedup stays stable regardless of what a subclass's preprocess
      // hook does to the bytes downstream.
      const fileHash = sha256Hex(raw);

      const { bytes: processedBytes, mimeType: resolvedMimeType } =
        await this._preProcess(raw, input.mimeType, input.preProcessExtra);

      const compress = this._resolveCompressionPolicy(resolvedMimeType);
      const codec = input.compressor ?? ZSTD_CODEC;

      const formatVersion = input.formatVersion ?? 4;

      if (formatVersion === 4) {
        if (input.compressor) {
          throw MajikFileError.invalidInput(
            "MJKB V4 uses its frozen Zstandard codec. Custom CompressionCodec implementations require the explicit legacy V2 writer.",
          );
        }

        const cleanedRecipients = deduplicateRecipients(
          input.recipients,
          input.identity.fingerprint,
        );
        MajikFileValidator.assertRecipientLimit(
          cleanedRecipients.length,
          MAX_GROUP_RECIPIENTS,
        );

        const chunks: Uint8Array[] = [];
        try {
          const encrypted = await encryptMjkbV4SharedContainer(
            processedBytes,
            new WritableStream<Uint8Array>({
              write(chunk) {
                chunks.push(chunk.slice());
              },
            }),
            {
              owner: input.identity,
              recipients: cleanedRecipients,
              file: {
                name: input.originalName,
                mimeType: resolvedMimeType,
                // V4 binds the byte length of the exact stream plaintext.
                // The record's legacy size_original field remains the raw
                // caller input length, matching the existing record contract.
                originalSize: BigInt(processedBytes.byteLength),
              },
            },
            {
              compressionApplied: compress,
              compressionLevel: input.compressionLevel ?? 6,
              maxBytes: input.bypassSizeLimit
                ? BigInt(Number.MAX_SAFE_INTEGER)
                : BigInt(MAX_FILE_SIZE_BYTES),
              maxTransformedBytes: input.bypassSizeLimit
                ? BigInt(Number.MAX_SAFE_INTEGER)
                : BigInt(MAX_FILE_SIZE_BYTES),
            },
          );

          const sizeStored = chunks.reduce((total, chunk) => {
            const next = total + chunk.byteLength;
            if (!Number.isSafeInteger(next)) {
              throw MajikFileError.sizeExceeded(
                Number.MAX_SAFE_INTEGER,
                Number.MAX_SAFE_INTEGER,
              );
            }
            return next;
          }, 0);
          const binary = new Uint8Array(sizeStored);
          let offset = 0;
          for (const chunk of chunks) {
            binary.set(chunk, offset);
            offset += chunk.byteLength;
            secureFill(chunk);
          }

          const ivHex = Array.from(encrypted.metadata.header.nonceBase)
            .map((byte) => byte.toString(16).padStart(2, "0"))
            .join("");
          return {
            binary,
            ivHex,
            fileHash,
            sizeOriginal: raw.byteLength,
            sizeStored,
            resolvedMimeType,
            participants: [
              input.identity.publicKey,
              ...cleanedRecipients.map((recipient) => recipient.publicKey),
            ],
            isGroup: cleanedRecipients.length > 0,
            compressionAlg: compress ? COMPRESSION_SUITE.alg : undefined,
          };
        } catch (error) {
          for (const chunk of chunks) secureFill(chunk);
          throw error;
        }
      }

      // V3 remains an explicit predecessor writer for compatibility tests
      // and consumers that have not moved to deterministic-CBOR V4.
      if (formatVersion === 3 && !input.compressor) {
        const { binary, result } = await encryptBytesToMjkbV3(
          processedBytes,
          input.identity,
          input.recipients,
          input.originalName,
          resolvedMimeType,
          compress,
          input.compressionLevel ?? 6,
        );
        return {
          binary,
          ivHex: result.encryptionIv,
          fileHash,
          sizeOriginal: raw.byteLength,
          sizeStored: binary.byteLength,
          resolvedMimeType,
          participants: result.participants,
          isGroup: result.isGroup,
          compressionAlg: undefined,
        };
      }

      const compressed = compress
        ? await codec.compress(processedBytes, input.compressionLevel)
        : processedBytes;
      // Only stamp an algorithm tag when it's both compressed AND not the
      // default codec — this is what keeps every existing call site's
      // payload/JSON output byte-for-byte identical to before pluggable
      // compression existed. See hasCompressionAlg() in mjkb-codec.ts.
      const compressionAlg =
        compress && codec.alg !== COMPRESSION_SUITE.alg ? codec.alg : undefined;

      const iv = generateRandomBytes(IV_LENGTH);
      const ivHex = Array.from(iv)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");

      const cleanedRecipients = deduplicateRecipients(
        input.recipients,
        input.identity.fingerprint,
      );
      MajikFileValidator.assertRecipientLimit(
        cleanedRecipients.length,
        MAX_GROUP_RECIPIENTS,
      );

      const allRecipients: MajikFileRecipient[] = [
        {
          fingerprint: input.identity.fingerprint,
          mlKemPublicKey: input.identity.mlKemPublicKey,
          publicKey: input.identity.publicKey,
        },
        ...cleanedRecipients,
      ];
      const participantPubKeys = allRecipients.map((r) => r.publicKey);
      const isGroupFile = cleanedRecipients.length > 0;

      let ciphertext: Uint8Array;
      let payload: MjkbPayload;

      if (!isGroupFile) {
        const { sharedSecret, cipherText: mlKemCT } = mlKemEncapsulate(
          input.identity.mlKemPublicKey,
        );
        ciphertext = withZeroize([sharedSecret], () =>
          aesGcmEncrypt(sharedSecret, iv, compressed),
        );
        payload = {
          mlKemCipherText: arrayToBase64(mlKemCT),
          n: input.originalName ?? null,
          m: resolvedMimeType ?? null,
          z: compress,
          ca: compressionAlg,
        };
      } else {
        const aesKey = generateRandomBytes(AES_KEY_LEN);
        try {
          ciphertext = aesGcmEncrypt(aesKey, iv, compressed);
          const keys: MajikFileGroupKey[] = allRecipients.map((r) => {
            const { sharedSecret, cipherText: mlKemCT } = mlKemEncapsulate(
              r.mlKemPublicKey,
            );
            return withZeroize([sharedSecret], () => {
              const encryptedAesKey = new Uint8Array(AES_KEY_LEN);
              for (let i = 0; i < AES_KEY_LEN; i++) {
                encryptedAesKey[i] = aesKey[i] ^ sharedSecret[i];
              }
              return {
                fingerprint: r.fingerprint,
                mlKemCipherText: arrayToBase64(mlKemCT),
                encryptedAesKey: arrayToBase64(encryptedAesKey),
              };
            });
          });
          payload = {
            keys,
            n: input.originalName ?? null,
            m: resolvedMimeType ?? null,
            z: compress,
            ca: compressionAlg,
          };
        } finally {
          secureFill(aesKey);
        }
      }

      const mjkbBytes = encodeMjkb(iv, payload, ciphertext);

      return {
        binary: mjkbBytes,
        ivHex,
        fileHash,
        sizeOriginal: raw.byteLength,
        sizeStored: mjkbBytes.byteLength,
        resolvedMimeType,
        participants: participantPubKeys,
        isGroup: isGroupFile,
        compressionAlg,
      };
    } catch (err) {
      if (err instanceof MajikFileError) throw err;
      throw MajikFileError.encryptionFailed(err);
    }
  }

  // ── CREATE ────────────────────────────────────────────────────────────────

  /**
   * Encrypt plaintext into a shared-mode MJKB V4 container and return a
   * sealed base MajikFile instance. The owner is an explicit recipient;
   * options.recipients adds other public recipients.
   *
   * The facade assembles the final binary in memory. Use MJKBV4 streaming
   * APIs for bounded-memory storage writes. Custom compression codecs are
   * not accepted by this V4 writer.
   *
   * @param options File bytes, owner identity, record owner, and optional recipients/metadata.
   * @returns A sealed MajikFile containing the V4 binary and record metadata.
   * @throws MajikFileError for invalid identities, recipients, limits, or encoding failures.
   */
  static async create(options: MajikFileCreateOptions): Promise<MajikFile> {
    return MajikFile._createWithFormat(options, 4);
  }

  /**
   * Write an MJKB V3 compatibility container.
   *
   * Use create() for new files. V3 uses the historical JSON payload and
   * authenticated chunk-stream profile; it does not accept custom codecs.
   *
   * @param options Same file and identity input as create().
   * @returns A sealed instance backed by an MJKB V3 binary.
   */
  static async createV3(options: MajikFileCreateOptions): Promise<MajikFile> {
    if (options.compressor) {
      throw MajikFileError.invalidInput(
        "MJKB V3 uses the standard Zstandard streaming profile; custom compression codecs require createV2().",
      );
    }
    return MajikFile._createWithFormat(options, 3);
  }

  /**
   * Write an MJKB V2 whole-buffer compatibility container.
   *
   * Use only when an existing consumer requires V2. This is the only
   * facade writer that accepts a custom CompressionCodec.
   *
   * @param options Same file and identity input as create().
   * @returns A sealed instance backed by an MJKB V2 binary.
   */
  static async createV2(options: MajikFileCreateOptions): Promise<MajikFile> {
    return MajikFile._createWithFormat(options, 2);
  }

  private static async _createWithFormat(
    options: MajikFileCreateOptions,
    formatVersion: 2 | 3 | 4,
  ): Promise<MajikFile> {
    const {
      data,
      identity,
      recipients = [],
      originalName = null,
      mimeType: rawMimeType = null,
      id = generateUUID(),
      bypassSizeLimit = false,
      compressionLevel,
      compressor,
      userId,
    } = options;

    MajikFileValidator.assertUserId(userId);
    if (!identity) throw MajikFileError.invalidInput("identity is required");

    const encryptionIdentity = normalizeMajikFileEncryptionIdentity(identity);
    const normalizedRecipients = recipients.map((recipient, index) =>
      normalizeMajikFileRecipient(recipient, `recipients[${index}]`),
    );

    const mimeType =
      rawMimeType ??
      (originalName ? inferMimeTypeFromFilename(originalName) : null);

    const core = await MajikFile._encryptCore({
      data,
      identity: encryptionIdentity,
      recipients: normalizedRecipients,
      originalName,
      mimeType,
      bypassSizeLimit,
      compressionLevel,
      compressor,
      formatVersion,
    });

    const now = new Date().toISOString();
    const json: MajikFileJSON = {
      id,
      schema_version: FILE_SCHEMA_VERSION,
      kind: "file",
      user_id: userId,
      original_name: originalName,
      mime_type: core.resolvedMimeType,
      size_original: core.sizeOriginal,
      size_stored: core.sizeStored,
      file_hash: core.fileHash,
      encryption_iv: core.ivHex,
      participants: core.participants,
      kem_alg: CRYPTO_SUITE.kemAlg,
      cipher_alg: CRYPTO_SUITE.cipherAlg,
      timestamp: now,
      last_update: now,
      signature: null,
      compression_level: compressionLevel,
      compression_alg: core.compressionAlg,
    };

    const instance = new MajikFile(json, core.binary, core.isGroup);
    instance.validate();
    return instance._sealInstance();
  }

  // ── CREATE AND SIGN ───────────────────────────────────────────────────────

  /**
   * Create a new V4 file and sign its encrypted binary with the supplied key.
   * The signature is attached to the returned instance; it is not a signature
   * over decrypted plaintext.
   *
   * @param options V4 file creation options.
   * @param key Unlocked Majik Key signing identity.
   * @param signOptions Optional content type and timestamp metadata.
   * @returns The V4-backed MajikFile with its signature attached.
   */
  static async createAndSign(
    options: MajikFileCreateOptions,
    key: MajikKey,
    signOptions?: { contentType?: string; timestamp?: string },
  ): Promise<MajikFile> {
    const file = await MajikFile.create(options);
    await file.sign(key, signOptions);
    return file;
  }

  // ── IDENTITY RESOLUTION (decrypt-related methods) ─────────────────────────

  private static _isMajikKey<T>(v: MajikKey | T): v is MajikKey {
    return v instanceof MajikKey;
  }

  /**
   * Resolve any accepted decrypt-identity shape down to the minimal
   * { fingerprint, mlKemSecretKey } pair, validating along the way.
   * Every decrypt-related method funnels through this.
   *
   * @throws MajikFileError if identity is missing or the ML-KEM secret key
   *         is the wrong length.
   * @throws MajikKeyError if a MajikKey input is locked or has no ML-KEM
   *         secret key loaded.
   */
  private static _resolveDecryptIdentity(
    input: MajikFileDecryptIdentity,
  ): Pick<MajikFileIdentity, "fingerprint" | "mlKemSecretKey"> {
    if (!input) {
      throw MajikFileError.invalidInput("identity is required for decryption");
    }

    const normalized = normalizeMajikFileDecryptionIdentity(input);
    return {
      fingerprint: normalized.fingerprint,
      mlKemSecretKey: normalized.mlKemSecretKey,
    };
  }

  /**
   * Inspect public MJKB V1–V4 metadata without decrypting the file or
   * requiring a private key. Blob input is read into memory.
   *
   * Structural parsing does not authenticate encrypted content, validate a
   * final AEAD manifest, or verify an optional MJKS signature. The returned
   * cryptographicIntegrity field is therefore always "not-verified".
   */
  static async inspect(
    source: Blob | Uint8Array | ArrayBuffer,
  ): Promise<MajikFileInspection> {
    const input = await normaliseToUint8ArrayAsync(source);
    let body = input;
    let signatureAttached = false;

    const hasTrailerMagic =
      input.byteLength >= MJKS_MAGIC_LEN &&
      input[input.byteLength - 4] === MJKS_MAGIC[0] &&
      input[input.byteLength - 3] === MJKS_MAGIC[1] &&
      input[input.byteLength - 2] === MJKS_MAGIC[2] &&
      input[input.byteLength - 1] === MJKS_MAGIC[3];

    if (hasTrailerMagic) {
      if (input.byteLength < MJKS_OVERHEAD + 1) {
        throw MajikFileError.formatError("Malformed MJKS trailer: truncated length field");
      }
      const lengthOffset = input.byteLength - MJKS_OVERHEAD;
      const signatureLength =
        input[lengthOffset]! * 0x1_000000 +
        input[lengthOffset + 1]! * 0x1_0000 +
        input[lengthOffset + 2]! * 0x100 +
        input[lengthOffset + 3]!;
      const bodyLength = lengthOffset - signatureLength;
      if (
        signatureLength <= 0 ||
        !Number.isSafeInteger(signatureLength) ||
        bodyLength < 5
      ) {
        throw MajikFileError.formatError("Malformed MJKS trailer: invalid signature length");
      }
      body = input.subarray(0, bodyLength);
      signatureAttached = true;
    }

    const inspection = inspectMjkbWithProtocol(body);
    return Object.freeze({
      ...inspection,
      signatureAttached,
    });
  }

  /**
   * Automatically detect and migrate an MJKB V1, V2, or V3 container into
   * the canonical V4 shared-container format.
   *
   * The source is never modified. The exact version-specific reader must
   * successfully authenticate/decrypt and decompress the source before any
   * V4 output is emitted. The source decrypting identity is distinct from
   * the new V4 owner/recipient set.
   *
   * V4 inputs are already current and are rejected rather than needlessly
   * re-encrypted. Use the explicit V4 reader for authenticated V4 reads.
   *
   * Any MJKS trailer is retained verbatim in provenance as unverified evidence
   * scoped only to the old source container. It is never attached to or
   * represented as a signature over the new V4 bytes.
   */
  static async migrateToV4(
    source: Blob | Uint8Array | ArrayBuffer,
    options: MajikFileV4MigrationOptions,
  ): Promise<MajikFileV4MigrationResult> {
    if (!options || typeof options !== "object") {
      throw MajikFileError.invalidInput("V4 migration options are required");
    }
    if (!options.sourceIdentity) {
      throw MajikFileError.invalidInput("sourceIdentity is required for migration");
    }
    if (!options.targetIdentity) {
      throw MajikFileError.invalidInput("targetIdentity is required for migration");
    }

    const sourceIdentity = normalizeMajikFileDecryptionIdentity(options.sourceIdentity);
    const targetIdentity = normalizeMajikFileEncryptionIdentity(options.targetIdentity);
    const recipients = (options.recipients ?? []).map((recipient, index) =>
      normalizeMajikFileRecipient(recipient, `recipients[${index}]`),
    );

    const sourceArtifact = await normaliseToUint8ArrayAsync(source);
    const inspection = await MajikFile.inspect(sourceArtifact);
    if (inspection.version === MJKB_V4_FORMAT_VERSION) {
      throw MajikFileError.invalidInput(
        "MJKB V4 is already current; migration accepts predecessor versions V1–V3 only",
      );
    }
    const sourceVersion = inspection.version;
    const sourceContainer = MajikFile.stripMjksTrailer(sourceArtifact);

    let signatureRawBytes: Uint8Array | null = null;
    if (inspection.signatureAttached) {
      const lengthOffset = sourceArtifact.byteLength - MJKS_OVERHEAD;
      const signatureLength = new DataView(
        sourceArtifact.buffer,
        sourceArtifact.byteOffset + lengthOffset,
        4,
      ).getUint32(0, false);
      const signatureStart = lengthOffset - signatureLength;
      signatureRawBytes = sourceArtifact.slice(signatureStart, lengthOffset);
    }
    const parsedSourceSignature = inspection.signatureAttached
      ? MajikFile.extractMjksSignature(sourceArtifact)
      : null;

    // V1, V2, and V3 dispatch to their own fixed readers. Their authentication
    // and decompression must finish before any destination writer is created.
    const plaintext = await MajikFile.decrypt(
      sourceContainer,
      sourceIdentity,
    );

    try {
      const originalName = options.originalName === undefined
        ? inspection.file.name
        : options.originalName;
      const mimeType = options.mimeType === undefined
        ? inspection.file.mimeType
        : options.mimeType;
      const chunks: Uint8Array[] = [];
      const destination = new WritableStream<Uint8Array>({
        write(chunk) { chunks.push(chunk.slice()); },
      });
      const maxBytes = options.maxBytes ?? MAX_FILE_SIZE_BYTES;
      await encryptMjkbV4SharedContainer(
        plaintext,
        destination,
        {
          owner: targetIdentity,
          recipients,
          file: {
            name: originalName,
            mimeType,
            originalSize: BigInt(plaintext.byteLength),
          },
        },
        {
          compressionApplied: options.compressionApplied ?? shouldCompressMime(mimeType),
          compressionLevel: options.compressionLevel,
          maxBytes,
          maxTransformedBytes: options.maxTransformedBytes,
          maxZstdWindowBytes: options.maxZstdWindowBytes,
          signal: options.signal,
        },
      );

      const targetByteLength = chunks.reduce((total, chunk) => total + chunk.byteLength, 0);
      const targetBinary = new Uint8Array(targetByteLength);
      let targetOffset = 0;
      for (const chunk of chunks) {
        targetBinary.set(chunk, targetOffset);
        targetOffset += chunk.byteLength;
      }

      const provenance: MajikFileMigrationProvenance = Object.freeze({
        sourceVersion,
        targetVersion: 4 as const,
        sourceArtifactSha256: sha256Hex(sourceArtifact),
        sourceContainerSha256: sha256Hex(sourceContainer),
        sourcePlaintextSha256: sha256Hex(plaintext),
        targetContainerSha256: sha256Hex(targetBinary),
        sourceDecryption: "authenticated" as const,
        sourceMetadataIntegrity:
          sourceVersion === 3 ? "bound-to-source-aead" as const : "not-bound-to-source-aead" as const,
        sourceSignature: Object.freeze({
          attached: inspection.signatureAttached,
          rawBytes: signatureRawBytes,
          parsed: parsedSourceSignature,
          verification: "not-verified" as const,
          scope: "source-container-only" as const,
        }),
      });

      return Object.freeze({ binary: targetBinary, provenance });
    } finally {
      secureFill(plaintext);
    }
  }
  /**
   * Adaptive, transactional migration for replayable Blob sources.
   *
   * Small inputs first use migrateToV4(). Larger V3 inputs stream through
   * the authenticated V3 record reader; larger V1/V2 inputs use a two-pass
   * streaming decryptor that preserves their original single-message
   * AES-GCM authentication tag. Recognized recoverable allocation failures
   * retry from the original replayable Blob through the matching stream path.
   *
   * V1/V2 streaming supports uncompressed bytes and the built-in Zstandard
   * codec. Its first pass verifies/decompresses the source while calculating
   * exact plaintext size and SHA-256; its second pass repeats those checks
   * while feeding the V4 encryptor. Rust/WASM GCM update chunks are provisional
   * plaintext until final-tag verification and must never be sent to a
   * published plaintext destination.
   *
   * The destination must remain unpublished until commit(). Any source,
   * decompression, size, digest, or V4 writer failure aborts the staged bytes.
   */
  static async migrateToV4Adaptive(
    source: Blob,
    destination: MajikFileV4MigrationSink,
    options: MajikFileAdaptiveV4MigrationOptions,
  ): Promise<MajikFileAdaptiveV4MigrationResult> {
    if (!source || typeof source.slice !== "function") {
      throw MajikFileError.invalidInput("migrateToV4Adaptive requires a replayable Blob source");
    }
    if (
      !destination ||
      typeof destination.write !== "function" ||
      typeof destination.commit !== "function" ||
      typeof destination.abort !== "function"
    ) {
      throw MajikFileError.invalidInput(
        "migrateToV4Adaptive requires a transactional destination with write, commit, and abort",
      );
    }
    if (!options || typeof options !== "object") {
      throw MajikFileError.invalidInput("V4 migration options are required");
    }
    const maxInMemoryBytes =
      options.maxInMemoryBytes ?? 32 * 1024 * 1024;
    if (
      !Number.isSafeInteger(maxInMemoryBytes) ||
      maxInMemoryBytes < 0
    ) {
      throw MajikFileError.invalidInput(
        "maxInMemoryBytes must be a non-negative safe integer",
      );
    }

    const normalizedOptions = {
      ...options,
      sourceIdentity: normalizeMajikFileDecryptionIdentity(options.sourceIdentity),
      targetIdentity: normalizeMajikFileEncryptionIdentity(options.targetIdentity),
      recipients: (options.recipients ?? []).map((recipient, index) =>
        normalizeMajikFileRecipient(recipient, `recipients[${index}]`),
      ),
    };

    const prepared = await prepareMjkbBlob(
      source,
      normalizedOptions.maxSignatureBytes ?? 1024 * 1024,
    );
    if (prepared.inspection.version === MJKB_V4_FORMAT_VERSION) {
      throw MajikFileError.invalidInput(
        "MJKB V4 is already current; migration accepts predecessor versions V1–V3 only",
      );
    }
    const sourceVersion = prepared.inspection.version;

    const streamingOptions = {
      sourceIdentity: MajikFile._resolveDecryptIdentity(normalizedOptions.sourceIdentity),
      targetIdentity: normalizedOptions.targetIdentity,
      recipients: normalizedOptions.recipients,
      originalName: options.originalName,
      mimeType: options.mimeType,
      compressionApplied: options.compressionApplied,
      compressionLevel: options.compressionLevel,
      maxBytes: options.maxBytes,
      maxTransformedBytes: options.maxTransformedBytes,
      maxZstdWindowBytes: options.maxZstdWindowBytes,
      maxSignatureBytes: options.maxSignatureBytes,
      signal: options.signal,
    };

    const streamV3 = async (): Promise<MajikFileAdaptiveV4MigrationResult> => {
      const provenance = await migrateV3BlobToV4Stream(
        source,
        destination,
        streamingOptions,
      );
      return Object.freeze({ strategy: "streaming" as const, provenance });
    };

    const streamLegacy = async (): Promise<MajikFileAdaptiveV4MigrationResult> => {
      const provenance = await migrateV1V2BlobToV4Stream(
        source,
        destination,
        streamingOptions,
      );
      return Object.freeze({ strategy: "streaming" as const, provenance });
    };

    if (source.size > maxInMemoryBytes) {
      return sourceVersion === 3 ? streamV3() : streamLegacy();
    }

    let migrated: MajikFileV4MigrationResult;
    try {
      migrated = await MajikFile.migrateToV4(source, normalizedOptions);
    } catch (error) {
      if (isRecoverableMemoryPressure(error)) {
        const fallback = sourceVersion === 3
          ? await streamV3()
          : await streamLegacy();
        return Object.freeze({
          strategy: "streaming-fallback" as const,
          provenance: fallback.provenance,
        });
      }
      throw error;
    }

    let committed = false;
    try {
      const chunkSize = 64 * 1024;
      for (let offset = 0; offset < migrated.binary.byteLength; offset += chunkSize) {
        await destination.write(
          migrated.binary.subarray(
            offset,
            Math.min(migrated.binary.byteLength, offset + chunkSize),
          ),
        );
      }
      await destination.commit();
      committed = true;
      return Object.freeze({
        strategy: "in-memory" as const,
        provenance: migrated.provenance,
      });
    } catch (error) {
      try {
        if (!committed) await destination.abort(error);
      } catch (cleanupError) {
        throw new AggregateError(
          [error, cleanupError],
          "In-memory V4 migration failed and destination rollback also failed",
        );
      }
      throw error;
    } finally {
      secureFill(migrated.binary);
    }
  }

  // ── DECRYPT (static) ──────────────────────────────────────────────────────

  /**
   * Core decrypt routine shared by decrypt() and decryptWithMetadata().
   * It validates the input identity, strips an optional MJKS trailer, and
   * delegates to the handler selected by the declared MJKB version.
   * V1/V2 whole-buffer decryption and V3 streaming decryption live in their
   * version-specific protocol handlers.
   *
   * The selected handler owns legacy key recovery, authentication,
   * compression semantics, and zeroization. A parse, authentication, or
   * decompression failure is terminal; the dispatcher never tries another
   * protocol version.
   */
  /**
   * Resolve the version-neutral decrypt identity into the V4 recipient
   * contract. Supplying the public identity and KEM public key enables the
   * additional local metadata/fingerprint checks; a fingerprint + secret-key
   * identity remains supported for backwards compatibility.
   */
  private static _resolveV4DecryptIdentity(
    input: MajikFileDecryptIdentity,
  ): MjkbV4DecryptIdentity {
    return normalizeMajikFileDecryptionIdentity(input);
  }

  /** Decrypt one V4 container into a quarantined in-memory staging sink. */
  private static async _decryptV4InMemory(
    raw: Uint8Array,
    identity: MajikFileDecryptIdentity,
    options?: MajikFileDecryptOptions,
  ): Promise<{
    bytes: Uint8Array;
    payload: { n: string | null; m: string | null };
  }> {
    const inspection = inspectMjkbWithProtocol(raw);
    if (inspection.version !== MJKB_V4_FORMAT_VERSION) {
      throw MajikFileError.invalidInput("The V4 in-memory reader requires an MJKB V4 container");
    }

    const chunks: Uint8Array[] = [];
    let committed = false;
    const staging = {
      write(bytes: Uint8Array): void {
        // The stream reader may wipe its output as soon as write resolves.
        chunks.push(bytes.slice());
      },
      commit(): void {
        committed = true;
      },
      abort(): void {
        for (const chunk of chunks) secureFill(chunk);
        chunks.length = 0;
      },
    };

    try {
      const localIdentity = MajikFile._resolveV4DecryptIdentity(identity);
      const decryptOptions = {
        maxBytes: options?.maxBytes ?? MAX_FILE_SIZE_BYTES,
        ...(options?.maxTransformedBytes === undefined
          ? {}
          : { maxTransformedBytes: options.maxTransformedBytes }),
        ...(options?.maxZstdWindowBytes === undefined
          ? {}
          : { maxZstdWindowBytes: options.maxZstdWindowBytes }),
        ...(options?.maxExpansionRatio === undefined
          ? {}
          : { maxExpansionRatio: options.maxExpansionRatio }),
      };
      const result = inspection.distributionMode === "per-recipient"
        ? await decryptMjkbV4PerRecipientContainer(
            raw,
            staging,
            localIdentity,
            decryptOptions,
          )
        : await decryptMjkbV4SharedContainer(
            raw,
            staging,
            localIdentity,
            decryptOptions,
          );

      if (!committed) {
        throw MajikFileError.decryptionFailed(
          "MJKB V4 reader returned before the authenticated stream was committed",
        );
      }
      const byteLength = chunks.reduce((total, chunk) => {
        const next = total + chunk.byteLength;
        if (!Number.isSafeInteger(next)) {
          throw MajikFileError.sizeExceeded(Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER);
        }
        return next;
      }, 0);
      if (BigInt(byteLength) !== result.originalBytes) {
        throw MajikFileError.decryptionFailed(
          "MJKB V4 staged plaintext length does not match its authenticated manifest",
        );
      }

      const bytes = new Uint8Array(byteLength);
      let offset = 0;
      for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.byteLength;
        secureFill(chunk);
      }
      chunks.length = 0;
      return {
        bytes,
        payload: {
          n: result.metadata.payload.file.name,
          m: result.metadata.payload.file.mimeType,
        },
      };
    } catch (error) {
      for (const chunk of chunks) secureFill(chunk);
      chunks.length = 0;
      throw error;
    }
  }

  private static async _decryptCore(
    source: Blob | Uint8Array | ArrayBuffer,
    identity: MajikFileDecryptIdentity,
    options?: MajikFileDecryptOptions,
  ): Promise<{ bytes: Uint8Array; payload: { n: string | null; m: string | null } }> {
    const resolved = MajikFile._resolveDecryptIdentity(identity);

    try {
      const raw = MajikFile.stripMjksTrailer(
        await normaliseToUint8ArrayAsync(source),
      );
      if (raw.byteLength > 4 && raw[4] === MJKB_V4_FORMAT_VERSION) {
        return await MajikFile._decryptV4InMemory(raw, identity, options);
      }
      const decrypted = await decryptMjkbWithProtocol(raw, resolved, options);
      return {
        bytes: decrypted.bytes,
        payload: {
          n: decrypted.payload.n,
          m: decrypted.payload.m,
        },
      };
    } catch (err) {
      if (err instanceof MajikFileError) throw err;
      throw MajikFileError.decryptionFailed("File decryption failed", err);
    }
  }

  /**
   * Decrypt an MJKB V1–V4 artifact and return the complete plaintext buffer.
   *
   * V4 wrapper, records, final manifest, content digest, lengths, compression,
   * output limit, and exact EOF are validated before plaintext is returned.
   * This convenience facade defaults to a 100 MiB V4 plaintext ceiling and is
   * memory-buffered; use MJKBV4 streaming readers for larger sources.
   *
   * maxBytes, maxTransformedBytes, maxZstdWindowBytes, and maxExpansionRatio
   * configure V4 resource limits. The compressors option applies only to
   * legacy containers naming a custom codec.
   *
   * @param source Encrypted binary as Blob, Uint8Array, or ArrayBuffer.
   * @param identity The local recipient identity or unlocked MajikKey.
   * @param options V4 resource ceilings and optional legacy compression codecs.
   * @returns Complete decrypted plaintext bytes.
   * @throws MajikFileError for invalid input, wrong credentials, authentication,
   * format, decompression, or compatibility failures.
   * @throws MajikKeyError when a supplied MajikKey is locked or lacks key material.
   */
  static async decrypt(
    source: Blob | Uint8Array | ArrayBuffer,
    identity: MajikFileDecryptIdentity,
    options?: MajikFileDecryptOptions,
  ): Promise<Uint8Array> {
    const { bytes } = await MajikFile._decryptCore(source, identity, options);
    return bytes;
  }

  /**
   * Decrypt a container and return plaintext and file metadata.
   * The optional signature input is deserialized only; it is not verified.
   * Verify an attached signature separately with the appropriate verification API.
   *
   * @param source Encrypted binary as Blob, Uint8Array, or ArrayBuffer.
   * @param identity Local decrypt identity.
   * @param signatureRaw Optional serialized Majik Signature record.
   * @param options V4 resource ceilings and optional legacy compression codecs.
   */
  static async decryptWithMetadata(
    source: Blob | Uint8Array | ArrayBuffer,
    identity: MajikFileDecryptIdentity,
    signatureRaw?: string | null,
    options?: MajikFileDecryptOptions,
  ): Promise<{
    bytes: Uint8Array;
    originalName: string | null;
    mimeType: string | null;
    signature: MajikSignatureRecordV1 | null;
  }> {
    const { bytes, payload } = await MajikFile._decryptCore(
      source,
      identity,
      options,
    );

    let signature: MajikSignatureRecordV1 | null = null;
    if (signatureRaw?.trim()) {
      try {
        signature = MajikSignatureRecordV1.deserialize(signatureRaw);
      } catch {
        signature = null;
      }
    }

    return { bytes, originalName: payload.n, mimeType: payload.m, signature };
  }

  /**
   * Instance wrapper — automatically passes the attached signature.
   * @throws MajikFileError if _binary is not loaded or decryption fails.
   */
  async decryptWithMetadata(
    identity: MajikFileDecryptIdentity,
    options?: MajikFileDecryptOptions,
  ): Promise<{
    bytes: Uint8Array;
    originalName: string | null;
    mimeType: string | null;
    signature: MajikSignatureRecordV1 | null;
  }> {
    if (!this._binary) throw MajikFileError.missingBinary();
    return MajikFile.decryptWithMetadata(
      this._binary,
      identity,
      this._signature,
      options,
    );
  }

  /**
   * Decrypt the .mjkb binary already loaded on this instance.
   * @throws MajikFileError if _binary is not loaded or decryption fails.
   */
  async decryptBinary(
    identity: MajikFileDecryptIdentity,
    options?: MajikFileDecryptOptions,
  ): Promise<Uint8Array> {
    if (!this._binary) throw MajikFileError.missingBinary();
    return MajikFile.decrypt(this._binary, identity, options);
  }

  /**
   * Decrypt the loaded binary and cache the plaintext on `_decrypted`.
   * Any stale cache is zeroized before being replaced. Returns `this`.
   */
  async decryptHydrate(
    identity: MajikFileDecryptIdentity,
    options?: MajikFileDecryptOptions,
  ): Promise<this> {
    if (!this._binary) throw MajikFileError.missingBinary();
    if (this._decrypted) secureFill(this._decrypted);
    const { bytes } = await MajikFile._decryptCore(
      this._binary,
      identity,
      options,
    );
    this._decrypted = bytes;
    return this;
  }

  /**
   * Check whether the supplied public identity/fingerprint appears in the
   * record's participant list. This is a metadata membership check only; it
   * does not run ML-KEM decapsulation or authenticate the encrypted binary.
   * Use the static canDecryptMJKB() with strict: true for an actual decrypt trial.
   */
  canDecrypt(key: MajikKey | Partial<MajikFileIdentity>): boolean {
    // _participants stores public keys (MajikKeyAddress strings).
    // Extract the public key depending on whether a MajikKey or MajikFileIdentity was passed.
    const pubKey =
      (key as MajikKey).publicKeyBase64 || (key as MajikFileIdentity).publicKey;

    if (pubKey) {
      return this._participants.includes(pubKey);
    }

    // Fallback check just in case
    if (key.fingerprint) {
      return this._participants.includes(key.fingerprint);
    }

    return false;
  }

  // ==========================================================================
  // ── Batch Operations ──────────────────────────────────────────────────────
  // ==========================================================================

  /**
   * Decrypt an array of MajikFile (or subclass) instances concurrently.
   * Always attempts to hydrate/unlock the file directly. Files that cannot be
   * decrypted are collected in `errors` and excluded from `decrypted`.
   * @param options.compressors Passed through to every file's
   *        decryptHydrate() call — needed if any file in the batch was
   *        compressed with a non-default codec.
   */
  static async batchDecrypt<T extends MajikFile>(
    files: T[],
    key: MajikKey | MajikFileDecryptIdentity,
    options?: MajikFileDecryptOptions,
  ): Promise<BatchDecryptResult<T>> {
    MajikFile._resolveDecryptIdentity(key);

    const errors: BatchDecryptResult<T>["errors"] = [];

    const results = await Promise.allSettled(
      files.map(async (file) => {
        if (file.hasDecryptedFile) return file;
        if (!file.canDecrypt(key)) {
          throw new Error(
            `Key "${key.fingerprint}" is not a participant of this file.`,
          );
        }
        await file.decryptHydrate(key, options);
        return file;
      }),
    );

    const decrypted: T[] = [];
    results.forEach((result, i) => {
      if (result.status === "fulfilled") {
        decrypted.push(result.value);
      } else {
        errors.push({
          id: files[i].id,
          reason:
            result.reason instanceof Error
              ? result.reason.message
              : String(result.reason),
        });
      }
    });

    return { success: errors.length === 0, decrypted, errors };
  }

  /** Zeroizes and clears the in-memory decrypted cache from all encrypted files in the batch. */
  static batchLock<T extends MajikFile>(files: T[]): BatchLockResult {
    let locked = 0;
    let skipped = 0;
    for (const file of files) {
      if (!file.hasDecryptedFile) {
        skipped++;
        continue;
      }
      file.secureLock();
      locked++;
    }
    return { locked, skipped };
  }

  /** Zeroizes and clears the runtime-only decrypted cache. */
  secureLock(): this {
    if (this._decrypted) secureFill(this._decrypted);
    this._decrypted = undefined;
    return this;
  }

  // ── SERIALISATION ─────────────────────────────────────────────────────────

  /**
   * Serialise metadata to a plain object. The encrypted binary (_binary)
   * AND the in-memory decrypted cache (_decrypted) are intentionally
   * excluded — use toDangerousJSON() if you explicitly need the plaintext.
   */
  toJSON(): MajikFileJSON {
    this.validate();
    return {
      id: this._id,
      schema_version: this._schemaVersion,
      kind: this._kind,
      user_id: this._userId,
      original_name: this._originalName,
      mime_type: this._mimeType,
      size_original: this._sizeOriginal,
      size_stored: this._sizeStored,
      file_hash: this._fileHash,
      encryption_iv: this._encryptionIv,
      participants: this._participants,
      kem_alg: this._kemAlg,
      cipher_alg: this._cipherAlg,
      compression_level: this._compressionLevel,
      timestamp: this._timestamp,
      last_update: this._lastUpdate,
      signature: this._signature ?? null,
    };
  }

  /**
   * Like toJSON(), but also includes the in-memory decrypted plaintext
   * (base64-encoded) if decryptHydrate() has populated it this session.
   *
   * ⚠️ DANGEROUS: exposes plaintext file contents in the serialised output.
   * Never persist the result to any shared/long-lived store.
   */
  toDangerousJSON(): MajikFileJSON & { decrypted_base64: string | null } {
    return {
      ...this.toJSON(),
      decrypted_base64: this._decrypted ? arrayToBase64(this._decrypted) : null,
    };
  }

  /** Determine shared/group mode from structurally parsed binary metadata. */
  protected static _detectIsGroupFromBinary(
    binaryBytes: Uint8Array | null,
  ): boolean {
    if (!binaryBytes) return false;
    try {
      const inspection = inspectMjkbWithProtocol(
        MajikFile.stripMjksTrailer(binaryBytes),
      );
      return inspection.recipients.length > 1;
    } catch {
      // Binary is malformed — let validate() / downstream use catch it.
      return false;
    }
  }

  /**
   * Restore a metadata record and optionally attach its encrypted bytes.
   * This synchronous, keyless operation validates the record schema but
   * does not decrypt, authenticate, or migrate the supplied binary.
   * Use fromJSONAndMigrateToV4() when predecessor reconstruction is required.
   *
   * @param json Serialized MajikFile metadata.
   * @param binary Optional encrypted MJKB bytes.
   */
  static fromJSON(
    json: MajikFileJSON,
    binary?: Uint8Array | ArrayBuffer | null,
  ): MajikFile {
    if (!json || typeof json !== "object") {
      throw MajikFileError.invalidInput(
        "fromJSON: json must be a non-null object",
      );
    }
    MajikFileValidator.assertSchemaVersion(
      json.schema_version,
      FILE_SCHEMA_VERSION,
    );

    const binaryBytes = binary != null ? normaliseToUint8Array(binary) : null;
    const isGroup = MajikFile._detectIsGroupFromBinary(binaryBytes);

    const instance = new MajikFile(json, binaryBytes, isGroup);
    instance.validate();
    return instance._sealInstance();
  }

  /**
   * Restore a record and binary. When migration options are supplied, any
   * V1/V2/V3 binary is authenticated, reconstructed as V4, and returned as
   * a V4-backed MajikFile instead of exposing the predecessor binary.
   */
  static async fromJSONWithBlob(
    json: MajikFileJSON,
    binary: Blob,
    migrationOptions?: MajikFileV4MigrationOptions,
  ): Promise<MajikFile> {
    const bytes = new Uint8Array(await binary.arrayBuffer());
    if (migrationOptions) {
      return (await MajikFile.fromJSONAndMigrateToV4(
        json,
        bytes,
        migrationOptions,
      )).file;
    }
    return MajikFile.fromJSON(json, bytes);
  }

  /**
   * Restore a JSON record and automatically reconstruct predecessor
   * V1/V2/V3 bytes as a new authenticated V4 container. This does not mutate
   * the source bytes or attach an old MJKS signature to the V4 result.
   */
  static async fromJSONAndMigrateToV4(
    json: MajikFileJSON,
    source: Blob | Uint8Array | ArrayBuffer,
    options: MajikFileV4MigrationOptions,
  ): Promise<MajikFileV4ReconstructionResult> {
    if (!json || typeof json !== "object") {
      throw MajikFileError.invalidInput(
        "fromJSONAndMigrateToV4: json must be a non-null object",
      );
    }
    MajikFileValidator.assertSchemaVersion(
      json.schema_version,
      FILE_SCHEMA_VERSION,
    );
    const sourceBytes = await normaliseToUint8ArrayAsync(source);
    const sourceInspection = await MajikFile.inspect(sourceBytes);
    if (sourceInspection.version === MJKB_V4_FORMAT_VERSION) {
      // A V4 source is already current, but this reconstruction helper only
      // returns it after authenticating recipient wrapping, every record, the
      // mandatory final manifest, the plaintext digest, and exact EOF.
      const verifiedPlaintext = await MajikFile.decrypt(
        sourceBytes,
        options.sourceIdentity,
      );
      secureFill(verifiedPlaintext);
      return Object.freeze({
        file: MajikFile.fromJSON(json, sourceBytes),
        provenance: null,
      });
    }

    const migrated = await MajikFile.migrateToV4(sourceBytes, options);
    const targetInspection = inspectMjkbWithProtocol(migrated.binary);
    if (targetInspection.version !== MJKB_V4_FORMAT_VERSION) {
      secureFill(migrated.binary);
      throw MajikFileError.formatError(
        "Legacy reconstruction did not produce an MJKB V4 container",
      );
    }
    if (targetInspection.file.originalSize === null ||
        targetInspection.file.originalSize > BigInt(Number.MAX_SAFE_INTEGER)) {
      secureFill(migrated.binary);
      throw MajikFileError.sizeExceeded(
        Number.MAX_SAFE_INTEGER,
        Number.MAX_SAFE_INTEGER,
      );
    }
    const participants = targetInspection.recipients.map((recipient) => {
      if (
        typeof recipient.identityPublicKey !== "string" ||
        recipient.identityPublicKey.trim().length === 0
      ) {
        secureFill(migrated.binary);
        throw MajikFileError.formatError(
          "MJKB V4 reconstruction is missing a recipient public identity",
        );
      }
      return recipient.identityPublicKey;
    });
    const header = parseMjkbV4Header(migrated.binary.subarray(0, 21));
    const now = new Date().toISOString();
    const v4Json: MajikFileJSON = {
      ...json,
      schema_version: FILE_SCHEMA_VERSION,
      original_name: targetInspection.file.name,
      mime_type: targetInspection.file.mimeType,
      size_original: Number(targetInspection.file.originalSize),
      size_stored: migrated.binary.byteLength,
      file_hash: migrated.provenance.sourcePlaintextSha256,
      encryption_iv: Array.from(header.nonceBase)
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join(""),
      participants,
      kem_alg: CRYPTO_SUITE.kemAlg,
      cipher_alg: CRYPTO_SUITE.cipherAlg,
      last_update: now,
      signature: null,
      compression_level: options.compressionLevel ?? json.compression_level,
      compression_alg: targetInspection.compression.algorithm ?? undefined,
    };
    const file = new MajikFile(
      v4Json,
      migrated.binary,
      targetInspection.recipients.length > 1,
    );
    file.validate();
    file._sealInstance();
    return Object.freeze({
      file,
      provenance: migrated.provenance,
    });
  }

  // ── toMJKB / toBinaryBytes ────────────────────────────────────────────────

  /** Return the attached encrypted binary as an application/vnd.majikah.bundle Blob. */
  toMJKB(): Blob {
    if (!this._binary) throw MajikFileError.missingBinary();
    return new Blob([this._binary as BlobPart], {
      type: "application/vnd.majikah.bundle",
    });
  }

  static hasMjksTrailer(data: Uint8Array): boolean {
    if (data.length < MJKS_OVERHEAD + 23) return false;
    const tail = data.subarray(data.length - MJKS_MAGIC_LEN);
    return (
      tail[0] === MJKS_MAGIC[0] &&
      tail[1] === MJKS_MAGIC[1] &&
      tail[2] === MJKS_MAGIC[2] &&
      tail[3] === MJKS_MAGIC[3]
    );
  }

  static extractMjksSignature(data: Uint8Array): MajikSignatureRecordV1 | null {
    if (!MajikFile.hasMjksTrailer(data)) return null;
    try {
      const lengthOffset = data.length - MJKS_OVERHEAD;
      const sigLen =
        (data[lengthOffset] << 24) |
        (data[lengthOffset + 1] << 16) |
        (data[lengthOffset + 2] << 8) |
        data[lengthOffset + 3];

      if (sigLen <= 0 || sigLen > data.length - MJKS_OVERHEAD) return null;

      const sigStart = data.length - MJKS_OVERHEAD - sigLen;
      const sigBytes = data.subarray(sigStart, sigStart + sigLen);
      const sigJson = new TextDecoder().decode(sigBytes);
      return MajikSignatureRecordV1.fromJSON(JSON.parse(sigJson));
    } catch {
      return null;
    }
  }

  static stripMjksTrailer(data: Uint8Array): Uint8Array {
    if (!MajikFile.hasMjksTrailer(data)) return data;
    const lengthOffset = data.length - MJKS_OVERHEAD;
    const sigLen =
      (data[lengthOffset] << 24) |
      (data[lengthOffset + 1] << 16) |
      (data[lengthOffset + 2] << 8) |
      data[lengthOffset + 3];
    return data.subarray(0, data.length - MJKS_OVERHEAD - sigLen);
  }

  /**
   * Export the encrypted binary with the attached MajikSignature appended
   * as a MJKS trailer — offline recipients can verify without a database
   * round-trip. Format: [.mjkb bytes][sig JSON][uint32 BE len]["MJKS"].
   */
  toSignedMJKB(): Blob {
    if (!this._binary) throw MajikFileError.missingBinary();
    if (!this._signature?.trim()) {
      throw MajikFileError.invalidInput(
        "toSignedMJKB: no signature attached — call sign() or createAndSign() first",
      );
    }

    const sigBytes = new TextEncoder().encode(
      JSON.stringify(MajikSignatureRecordV1.deserialize(this._signature).toJSON()),
    );

    const trailer = new Uint8Array(sigBytes.length + MJKS_OVERHEAD);
    trailer.set(sigBytes, 0);
    const len = sigBytes.length;
    trailer[len] = (len >>> 24) & 0xff;
    trailer[len + 1] = (len >>> 16) & 0xff;
    trailer[len + 2] = (len >>> 8) & 0xff;
    trailer[len + 3] = len & 0xff;
    trailer.set(MJKS_MAGIC, len + 4);

    return new Blob([this._binary as BlobPart, trailer], {
      type: "application/vnd.majikah.bundle",
    });
  }

  /**
   * Return the instance's backing encrypted byte array.
   * The returned array is not copied; mutating it mutates this instance's binary.
   */
  toBinaryBytes(): Uint8Array {
    if (!this._binary) throw MajikFileError.missingBinary();
    return this._binary;
  }

  // ── VALIDATE ──────────────────────────────────────────────────────────────

  /**
   * Collects (without throwing) every base-level validation error. Exposed
   * as `protected` so MajikMessageFile.validate() can call
   * `super._collectErrors()`, append its own context/storage errors, and
   * throw exactly once with the full combined list — rather than the base
   * and subclass validating in two separate throwing passes.
   */
  protected _collectErrors(): string[] {
    const errors: string[] = [];
    const push = (err: string | null) => {
      if (err) errors.push(err);
    };

    push(MajikFileValidator.checkId(this._id));
    push(MajikFileValidator.checkUserId(this._userId));
    push(MajikFileValidator.checkFileHash(this._fileHash));
    push(MajikFileValidator.checkEncryptionIv(this._encryptionIv));
    push(
      MajikFileValidator.checkNonNegativeSize(
        this._sizeOriginal,
        "size_original",
      ),
    );
    push(
      MajikFileValidator.checkNonNegativeSize(this._sizeStored, "size_stored"),
    );
    push(
      MajikFileValidator.checkSchemaVersion(
        this._schemaVersion,
        FILE_SCHEMA_VERSION,
      ),
    );

    return errors;
  }

  /**
   * Validate all required base properties, throwing once with every error
   * found. Subclasses override this to combine `super._collectErrors()`
   * with their own rules — see MajikMessageFile.validate().
   */
  validate(): void {
    MajikFileValidator.assertAll(this._collectErrors());
  }

  // ── OWNERSHIP ─────────────────────────────────────────────────────────────

  userIsOwner(userId: string): boolean {
    if (!userId?.trim()) return false;
    return this._userId === userId;
  }

  // ── BINARY MANAGEMENT ─────────────────────────────────────────────────────

  attachBinary(binary: Uint8Array | ArrayBuffer): void {
    this._binary = normaliseToUint8Array(binary);
  }

  clearBinary(): void {
    this._binary = null;
  }

  // ── PARTICIPANT ACCESS ────────────────────────────────────────────────────

  /**
   * True if the given public key string is in the participants list.
   * Note: participants are the *recipients'* public keys — the owner's key
   * is not included (owner self-encrypts via identity). For owner checks
   * use userIsOwner().
   */
  hasParticipantAccess(publicKey: MajikKeyAddress): boolean {
    if (!publicKey?.trim()) return false;
    return this._participants.includes(publicKey);
  }

  /**
   * Lightweight fingerprint check — true if publicKey hashes (SHA-256
   * base64) to ownerFingerprint. Does NOT attempt decryption.
   */
  static hasPublicKeyAccess(
    publicKey: Uint8Array,
    ownerFingerprint: MajikKeyFingerprint,
  ): boolean {
    MajikFileValidator.assertMlKemPublicKey(publicKey, "publicKey");
    if (!ownerFingerprint?.trim()) {
      throw MajikFileError.invalidInput(
        "hasPublicKeyAccess: ownerFingerprint is required",
      );
    }
    return sha256Base64(publicKey) === ownerFingerprint;
  }

  // ── MIME / FORMAT HELPERS ─────────────────────────────────────────────────

  get isInlineViewable(): boolean {
    return isMimeTypeInlineViewable(this._mimeType);
  }

  get safeFilename(): string {
    return deriveFilename(this._fileHash, this._originalName);
  }

  // ── SIZE CHECK ────────────────────────────────────────────────────────────

  exceedsSize(limitMB: number): boolean {
    if (typeof limitMB !== "number" || limitMB <= 0 || !isFinite(limitMB)) {
      throw MajikFileError.invalidInput(
        `exceedsSize: limitMB must be a positive finite number (got ${limitMB})`,
      );
    }
    return this._sizeOriginal > limitMB * 1024 * 1024;
  }

  // ── STATS ─────────────────────────────────────────────────────────────────

  getStats(): MajikFileStats {
    return {
      id: this._id,
      originalName: this._originalName,
      mimeType: this._mimeType,
      sizeOriginalHuman: formatBytes(this._sizeOriginal),
      sizeStoredHuman: formatBytes(this._sizeStored),
      compressionRatioPct: MajikCompressor.compressionRatioPct(
        this._sizeOriginal,
        this._sizeStored,
      ),
      fileHash: this._fileHash,
      isGroup: this._isGroup,
      isSigned: this.isSigned,
    };
  }

  // ── DUPLICATE DETECTION ───────────────────────────────────────────────────

  isDuplicateOf(other: MajikFile): boolean {
    return this._fileHash === other._fileHash;
  }

  static wouldBeDuplicate(rawBytes: Uint8Array, existingHash: string): boolean {
    return sha256Hex(rawBytes) === existingHash;
  }

  // ── STATIC HELPERS ────────────────────────────────────────────────────────

  static isMjkbCandidate(data: Uint8Array | ArrayBuffer): boolean {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    if (bytes.length < 5) return false;
    return (
      bytes[0] === 0x4d &&
      bytes[1] === 0x4a &&
      bytes[2] === 0x4b &&
      bytes[3] === 0x42
    );
  }

  static formatBytes(bytes: number): string {
    return formatBytes(bytes);
  }

  static inferMimeType(filename: string): string | null {
    return inferMimeTypeFromFilename(filename);
  }

  toString(): string {
    return (
      `${this.constructor.name} { ` +
      `id: ${this._id}, ` +
      `hash: ${this._fileHash.slice(0, 8)}…, ` +
      `size: ${formatBytes(this._sizeOriginal)}, ` +
      `type: ${this._isGroup ? "group" : "single"}, ` +
      `signed: ${this.isSigned}` +
      ` }`
    );
  }

  /**
   * Structurally validate a .mjkb binary beyond the quick magic-byte check.
   * V1–V3 use their JSON payload validators; V4 uses the fixed-header and
   * deterministic-CBOR inspection parser. This does NOT authenticate or
   * decrypt encrypted content.
   */
  /**
   * Perform structural validation of an MJKB V1–V4 binary.
   * This does not authenticate ciphertext, validate a V4 final manifest,
   * or verify an attached MJKS signature.
   */
  static isValidMJKB(data: Uint8Array | ArrayBuffer): boolean {
    try {
      const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
      if (bytes.length < 23) return false;
      if (
        bytes[0] !== 0x4d ||
        bytes[1] !== 0x4a ||
        bytes[2] !== 0x4b ||
        bytes[3] !== 0x42
      ) {
        return false;
      }

      const version = bytes[4];
      if (version === MJKB_V4_FORMAT_VERSION) {
        try {
          // V4 uses a fixed header and deterministic CBOR, not the legacy
          // JSON payload layout validated below. This is structural validation
          // only; the explicit V4 decryptor authenticates records and manifest.
          inspectMjkbWithProtocol(MajikFile.stripMjksTrailer(bytes));
          return true;
        } catch {
          return false;
        }
      }
      if (!(MJKB_SUPPORTED_VERSIONS as readonly number[]).includes(version)) {
        return false;
      }
      const payloadLenOffset = 17; // 4 magic + 1 version + 12 IV
      const payloadLen =
        (bytes[payloadLenOffset] << 24) |
        (bytes[payloadLenOffset + 1] << 16) |
        (bytes[payloadLenOffset + 2] << 8) |
        bytes[payloadLenOffset + 3];
      if (payloadLen <= 0) return false;

      const payloadStart = payloadLenOffset + 4;
      const ciphertextStart = payloadStart + payloadLen;
      if (ciphertextStart >= bytes.length) return false;

      let payload: unknown;
      try {
        payload = JSON.parse(
          new TextDecoder().decode(bytes.slice(payloadStart, ciphertextStart)),
        );
      } catch {
        return false;
      }
      if (!payload || typeof payload !== "object") return false;

      const isSingle =
        "mlKemCipherText" in (payload as object) &&
        !("keys" in (payload as object));
      const isGroup =
        "keys" in (payload as object) &&
        Array.isArray((payload as { keys: unknown }).keys) &&
        (payload as { keys: unknown[] }).keys.length > 0;
      if (!isSingle && !isGroup) return false;
      if (version === 0x03) {
        const v3 = payload as Record<string, unknown>;
        if (
          typeof v3.z !== "boolean" ||
          !Number.isInteger(v3.chunkSize) ||
          typeof v3.streamSuite !== "string"
        ) return false;
      }

      if (bytes.length <= ciphertextStart) return false;
      return true;
    } catch {
      return false;
    }
  }

  static getRawFileSize(data: Uint8Array | ArrayBuffer): number {
    return data instanceof Uint8Array ? data.byteLength : data.byteLength;
  }

  // ── SIGNING ──────────────────────────────────────────────────────────────

  attachSignature(signature: MajikSignatureRecordV1 | string): void {
    if (typeof signature === "string") {
      if (!signature.trim()) {
        throw MajikFileError.invalidInput(
          "attachSignature: signature string must be non-empty",
        );
      }
      try {
        MajikSignatureRecordV1.deserialize(signature);
      } catch (err) {
        throw MajikFileError.invalidInput(
          `attachSignature: signature string is not a valid serialized MajikSignature — ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
      }
      this._signature = signature;
    } else {
      this._signature = signature.serialize();
    }
    this._lastUpdate = new Date().toISOString();
  }

  removeSignature(): void {
    if (this._signature === null) return;
    this._signature = null;
    this._lastUpdate = new Date().toISOString();
  }

  /**
   * Sign the loaded .mjkb binary and attach the resulting signature. The
   * signature covers the encrypted binary — verification never requires
   * decryption. Replaces any existing signature.
   */
  async sign(
    key: MajikKey,
    options?: { contentType?: string; timestamp?: string },
  ): Promise<MajikSignatureRecordV1> {
    if (!this._binary) throw MajikFileError.missingBinary();
    const sig = await MajikSignature.v1.sign(this._binary, key, {
      contentType: options?.contentType ?? this._mimeType ?? undefined,
      timestamp: options?.timestamp,
    });
    this.attachSignature(sig);
    return sig;
  }

  /**
   * Verify the attached signature against the loaded .mjkb binary.
   * Returns null if unsigned or the binary isn't loaded — check isSigned
   * first to distinguish "unsigned" from "binary not loaded."
   */
  verify(
    keyOrPublicKeys: MajikKey | MajikSignerPublicKeys,
  ): VerificationResult | null {
    if (!this._signature?.trim()) return null;
    if (!this._binary) return null;

    let sig: MajikSignatureRecordV1;
    try {
      sig = MajikSignatureRecordV1.deserialize(this._signature);
    } catch {
      return null;
    }

    if (MajikFile._isMajikKey(keyOrPublicKeys)) {
      return MajikSignature.v1.verifyWithKey(this._binary, sig, keyOrPublicKeys);
    }
    return MajikSignature.v1.verify(this._binary, sig, keyOrPublicKeys);
  }

  /**
   * Decrypt (as a correctness gate — proves the given identity can access
   * this file and the ciphertext is well-formed), then verify the attached
   * signature against the same encrypted binary that sign()/verify() use.
   * @param options.compressors Needed only if this file was compressed
   *        with a non-default codec — passed through to the internal
   *        decrypt() gate.
   */
  async verifyBinary(
    identity: MajikFileDecryptIdentity,
    keyOrPublicKeys: MajikKey | MajikSignerPublicKeys,
    options?: MajikFileDecryptOptions,
  ): Promise<VerificationResult> {
    if (!this._binary) throw MajikFileError.missingBinary();
    if (!this._signature?.trim()) {
      throw MajikFileError.invalidInput(
        "verifyBinary: this file has no attached signature",
      );
    }

    let sig: MajikSignatureRecordV1;
    try {
      sig = MajikSignatureRecordV1.deserialize(this._signature);
    } catch (err) {
      throw MajikFileError.invalidInput(
        `verifyBinary: stored signature is corrupt — ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }

    await MajikFile.decrypt(this._binary, identity, options);

    if (MajikFile._isMajikKey(keyOrPublicKeys)) {
      return MajikSignature.v1.verifyWithKey(this._binary, sig, keyOrPublicKeys);
    }
    return MajikSignature.v1.verify(this._binary, sig, keyOrPublicKeys);
  }

  /**
   * Verify the MJKS trailer signature on a signed .mjkb binary in one
   * call — no database round-trip needed. Verifies the encrypted binary,
   * not the plaintext (proves the ciphertext hasn't been tampered with).
   */
  static async verifySignedMJKB(
    source: Blob | Uint8Array | ArrayBuffer,
    keyOrPublicKeys: MajikKey | MajikSignerPublicKeys,
  ): Promise<VerificationResult> {
    const data = await normaliseToUint8ArrayAsync(source);

    if (!MajikFile.hasMjksTrailer(data)) {
      throw MajikFileError.invalidInput(
        "verifySignedMJKB: no MJKS trailer found — use toSignedMJKB() to export a signed file",
      );
    }

    const sig = MajikFile.extractMjksSignature(data);
    if (!sig) {
      throw MajikFileError.invalidInput(
        "verifySignedMJKB: MJKS trailer present but signature could not be parsed",
      );
    }

    const mjkbBytes = MajikFile.stripMjksTrailer(data);

    if (MajikFile._isMajikKey(keyOrPublicKeys)) {
      return MajikSignature.v1.verifyWithKey(mjkbBytes, sig, keyOrPublicKeys);
    }
    return MajikSignature.v1.verify(mjkbBytes, sig, keyOrPublicKeys);
  }

  /**
   * Extract envelope metadata from the attached signature without full
   * cryptographic verification — for UI display before deciding whether
   * to run the more expensive verify() call.
   */
  getSignatureInfo(): FileSignature | null {
    if (!this._signature?.trim()) return null;
    try {
      const sig = MajikSignatureRecordV1.deserialize(this._signature);
      return {
        signerId: sig.signerId,
        timestamp: sig.timestamp,
        contentType: sig.contentType,
        contentHash: sig.contentHash,
      };
    } catch {
      return null;
    }
  }

  /**
   * Check if a given identity can decrypt a raw .mjkb binary without
   * instantiating a full MajikFile.
   *
   * @param source Raw .mjkb source (Blob, Uint8Array, or ArrayBuffer)
   * @param identity Full identity (for crypto check) or fingerprint object (for group fast-check)
   * @param options.strict If true, forces full trial decryption even on group match. Default: false.
   * @param options.compressors Needed only if `strict` triggers a full trial
   *        decrypt on a file compressed with a non-default codec.
   */
  /**
   * Check recipient eligibility, optionally with a full authenticated decrypt.
   * Without strict mode, V4 and legacy group files are checked by recipient
   * fingerprint membership only; this is not cryptographic proof of access.
   * Set strict: true to perform a real decrypt trial (requires the secret key).
   */
  static async canDecryptMJKB(
    source: Blob | Uint8Array | ArrayBuffer,
    identity: MajikFileDecryptIdentity | { fingerprint: string },
    options: { strict?: boolean } & MajikFileDecryptOptions = {},
  ): Promise<boolean> {
    try {
      const raw = MajikFile.stripMjksTrailer(
        await normaliseToUint8ArrayAsync(source),
      );
      const inspection = inspectMjkbWithProtocol(raw);

      if (inspection.version === MJKB_V4_FORMAT_VERSION) {
        const isParticipant = inspection.recipients.some(
          (recipient) => recipient.identityFingerprint === identity.fingerprint,
        );
        if (!isParticipant) return false;
        if (!options.strict) return true;
      } else {
        const { payload } = decodeMjkb(raw);
        // Legacy group files retain the O(n) fingerprint-only fast path.
        if (isMjkbGroupPayload(payload)) {
          const isParticipant = payload.keys.some(
            (k) => k.fingerprint === identity.fingerprint,
          );
          if (!isParticipant) return false;
          if (!options.strict) return true;
        }
      }

      // 2. Single File or Strict Check: Requires full ML-KEM + AES trial decrypt
      if ("mlKemSecretKey" in identity) {
        await MajikFile._decryptCore(
          raw,
          identity as MajikFileDecryptIdentity,
          {
            compressors: options.compressors,
            maxBytes: options.maxBytes,
            maxTransformedBytes: options.maxTransformedBytes,
            maxZstdWindowBytes: options.maxZstdWindowBytes,
            maxExpansionRatio: options.maxExpansionRatio,
          },
        );
        return true;
      }

      // If single-recipient and no secret key was provided, we cannot verify cryptographically
      return false;
    } catch {
      return false;
    }
  }
}
