import type {
  MajikFileEncryptionIdentity,
  MajikFileIdentity,
  MajikFileRecipient,
} from "../../core/types.js";
import { MajikFileError } from "../../core/error.js";
import { generateRandomBytes } from "../../core/crypto/crypto-provider.js";
import { secureFill } from "../../core/crypto/zeroize.js";
import {
  ENCRYPTION_HANDLER_REGISTRY,
  KEM_HANDLER_REGISTRY,
  KEY_DERIVATION_HANDLER_REGISTRY,
  CRYPTO_SUITE_REGISTRY,
  type EncryptionHandler,
  type KEMHandler,
  type KeyDerivationHandler,
  type CryptoSuiteV4,
} from "../../core/crypto/index.js";
import {
  buildMjkbV4RecipientWrapAad,
  computeMjkbV4KemPublicKeyFingerprint,
  deriveMjkbV4RecipientWrappingKey,
  type MjkbV4RecipientTranscriptContext,
} from "../../core/crypto/transcripts/mjkb-v4.js";
import {
  MJKB_V4_KEM_ID,
  MJKB_V4_MAX_RECIPIENTS,
  MJKB_V4_SUITE_ID,
  MJKB_V4_WRAPPING_AEAD_ID,
  type MjkbV4Recipient,
} from "../../core/cbor/mjkb-v4-payload.js";

const encoder = new TextEncoder();
const CONTENT_KEY_BYTES = 32;
const WRAPPING_NONCE_BYTES = 12;
const WRAPPED_CONTENT_KEY_BYTES = CONTENT_KEY_BYTES + 16;
const IDENTITY_TEXT_MAX_BYTES = 256;

export interface MjkbV4RecipientKeyEnvelope {
  readonly suiteId: string;
  readonly containerId: Uint8Array;
  readonly recipients: readonly MjkbV4Recipient[];
}

/** The returned CEK is caller-owned and MUST be destroyed after stream use. */
export interface MjkbV4PreparedPerRecipientKeys extends MjkbV4RecipientKeyEnvelope {
  readonly mode: "per-recipient";
  readonly contentKey: Uint8Array;
  destroy(): void;
}

export interface MjkbV4PreparedSharedKeys extends MjkbV4RecipientKeyEnvelope {
  readonly mode: "shared";
  readonly contentKey: Uint8Array;
  destroy(): void;
}

export interface MjkbV4PrepareSharedInput {
  /** The owner is always an explicit recipient in V4. */
  readonly owner: MajikFileEncryptionIdentity;
  /** Additional recipients; do not include the owner a second time. */
  readonly recipients?: readonly MajikFileRecipient[];
}

export interface MjkbV4RecipientKeyHandlerOptions {
  /**
   * Injectable CSPRNG adapter for conformance tests; production uses Web Crypto.
   * It must return a fresh writable Uint8Array. Ownership transfers to this
   * handler, which copies and immediately zeroizes the returned buffer.
   */
  readonly randomBytes?: (length: number) => Uint8Array;
}

/**
 * Decryption may use a full MajikFileIdentity or the legacy-compatible
 * fingerprint + ML-KEM secret-key shape. When public identity/KEM material
 * is supplied, it is additionally checked against the recipient envelope.
 */
export type MjkbV4DecryptIdentity =
  Pick<MajikFileIdentity, "fingerprint" | "mlKemSecretKey"> &
  Partial<Pick<MajikFileEncryptionIdentity, "publicKey" | "mlKemPublicKey">>;

interface RecipientCandidate {
  readonly identityFingerprint: string;
  readonly identityPublicKey: string;
  readonly identitySortBytes: Uint8Array;
  readonly kemPublicKey: Uint8Array;
  readonly kemKeyFingerprint: Uint8Array;
}

function failInvalid(message: string): never {
  throw MajikFileError.invalidInput(message);
}

function utf8Bytes(value: unknown, label: string, maxBytes: number): Uint8Array {
  if (typeof value !== "string" || value.length === 0 || value.trim().length === 0) {
    return failInvalid(label + " must be a non-empty string");
  }
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return failInvalid(label + " contains an unpaired high surrogate");
      }
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return failInvalid(label + " contains an unpaired low surrogate");
    }
  }
  const bytes = encoder.encode(value);
  if (bytes.byteLength > maxBytes) {
    return failInvalid(label + " exceeds " + maxBytes + " UTF-8 bytes");
  }
  return bytes;
}

function byteLengthAllowed(
  length: number,
  constraint: number | { readonly min: number; readonly max: number },
): boolean {
  return typeof constraint === "number"
    ? length === constraint
    : length >= constraint.min && length <= constraint.max;
}

function assertHandlerLength(
  value: unknown,
  constraint: number | { readonly min: number; readonly max: number },
  label: string,
): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array) || !byteLengthAllowed(value.byteLength, constraint)) {
    failInvalid(label + " has an unsupported byte length");
  }
}

function compareBytes(left: Uint8Array, right: Uint8Array): number {
  const length = Math.min(left.byteLength, right.byteLength);
  for (let index = 0; index < length; index += 1) {
    if (left[index] !== right[index]) {
      return left[index]! < right[index]! ? -1 : 1;
    }
  }
  return left.byteLength < right.byteLength
    ? -1
    : left.byteLength > right.byteLength
      ? 1
      : 0;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  let difference = 0;
  for (let index = 0; index < left.byteLength; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

function toCandidate(
  identity: MajikFileEncryptionIdentity | MajikFileRecipient,
  label: string,
  kem: KEMHandler,
): RecipientCandidate {
  const identityFingerprint = identity.fingerprint as string;
  const identityPublicKey = identity.publicKey as string;
  const identitySortBytes = utf8Bytes(
    identityFingerprint,
    label + " identity fingerprint",
    IDENTITY_TEXT_MAX_BYTES,
  );
  utf8Bytes(
    identityPublicKey,
    label + " identity public key",
    IDENTITY_TEXT_MAX_BYTES,
  );
  assertHandlerLength(
    identity.mlKemPublicKey,
    kem.sizes.publicKey,
    label + " KEM public key",
  );
  return {
    identityFingerprint,
    identityPublicKey,
    identitySortBytes,
    kemPublicKey: identity.mlKemPublicKey,
    kemKeyFingerprint: computeMjkbV4KemPublicKeyFingerprint(
      kem.keyId,
      identity.mlKemPublicKey,
    ),
  };
}

function transcriptContext(
  suite: CryptoSuiteV4,
  containerId: Uint8Array,
  recipient: Pick<
    MjkbV4Recipient,
    | "identityFingerprint"
    | "identityPublicKey"
    | "kemKeyId"
    | "kemKeyFingerprint"
    | "encapsulation"
  >,
): MjkbV4RecipientTranscriptContext {
  return {
    suiteId: suite.id,
    containerId,
    identityFingerprint: recipient.identityFingerprint,
    identityPublicKey: recipient.identityPublicKey,
    kemKeyId: recipient.kemKeyId,
    kemKeyFingerprint: recipient.kemKeyFingerprint,
    encapsulation: recipient.encapsulation,
  };
}

/**
 * V4 shared-mode recipient orchestration over the frozen schema-1 suite.
 * It creates recipient key wrappers but does not build the container header
 * or stream, nor enable the public MajikFile facade.
 */
export class MjkbV4RecipientKeyHandler {
  private readonly suite: CryptoSuiteV4;
  private readonly kem: KEMHandler;
  private readonly kdf: KeyDerivationHandler;
  private readonly encryption: EncryptionHandler;
  private readonly randomBytes: (length: number) => Uint8Array;

  constructor(options: MjkbV4RecipientKeyHandlerOptions = {}) {
    this.suite = CRYPTO_SUITE_REGISTRY.require(MJKB_V4_SUITE_ID);
    const kem = KEM_HANDLER_REGISTRY.get(this.suite.kemKeyId);
    const kdf = KEY_DERIVATION_HANDLER_REGISTRY.get(this.suite.kdf);
    const encryption = ENCRYPTION_HANDLER_REGISTRY.get(this.suite.encryption);
    if (!kem || !kdf || !encryption) {
      throw MajikFileError.invalidInput(
        "The selected MJKB V4 suite is missing a required cryptographic handler",
      );
    }
    if (
      this.suite.id !== MJKB_V4_SUITE_ID ||
      this.suite.kemKeyId !== MJKB_V4_KEM_ID ||
      encryption.id !== MJKB_V4_WRAPPING_AEAD_ID ||
      encryption.sizes.nonce !== WRAPPING_NONCE_BYTES ||
      encryption.sizes.tag !== 16 ||
      !byteLengthAllowed(CONTENT_KEY_BYTES, encryption.sizes.key)
    ) {
      throw MajikFileError.invalidInput(
        "The selected MJKB V4 suite does not match the schema-1 CEK wrapper contract",
      );
    }
    this.kem = kem;
    this.kdf = kdf;
    this.encryption = encryption;
    this.randomBytes = options.randomBytes ?? generateRandomBytes;
  }

  private random(length: number): Uint8Array {
    const bytes = this.randomBytes(length);
    if (!(bytes instanceof Uint8Array) || bytes.byteLength !== length) {
      throw MajikFileError.encryptionFailed(
        new TypeError("The configured CSPRNG returned an invalid byte length"),
      );
    }
    try {
      return bytes.slice();
    } finally {
      // Production adapters return fresh allocations. Do not leave a second
      // copy of randomly generated CEK bytes or other material reachable.
      secureFill(bytes);
    }
  }

  /** Prepare one CEK and an independently authenticated wrapper per participant. */
  async prepareShared(
    input: MjkbV4PrepareSharedInput,
  ): Promise<MjkbV4PreparedSharedKeys> {
    if (!input || typeof input !== "object" || !input.owner) {
      return failInvalid("An explicit owner identity is required for MJKB V4 shared mode");
    }
    if (input.recipients !== undefined && !Array.isArray(input.recipients)) {
      return failInvalid("recipients must be an array when supplied");
    }

    const candidates = [
      toCandidate(input.owner, "owner", this.kem),
      ...(input.recipients ?? []).map((recipient, index) =>
        toCandidate(recipient, "recipients[" + index + "]", this.kem),
      ),
    ];
    if (candidates.length < 1 || candidates.length > MJKB_V4_MAX_RECIPIENTS) {
      return failInvalid(
        "MJKB V4 shared mode must contain between 1 and 33 participants including the owner",
      );
    }

    const identities = new Set<string>();
    const kemFingerprints = new Set<string>();
    for (const candidate of candidates) {
      if (identities.has(candidate.identityFingerprint)) {
        return failInvalid("Duplicate MJKB V4 recipient identity fingerprint");
      }
      identities.add(candidate.identityFingerprint);
      const fingerprint = bytesToHex(candidate.kemKeyFingerprint);
      if (kemFingerprints.has(fingerprint)) {
        return failInvalid("Duplicate MJKB V4 recipient KEM public-key fingerprint");
      }
      kemFingerprints.add(fingerprint);
    }
    candidates.sort((left, right) =>
      compareBytes(left.identitySortBytes, right.identitySortBytes),
    );

    const containerId = this.random(16);
    const contentKey = this.random(CONTENT_KEY_BYTES);
    const recipients: MjkbV4Recipient[] = [];

    try {
      for (const candidate of candidates) {
        let sharedSecret: Uint8Array | undefined;
        let wrappingKey: Uint8Array | undefined;
        try {
          const encapsulated = await this.kem.encapsulate({
            publicKey: candidate.kemPublicKey,
          });
          if (!encapsulated || typeof encapsulated !== "object") {
            throw new TypeError("KEM handler returned an invalid encapsulation result");
          }
          sharedSecret = encapsulated.sharedSecret;
          assertHandlerLength(
            encapsulated.encapsulation,
            this.kem.sizes.encapsulation,
            "KEM encapsulation",
          );
          assertHandlerLength(sharedSecret, this.kem.sizes.sharedSecret, "KEM shared secret");
          if (
            encapsulated.encapsulation.byteLength === 0 ||
            encapsulated.encapsulation.byteLength > 65_536
          ) {
            throw new TypeError("KEM encapsulation is outside the MJKB V4 payload limit");
          }

          const partialRecipient = {
            identityFingerprint: candidate.identityFingerprint,
            identityPublicKey: candidate.identityPublicKey,
            kemKeyId: MJKB_V4_KEM_ID,
            kemKeyFingerprint: candidate.kemKeyFingerprint.slice(),
            encapsulation: encapsulated.encapsulation.slice(),
          };
          const context = transcriptContext(this.suite, containerId, partialRecipient);
          wrappingKey = await deriveMjkbV4RecipientWrappingKey(
            sharedSecret,
            context,
            this.kdf,
          );
          if (wrappingKey.byteLength !== CONTENT_KEY_BYTES) {
            throw new TypeError("KDF handler returned an invalid CEK wrapping key length");
          }

          const nonce = this.random(WRAPPING_NONCE_BYTES);
          const associatedData = buildMjkbV4RecipientWrapAad(
            context,
            this.encryption.id,
          );
          const ciphertext = await this.encryption.encrypt({
            key: wrappingKey,
            nonce,
            plaintext: contentKey,
            associatedData,
          });
          if (ciphertext.byteLength !== WRAPPED_CONTENT_KEY_BYTES) {
            throw new TypeError("AEAD handler returned an invalid wrapped CEK length");
          }

          recipients.push(
            Object.freeze({
              ...partialRecipient,
              wrapping: Object.freeze({
                algorithm: MJKB_V4_WRAPPING_AEAD_ID,
                nonce,
                ciphertext: ciphertext.slice(),
              }),
            }),
          );
        } finally {
          secureFill(sharedSecret);
          secureFill(wrappingKey);
        }
      }

      let destroyed = false;
      const destroy = (): void => {
        if (destroyed) return;
        secureFill(contentKey);
        destroyed = true;
      };
      return Object.freeze({
        suiteId: this.suite.id,
        mode: "shared" as const,
        containerId: containerId.slice(),
        recipients: Object.freeze(recipients.slice()),
        contentKey,
        destroy,
      });
    } catch (error) {
      secureFill(contentKey);
      throw MajikFileError.encryptionFailed(error);
    }
  }

  /**
   * Prepare one independent recipient envelope for a per-recipient container.
   * This uses the same frozen key-wrap transcript as shared mode, but creates
   * exactly one CEK and one recipient entry for this output.
   */
  async preparePerRecipient(
    identity: MajikFileEncryptionIdentity | MajikFileRecipient,
  ): Promise<MjkbV4PreparedPerRecipientKeys> {
    if (!identity || typeof identity !== "object") {
      return failInvalid("A recipient identity is required for MJKB V4 per-recipient mode");
    }
    const prepared = await this.prepareShared({
      owner: identity as MajikFileEncryptionIdentity,
    });
    return Object.freeze({
      suiteId: prepared.suiteId,
      mode: "per-recipient" as const,
      containerId: prepared.containerId,
      recipients: prepared.recipients,
      contentKey: prepared.contentKey,
      destroy: () => prepared.destroy(),
    });
  }

  /**
   * Selects by account fingerprint. When the caller supplies public identity
   * and KEM public-key material, both are bound to the recipient envelope and
   * checked before decapsulation. The minimal legacy-compatible decrypt
   * identity remains supported: in that case the authenticated wrapper and
   * secret-key decapsulation establish access without a local public-key check.
   * All recipient/decapsulation/wrapper failures return one decryption error.
   */
  async unwrapRecipient(
    envelope: MjkbV4RecipientKeyEnvelope,
    identity: MjkbV4DecryptIdentity,
  ): Promise<Uint8Array> {
    let sharedSecret: Uint8Array | undefined;
    let wrappingKey: Uint8Array | undefined;
    try {
      if (
        !envelope ||
        envelope.suiteId !== this.suite.id ||
        !(envelope.containerId instanceof Uint8Array) ||
        envelope.containerId.byteLength !== 16 ||
        !Array.isArray(envelope.recipients)
      ) {
        throw new Error("Invalid recipient envelope");
      }

      const identityFingerprint = identity?.fingerprint as string;
      utf8Bytes(identityFingerprint, "identity fingerprint", IDENTITY_TEXT_MAX_BYTES);
      const matches = envelope.recipients.filter(
        (recipient) => recipient.identityFingerprint === identityFingerprint,
      );
      if (matches.length !== 1) throw new Error("Recipient identity does not match");
      const recipient = matches[0]!;
      const identityPublicKey = identity.publicKey ?? recipient.identityPublicKey;
      utf8Bytes(identityPublicKey, "identity public key", IDENTITY_TEXT_MAX_BYTES);

      if (
        (identity.publicKey !== undefined && recipient.identityPublicKey !== identityPublicKey) ||
        recipient.kemKeyId !== this.kem.keyId ||
        recipient.wrapping?.algorithm !== this.encryption.id ||
        !(recipient.wrapping.nonce instanceof Uint8Array) ||
        recipient.wrapping.nonce.byteLength !== WRAPPING_NONCE_BYTES ||
        !(recipient.wrapping.ciphertext instanceof Uint8Array) ||
        recipient.wrapping.ciphertext.byteLength !== WRAPPED_CONTENT_KEY_BYTES
      ) {
        throw new Error("Recipient metadata does not match the local identity");
      }

      if (identity.mlKemPublicKey !== undefined) {
        assertHandlerLength(
          identity.mlKemPublicKey,
          this.kem.sizes.publicKey,
          "local KEM public key",
        );
        const localFingerprint = computeMjkbV4KemPublicKeyFingerprint(
          this.kem.keyId,
          identity.mlKemPublicKey,
        );
        if (!equalBytes(localFingerprint, recipient.kemKeyFingerprint)) {
          throw new Error("Local KEM public-key fingerprint does not match");
        }
      }
      assertHandlerLength(
        identity.mlKemSecretKey,
        this.kem.sizes.secretKey,
        "local KEM secret key",
      );

      sharedSecret = await this.kem.decapsulate({
        encapsulation: recipient.encapsulation,
        secretKey: identity.mlKemSecretKey,
      });
      assertHandlerLength(
        sharedSecret,
        this.kem.sizes.sharedSecret,
        "decapsulated KEM shared secret",
      );
      const context = transcriptContext(this.suite, envelope.containerId, recipient);
      wrappingKey = await deriveMjkbV4RecipientWrappingKey(
        sharedSecret,
        context,
        this.kdf,
      );
      if (wrappingKey.byteLength !== CONTENT_KEY_BYTES) {
        throw new Error("KDF handler returned an invalid wrapping key");
      }

      const contentKey = await this.encryption.decrypt({
        key: wrappingKey,
        nonce: recipient.wrapping.nonce,
        ciphertext: recipient.wrapping.ciphertext,
        associatedData: buildMjkbV4RecipientWrapAad(
          context,
          recipient.wrapping.algorithm,
        ),
      });
      if (!(contentKey instanceof Uint8Array) || contentKey.byteLength !== CONTENT_KEY_BYTES) {
        secureFill(contentKey);
        throw new Error("Recipient CEK wrapper authentication failed");
      }
      return contentKey;
    } catch {
      throw MajikFileError.decryptionFailed(
        "Unable to unwrap the MJKB V4 content key for this identity",
      );
    } finally {
      secureFill(sharedSecret);
      secureFill(wrappingKey);
    }
  }
}
