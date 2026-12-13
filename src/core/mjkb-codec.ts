/**
 * core/utils/mjkb-codec.ts
 *
 * Encode/decode for the .mjkb binary format, plus AES key recovery from a
 * decoded payload. Deliberately separate from base-utils.ts — this is the
 * one module that understands the binary's byte layout, kept isolated so
 * a future format change touches exactly one file.
 *
 * Version-aware: decodeMjkb() reads v1/v2 legacy files and v3 streaming
 * files. It bounds and validates legacy payload structure/key material, but
 * does NOT decide compression policy. That decision (reading the v2 `z`
 * flag, resolving the v2 `ca` algorithm tag, or falling back to
 * shouldCompressMime() for v1) belongs to MajikFile._decryptCore(), keeping
 * this module a pure structural codec.
 */

import {
  AES_KEY_LEN,
  IV_LENGTH,
  ML_KEM_CT_LEN,
  MJKB_VERSION,
  MJKB_VERSION_V2,
  MJKB_VERSION_V3,
  MJKB_LEGACY_SUPPORTED_VERSIONS,
} from "./crypto/constants.js";
import { MajikFileError } from "./error.js";
import { mlKemDecapsulate } from "./crypto/crypto-provider.js";
import { withZeroize } from "./crypto/zeroize.js";
import { arrayToBase64, base64ToArray } from "./utils.js";

import type {
  AnyMjkbPayload,
  MjkbPayload,
  DecodedMjkb,
  MajikFileGroupKey,
  MjkbPayloadV2,
  MjkbPayloadV1,
  MjkbPayloadV3,
} from "./types.js";

export const MJKB_MAGIC = [0x4d, 0x4a, 0x4b, 0x42]; // "MJKB"

const MAX_LEGACY_JSON_PAYLOAD_BYTES = 1024 * 1024;
/** Historical V1/V2 readers accept 100 additional recipients plus the owner. */
export const MAX_LEGACY_GROUP_ENTRIES = 101;
const MAX_LEGACY_FINGERPRINT_BYTES = 256;
const MAX_LEGACY_FILENAME_BYTES = 16 * 1024;
const MAX_LEGACY_MIME_BYTES = 4 * 1024;
const MAX_LEGACY_CONTEXT_BYTES = 4 * 1024;
const MAX_LEGACY_COMPRESSION_ALGORITHM_BYTES = 128;
const CANONICAL_BASE64 =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function assertLegacyText(
  value: unknown,
  label: string,
  maximumBytes: number,
  nullable = false,
): void {
  if (nullable && value === null) return;
  if (typeof value !== "string") {
    throw MajikFileError.formatError("Malformed MJKB payload: " + label + " must be text" + (nullable ? " or null" : ""));
  }

  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw MajikFileError.formatError("Malformed MJKB payload: " + label + " contains an unpaired surrogate");
      }
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw MajikFileError.formatError("Malformed MJKB payload: " + label + " contains an unpaired surrogate");
    }
  }

  if (new TextEncoder().encode(value).byteLength > maximumBytes) {
    throw MajikFileError.formatError("Malformed MJKB payload: " + label + " exceeds " + maximumBytes + " UTF-8 bytes");
  }
}

function decodeCanonicalLegacyBase64(
  value: unknown,
  expectedBytes: number,
  label: string,
): Uint8Array {
  const expectedCharacters = Math.ceil(expectedBytes / 3) * 4;
  if (
    typeof value !== "string" ||
    value.length !== expectedCharacters ||
    !CANONICAL_BASE64.test(value)
  ) {
    throw MajikFileError.formatError("Malformed MJKB payload: " + label + " must be canonical base64 for exactly " + expectedBytes + " bytes");
  }

  let decoded: Uint8Array;
  try {
    decoded = base64ToArray(value);
  } catch {
    throw MajikFileError.formatError("Malformed MJKB payload: " + label + " is not valid base64");
  }

  if (decoded.byteLength !== expectedBytes || arrayToBase64(decoded) !== value) {
    decoded.fill(0);
    throw MajikFileError.formatError("Malformed MJKB payload: " + label + " has a non-canonical or invalid byte length");
  }
  return decoded;
}

function assertCanonicalLegacyBase64(
  value: unknown,
  expectedBytes: number,
  label: string,
): void {
  const decoded = decodeCanonicalLegacyBase64(value, expectedBytes, label);
  decoded.fill(0);
}

function validateLegacyRecipientList(value: unknown): asserts value is MajikFileGroupKey[] {
  if (
    !Array.isArray(value) ||
    value.length < 1 ||
    value.length > MAX_LEGACY_GROUP_ENTRIES
  ) {
    throw MajikFileError.formatError(
      "Malformed MJKB payload: group recipient count must be between 1 and " + MAX_LEGACY_GROUP_ENTRIES,
    );
  }

  const fingerprints = new Set<string>();
  for (const [index, item] of value.entries()) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw MajikFileError.formatError("Malformed MJKB payload: recipient entry " + index + " must be an object");
    }
    const entry = item as Record<string, unknown>;
    assertLegacyText(
      entry.fingerprint,
      "recipient fingerprint",
      MAX_LEGACY_FINGERPRINT_BYTES,
    );
    if (typeof entry.fingerprint !== "string" || entry.fingerprint.trim().length === 0) {
      throw MajikFileError.formatError("Malformed MJKB payload: recipient fingerprint must not be empty");
    }
    if (fingerprints.has(entry.fingerprint)) {
      throw MajikFileError.formatError("Malformed MJKB payload: duplicate recipient fingerprint");
    }
    fingerprints.add(entry.fingerprint);
    assertCanonicalLegacyBase64(
      entry.mlKemCipherText,
      ML_KEM_CT_LEN,
      "recipient ML-KEM ciphertext",
    );
    assertCanonicalLegacyBase64(
      entry.encryptedAesKey,
      AES_KEY_LEN,
      "recipient encrypted AES key",
    );
  }
}

function validateLegacyPayload(
  version: 1 | 2,
  value: Record<string, unknown>,
): void {
  assertLegacyText(value.n, "file name", MAX_LEGACY_FILENAME_BYTES, true);
  assertLegacyText(value.m, "MIME type", MAX_LEGACY_MIME_BYTES, true);

  const hasSingleField = Object.prototype.hasOwnProperty.call(value, "mlKemCipherText");
  const hasGroupField = Object.prototype.hasOwnProperty.call(value, "keys");
  if (hasSingleField === hasGroupField) {
    throw MajikFileError.formatError(
      "Malformed MJKB payload: exactly one of single-recipient or group-recipient key material is required",
    );
  }

  if (hasGroupField) {
    validateLegacyRecipientList(value.keys);
  } else {
    assertCanonicalLegacyBase64(
      value.mlKemCipherText,
      ML_KEM_CT_LEN,
      "single-recipient ML-KEM ciphertext",
    );
  }

  if (version === 1) {
    assertLegacyText(value.c, "legacy context", MAX_LEGACY_CONTEXT_BYTES, true);
    return;
  }

  if (typeof value.z !== "boolean") {
    throw MajikFileError.formatError("Malformed MJKB v2 payload: compression flag must be boolean");
  }
  if (value.ca !== undefined) {
    assertLegacyText(
      value.ca,
      "compression algorithm",
      MAX_LEGACY_COMPRESSION_ALGORITHM_BYTES,
    );
    if (typeof value.ca === "string" && value.ca.length === 0) {
      throw MajikFileError.formatError("Malformed MJKB v2 payload: compression algorithm must not be empty");
    }
  }
}

export function isMjkbGroupPayload<T extends AnyMjkbPayload>(
  p: T,
): p is Extract<T, { keys: MajikFileGroupKey[] }> {
  return !!p && typeof p === "object" &&
    "keys" in p && Array.isArray((p as { keys: unknown }).keys);
}

export function isMjkbSinglePayload<T extends AnyMjkbPayload>(
  p: T,
): p is Exclude<T, { keys: MajikFileGroupKey[] }> {
  return !!p && typeof p === "object" &&
    "mlKemCipherText" in p && !("keys" in p);
}

/** True for v2/v3 payloads, which carry an explicit compression flag. */
export function hasCompressionFlag(
  p: AnyMjkbPayload,
): p is MjkbPayloadV2 | MjkbPayloadV3 {
  return "z" in p;
}

/**
 * True if this payload carries an explicit compression algorithm tag —
 * i.e. it was produced by a CompressionCodec other than the built-in
 * zstd one. Only meaningful when the payload is also compressed
 * (hasCompressionFlag(p) && p.z === true).
 *
 * Absence of `ca` (every payload produced before CompressionCodec existed,
 * plus any current payload encrypted with the default codec) means the
 * algorithm is "zstd" — see COMPRESSION_SUITE in constants.ts. Callers
 * resolving which codec to use for decompression should treat a missing
 * `ca` and an explicit `ca: "zstd"` identically.
 */
export function hasCompressionAlg(
  p: AnyMjkbPayload,
): p is (MjkbPayloadV2 | MjkbPayloadV3) & { ca: string } {
  return "ca" in p && typeof (p as { ca?: unknown }).ca === "string";
}

// ─── Encode ───────────────────────────────────────────────────────────────────

/**
 * Encode a legacy-compatible MJKB v2 binary. The v3 streaming writer lives
 * in streaming.ts because its body is a sequence of authenticated records,
 * not one AES-GCM ciphertext. V1 remains read-only.
 */
export function encodeMjkb(
  iv: Uint8Array,
  payload: MjkbPayload,
  ciphertext: Uint8Array,
): Uint8Array {
  if (iv.length !== IV_LENGTH) {
    throw MajikFileError.invalidInput(
      `encodeMjkb: iv must be ${IV_LENGTH} bytes (got ${iv.length})`,
    );
  }

  const payloadJson = new TextEncoder().encode(JSON.stringify(payload));
  const headerLen = MJKB_MAGIC.length + 1 + IV_LENGTH + 4;
  const out = new Uint8Array(
    headerLen + payloadJson.length + ciphertext.length,
  );

  out.set(MJKB_MAGIC, 0);
  out[MJKB_MAGIC.length] = MJKB_VERSION_V2;
  out.set(iv, MJKB_MAGIC.length + 1);

  const lenOffset = MJKB_MAGIC.length + 1 + IV_LENGTH;
  out[lenOffset] = (payloadJson.length >>> 24) & 0xff;
  out[lenOffset + 1] = (payloadJson.length >>> 16) & 0xff;
  out[lenOffset + 2] = (payloadJson.length >>> 8) & 0xff;
  out[lenOffset + 3] = payloadJson.length & 0xff;

  out.set(payloadJson, headerLen);
  out.set(ciphertext, headerLen + payloadJson.length);
  return out;
}

// ─── Decode ───────────────────────────────────────────────────────────────────

export function decodeMjkb(raw: Uint8Array): DecodedMjkb {
  const headerLen = MJKB_MAGIC.length + 1 + IV_LENGTH + 4; // 21 for a 12-byte IV
  if (raw.length < headerLen + 2) {
    // +2 == at least 1 byte of payload JSON + 1 byte of ciphertext
    throw MajikFileError.formatError(
      "Malformed .mjkb: too short to contain a valid header",
    );
  }

  for (let i = 0; i < MJKB_MAGIC.length; i++) {
    if (raw[i] !== MJKB_MAGIC[i]) {
      throw MajikFileError.formatError(
        'Malformed .mjkb: missing "MJKB" magic bytes',
      );
    }
  }

  const version = raw[MJKB_MAGIC.length];
  if (!(MJKB_LEGACY_SUPPORTED_VERSIONS as readonly number[]).includes(version)) {
    if (version === MJKB_VERSION) {
      throw MajikFileError.invalidInput(
        "MJKB V4 is decoded through its deterministic-CBOR protocol parser",
      );
    }
    throw MajikFileError.unsupportedVersion(version, MJKB_VERSION);
  }

  const iv = raw.slice(
    MJKB_MAGIC.length + 1,
    MJKB_MAGIC.length + 1 + IV_LENGTH,
  );

  const lenOffset = MJKB_MAGIC.length + 1 + IV_LENGTH;
  const payloadLen = new DataView(
    raw.buffer,
    raw.byteOffset + lenOffset,
    4,
  ).getUint32(0, false);

  if (payloadLen <= 0) {
    throw MajikFileError.formatError("Malformed .mjkb: invalid payload length");
  }
  if (payloadLen > MAX_LEGACY_JSON_PAYLOAD_BYTES) {
    throw MajikFileError.formatError("Malformed MJKB JSON payload exceeds 1 MiB");
  }

  const payloadStart = lenOffset + 4;
  const ciphertextStart = payloadStart + payloadLen;
  if (ciphertextStart > raw.length) {
    throw MajikFileError.formatError(
      "Malformed .mjkb: declared payload length exceeds buffer",
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(raw.subarray(payloadStart, ciphertextStart)),
    );
  } catch {
    throw MajikFileError.formatError(
      "Malformed .mjkb: payload JSON failed to parse",
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw MajikFileError.formatError("Malformed .mjkb: payload must be a JSON object");
  }

  let payload: AnyMjkbPayload;
  if (version === MJKB_VERSION_V3) {
    const v3 = parsed as Record<string, unknown>;
    const single = typeof v3.mlKemCipherText === "string" && !("keys" in v3);
    const group = Array.isArray(v3.keys) && v3.keys.length > 0 && !("mlKemCipherText" in v3);
    if (
      (!single && !group) ||
      typeof v3.z !== "boolean" ||
      !Number.isInteger(v3.chunkSize) ||
      typeof v3.streamSuite !== "string"
    ) {
      throw MajikFileError.formatError("Malformed MJKB v3 payload fields");
    }
    payload = parsed as MjkbPayloadV3;
  } else if (version === MJKB_VERSION_V2) {
    validateLegacyPayload(2, parsed as Record<string, unknown>);
    payload = parsed as MjkbPayloadV2;
  } else {
    validateLegacyPayload(1, parsed as Record<string, unknown>);
    payload = parsed as MjkbPayloadV1;
  }

  const ciphertext = raw.slice(ciphertextStart);
  if (ciphertext.length === 0) {
    throw MajikFileError.formatError(
      "Malformed .mjkb: empty ciphertext section",
    );
  }

  return { version, iv, ciphertext, payload };
}

// ─── AES key recovery ───────────────────────────────────────────────────────

/**
 * Recover the AES-256-GCM key from a decoded payload for the given
 * identity — single-recipient (sharedSecret used directly) or group
 * (XOR-unwrap using this recipient's key entry).
 *
 * Zeroization: in the group path, the intermediate `sharedSecret` is
 * wiped immediately after the XOR-unwrap via withZeroize() — it's pure
 * scratch material once the AES key is derived. In the single path, the
 * returned value *is* the shared secret directly (no intermediate to
 * wipe here) — the caller (MajikFile._decryptCore) owns zeroizing it
 * once AES-GCM has consumed it.
 *
 * @throws MajikFileError if the payload shape is unrecognised, or (group
 *         mode) if no key entry matches the given fingerprint.
 */
export function resolveAesKeyFromPayload(
  payload: AnyMjkbPayload,
  identity: { fingerprint: string; mlKemSecretKey: Uint8Array },
): Uint8Array {
  if (
    !payload ||
    typeof payload !== "object" ||
    !identity ||
    typeof identity.fingerprint !== "string" ||
    !(identity.mlKemSecretKey instanceof Uint8Array)
  ) {
    throw MajikFileError.invalidInput("Legacy payload and recipient identity are required");
  }

  if (isMjkbSinglePayload(payload)) {
    if ("keys" in payload) {
      throw MajikFileError.formatError("Malformed .mjkb payload: ambiguous recipient key material");
    }
    const cipherText = decodeCanonicalLegacyBase64(
      payload.mlKemCipherText,
      ML_KEM_CT_LEN,
      "single-recipient ML-KEM ciphertext",
    );
    try {
      return mlKemDecapsulate(cipherText, identity.mlKemSecretKey);
    } finally {
      cipherText.fill(0);
    }
  }

  if (isMjkbGroupPayload(payload)) {
    if ("mlKemCipherText" in payload) {
      throw MajikFileError.formatError("Malformed .mjkb payload: ambiguous recipient key material");
    }
    validateLegacyRecipientList(payload.keys);
    const entry = payload.keys.find(
      (candidate) => candidate.fingerprint === identity.fingerprint,
    );
    if (!entry) {
      throw MajikFileError.decryptionFailed(
        `No key entry found for fingerprint "${identity.fingerprint}" — this identity is not a participant of this file`,
      );
    }

    const cipherText = decodeCanonicalLegacyBase64(
      entry.mlKemCipherText,
      ML_KEM_CT_LEN,
      "recipient ML-KEM ciphertext",
    );
    const encryptedAesKey = decodeCanonicalLegacyBase64(
      entry.encryptedAesKey,
      AES_KEY_LEN,
      "recipient encrypted AES key",
    );
    try {
      const sharedSecret = mlKemDecapsulate(cipherText, identity.mlKemSecretKey);
      return withZeroize([sharedSecret], () => {
        const aesKey = new Uint8Array(AES_KEY_LEN);
        for (let index = 0; index < AES_KEY_LEN; index += 1) {
          aesKey[index] = encryptedAesKey[index]! ^ sharedSecret[index]!;
        }
        return aesKey;
      });
    } finally {
      cipherText.fill(0);
      encryptedAesKey.fill(0);
    }
  }

  throw MajikFileError.formatError(
    "Malformed .mjkb payload: neither single- nor group-recipient shape recognised",
  );
}

// Re-exported for callers that only need base64 helpers alongside the codec.
export { arrayToBase64, base64ToArray };
