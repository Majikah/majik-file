import { describe, expect, it } from "vitest";
import {
  AES_KEY_LEN,
  IV_LENGTH,
  ML_KEM_CT_LEN,
} from "../src/core/crypto/constants.js";
import {
  decodeMjkb,
  MAX_LEGACY_GROUP_ENTRIES,
  resolveAesKeyFromPayload,
} from "../src/core/mjkb-codec.js";
import type { AnyMjkbPayload } from "../src/core/types.js";
import { arrayToBase64 } from "../src/core/utils.js";
import { inspectMjkbWithProtocol } from "../src/protocol/protocol-dispatcher.js";

const ML_KEM_CIPHERTEXT = arrayToBase64(new Uint8Array(ML_KEM_CT_LEN));
const ENCRYPTED_AES_KEY = arrayToBase64(new Uint8Array(AES_KEY_LEN));
const HEADER_BYTES = 4 + 1 + IV_LENGTH + 4;
const MAX_JSON_BYTES = 1024 * 1024;

type LegacyVersion = 1 | 2;

function singlePayload(version: LegacyVersion): Record<string, unknown> {
  const common = {
    mlKemCipherText: ML_KEM_CIPHERTEXT,
    n: "legacy.txt",
    m: "text/plain",
  };
  return version === 1
    ? { ...common, c: "user_upload" }
    : { ...common, z: false };
}

function groupPayload(version: LegacyVersion): Record<string, unknown> {
  const common = {
    keys: [{
      fingerprint: "owner-fingerprint",
      mlKemCipherText: ML_KEM_CIPHERTEXT,
      encryptedAesKey: ENCRYPTED_AES_KEY,
    }],
    n: "legacy-group.txt",
    m: "text/plain",
  };
  return version === 1
    ? { ...common, c: "user_upload" }
    : { ...common, z: false };
}

function encodeContainer(
  version: LegacyVersion,
  payload: Record<string, unknown>,
  ciphertext = Uint8Array.of(0),
): Uint8Array {
  const json = new TextEncoder().encode(JSON.stringify(payload));
  const output = new Uint8Array(HEADER_BYTES + json.byteLength + ciphertext.byteLength);
  output.set([0x4d, 0x4a, 0x4b, 0x42], 0);
  output[4] = version;
  output.set(new Uint8Array(IV_LENGTH), 5);
  new DataView(output.buffer).setUint32(17, json.byteLength, false);
  output.set(json, HEADER_BYTES);
  output.set(ciphertext, HEADER_BYTES + json.byteLength);
  return output;
}

function encodeRawPayload(
  version: LegacyVersion,
  payload: Uint8Array,
): Uint8Array {
  const output = new Uint8Array(HEADER_BYTES + payload.byteLength + 1);
  output.set([0x4d, 0x4a, 0x4b, 0x42], 0);
  output[4] = version;
  output.set(new Uint8Array(IV_LENGTH), 5);
  new DataView(output.buffer).setUint32(17, payload.byteLength, false);
  output.set(payload, HEADER_BYTES);
  output[output.byteLength - 1] = 0;
  return output;
}

describe("bounded and strict MJKB V1/V2 payload parsing", () => {
  it.each([1, 2] as const)("accepts canonical single-recipient V%i key material", (version) => {
    const decoded = decodeMjkb(encodeContainer(version, singlePayload(version)));
    expect(decoded.version).toBe(version);
  });

  it.each([1, 2] as const)("accepts canonical group-recipient V%i key material", (version) => {
    const decoded = decodeMjkb(encodeContainer(version, groupPayload(version)));
    expect(decoded.version).toBe(version);
    expect("keys" in decoded.payload ? decoded.payload.keys : []).toHaveLength(1);
  });

  it.each([1, 2] as const)("applies the 1 MiB JSON payload ceiling to V%i", (version) => {
    const binary = encodeContainer(version, singlePayload(version));
    new DataView(binary.buffer).setUint32(17, MAX_JSON_BYTES + 1, false);
    expect(() => decodeMjkb(binary)).toThrow(/JSON payload exceeds 1 MiB/);
  });

  it.each([1, 2] as const)("rejects invalid UTF-8 in V%i JSON", (version) => {
    expect(() => decodeMjkb(encodeRawPayload(version, Uint8Array.of(0xc3, 0x28))))
      .toThrow(/payload JSON failed to parse/);
  });

  it.each([1, 2] as const)("rejects a V%i payload containing both recipient shapes", (version) => {
    const payload = {
      ...singlePayload(version),
      keys: groupPayload(version).keys,
    };
    expect(() => decodeMjkb(encodeContainer(version, payload)))
      .toThrow(/exactly one of single-recipient or group-recipient/);
  });

  it.each([1, 2] as const)("rejects a V%i payload with neither recipient shape", (version) => {
    const payload = version === 1
      ? { n: "legacy.txt", m: "text/plain", c: null }
      : { n: "legacy.txt", m: "text/plain", z: false };
    expect(() => decodeMjkb(encodeContainer(version, payload)))
      .toThrow(/exactly one of single-recipient or group-recipient/);
  });

  it.each([1, 2] as const)("rejects a malformed single-recipient ML-KEM ciphertext in V%i", (version) => {
    const payload = { ...singlePayload(version), mlKemCipherText: "AA==" };
    expect(() => decodeMjkb(encodeContainer(version, payload)))
      .toThrow(/single-recipient ML-KEM ciphertext/);
  });

  it.each([1, 2] as const)("accepts the historical maximum of 100 additional V%i recipients", (version) => {
    const keys = Array.from({ length: MAX_LEGACY_GROUP_ENTRIES }, (_, index) => ({
      fingerprint: "recipient-" + index,
      mlKemCipherText: ML_KEM_CIPHERTEXT,
      encryptedAesKey: ENCRYPTED_AES_KEY,
    }));
    const binary = encodeContainer(version, { ...groupPayload(version), keys });
    expect(decodeMjkb(binary).version).toBe(version);
    expect(inspectMjkbWithProtocol(binary).recipients).toHaveLength(MAX_LEGACY_GROUP_ENTRIES);
  });

  it.each([1, 2] as const)("rejects V%i group arrays beyond the historical recipient bound", (version) => {
    const tooMany = Array.from({ length: MAX_LEGACY_GROUP_ENTRIES + 1 }, (_, index) => ({
      fingerprint: "recipient-" + index,
      mlKemCipherText: ML_KEM_CIPHERTEXT,
      encryptedAesKey: ENCRYPTED_AES_KEY,
    }));
    const payload = { ...groupPayload(version), keys: tooMany };
    expect(() => decodeMjkb(encodeContainer(version, payload)))
      .toThrow(/group recipient count/);
  });

  it.each([1, 2] as const)("rejects duplicate V%i group fingerprints", (version) => {
    const first = (groupPayload(version).keys as Array<Record<string, unknown>>)[0]!;
    const payload = {
      ...groupPayload(version),
      keys: [first, { ...first }],
    };
    expect(() => decodeMjkb(encodeContainer(version, payload)))
      .toThrow(/duplicate recipient fingerprint/);
  });

  it.each([1, 2] as const)("requires an exact 32-byte wrapped key for V%i group entries", (version) => {
    const payload = groupPayload(version);
    const keys = payload.keys as Array<Record<string, unknown>>;
    payload.keys = [{ ...keys[0], encryptedAesKey: "AA==" }];
    expect(() => decodeMjkb(encodeContainer(version, payload)))
      .toThrow(/recipient encrypted AES key/);
  });

  it.each([1, 2] as const)("rejects malformed V%i recipient entry objects", (version) => {
    const payload = { ...groupPayload(version), keys: [null] };
    expect(() => decodeMjkb(encodeContainer(version, payload)))
      .toThrow(/recipient entry 0 must be an object/);
  });

  it("bounds legacy text fields and rejects unpaired UTF-16 surrogates", () => {
    const overlongName = { ...singlePayload(1), n: "x".repeat(16 * 1024 + 1) };
    expect(() => decodeMjkb(encodeContainer(1, overlongName)))
      .toThrow(/file name exceeds/);

    const invalidName = { ...singlePayload(2), n: "\ud800" };
    expect(() => decodeMjkb(encodeContainer(2, invalidName)))
      .toThrow(/unpaired surrogate/);
  });

  it("requires the V1 legacy context to be nullable text", () => {
    const payload = { ...singlePayload(1), c: 42 };
    expect(() => decodeMjkb(encodeContainer(1, payload)))
      .toThrow(/legacy context must be text or null/);
  });

  it("requires a boolean V2 compression flag and a bounded algorithm identifier", () => {
    expect(() => decodeMjkb(encodeContainer(2, { ...singlePayload(2), z: 1 })))
      .toThrow(/compression flag must be boolean/);
    expect(() => decodeMjkb(encodeContainer(2, {
      ...singlePayload(2),
      ca: "x".repeat(129),
    }))).toThrow(/compression algorithm exceeds/);
  });

  it("defensively validates single-recipient key material when the resolver is called directly", () => {
    const invalid = {
      mlKemCipherText: "AA==",
      n: null,
      m: null,
      z: false,
    } as unknown as AnyMjkbPayload;
    expect(() => resolveAesKeyFromPayload(invalid, {
      fingerprint: "owner",
      mlKemSecretKey: new Uint8Array(2400),
    })).toThrow(/single-recipient ML-KEM ciphertext/);
  });

  it("defensively validates every group key entry before selecting a recipient", () => {
    const invalid = {
      keys: [{
        fingerprint: "owner",
        mlKemCipherText: ML_KEM_CIPHERTEXT,
        encryptedAesKey: "AA==",
      }],
      n: null,
      m: null,
      z: false,
    } as unknown as AnyMjkbPayload;
    expect(() => resolveAesKeyFromPayload(invalid, {
      fingerprint: "not-present",
      mlKemSecretKey: new Uint8Array(2400),
    })).toThrow(/recipient encrypted AES key/);
  });
});
