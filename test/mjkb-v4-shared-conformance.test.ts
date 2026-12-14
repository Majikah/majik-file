import { readFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import {
  decodeDeterministicCbor,
  decodeMjkbV4Payload,
  encodeDeterministicCbor,
  encodeMjkbV4Payload,
  type MjkbV4Payload,
  type MjkbV4Recipient,
} from "../src/core/cbor/index.js";
import { AES_256_GCM_HANDLER } from "../src/core/crypto/encryption/aes-256-gcm.js";
import {
  buildMjkbV4ChunkAad,
  buildMjkbV4ManifestAad,
  buildMjkbV4RecipientWrapAad,
  buildMjkbV4RecipientWrapKeyInfo,
  buildMjkbV4RecipientWrapKeySalt,
  computeMjkbV4KemPublicKeyFingerprint,
  computeMjkbV4MetadataDigest,
  deriveMjkbV4RecipientWrappingKey,
  deriveMjkbV4StreamNonce,
} from "../src/core/crypto/transcripts/mjkb-v4.js";
import {
  decryptMjkbV4ContainerStream,
  type MjkbV4StagingSink,
} from "../src/protocol/v4/stream.js";
import {
  parseMjkbV4Header,
  parseMjkbV4Metadata,
} from "../src/protocol/v4/header.js";
import {
  decodeMjkbV4Record,
  MjkbV4RecordSequenceValidator,
  parseMjkbV4RecordHeader,
} from "../src/protocol/v4/record-framing.js";

const vectors = JSON.parse(
  readFileSync(new URL("./fixtures/mjkb-v4/conformance-vectors.json", import.meta.url), "utf8"),
);
const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
const fromHex = (value: string) =>
  Uint8Array.from(value.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));
const concat = (parts: readonly Uint8Array[]) => {
  const output = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of parts) { output.set(part, offset); offset += part.length; }
  return output;
};
const patterned = (length: number, reverse = false) =>
  Uint8Array.from({ length }, (_, index) => reverse ? (255 - index) & 0xff : index & 0xff);

function makeRecipient(value: any): MjkbV4Recipient {
  return {
    identityFingerprint: value.identityFingerprint,
    identityPublicKey: value.identityPublicKey,
    kemKeyId: vectors.constants.kemKeyId,
    kemKeyFingerprint: fromHex(value.kemKeyFingerprintHex),
    encapsulation: patterned(value.encapsulationLength, value.encapsulationPattern === "reverse-byte-index-mod-256"),
    wrapping: {
      algorithm: vectors.constants.wrappingAlgorithm,
      nonce: fromHex(value.wrappingNonceHex),
      ciphertext: fromHex(value.wrappingCiphertextHex),
    },
  };
}

function makePayload(value: any): MjkbV4Payload {
  const recipientValues = value.recipients ?? [value.recipient];
  return {
    schemaVersion: vectors.constants.payloadSchema,
    containerId: fromHex(value.containerIdHex),
    mode: value.mode,
    suiteId: vectors.constants.suiteId,
    file: {
      name: value.file.name,
      mimeType: value.file.mimeType,
      originalSize: BigInt(value.file.originalSize),
    },
    recipients: recipientValues.map(makeRecipient),
    stream: {
      compressionApplied: value.compressionApplied ?? false,
      chunkSize: vectors.constants.chunkSizeBytes,
    },
  };
}

function expectPayloadCommitment(encoded: Uint8Array, expected: any) {
  expect(encoded.length).toBe(expected.encodedLength);
  expect(hex(sha256(encoded))).toBe(expected.encodedSha256Hex);
  expect(hex(encoded.subarray(0, 32))).toBe(expected.encodedPrefixHex);
  expect(hex(encoded.subarray(-32))).toBe(expected.encodedSuffixHex);
}

function makeTranscriptContext() {
  const recipient = vectors.cbor.singleRecipientNullMetadata.recipient;
  return {
    suiteId: vectors.constants.suiteId,
    containerId: fromHex(vectors.cbor.singleRecipientNullMetadata.containerIdHex),
    identityFingerprint: recipient.identityFingerprint,
    identityPublicKey: recipient.identityPublicKey,
    kemKeyId: vectors.constants.kemKeyId,
    kemKeyFingerprint: fromHex(recipient.kemKeyFingerprintHex),
    encapsulation: patterned(recipient.encapsulationLength),
  };
}

function createStaging() {
  const chunks: Uint8Array[] = [];
  let committed = false;
  let aborted = false;
  const sink: MjkbV4StagingSink = {
    write(bytes) { chunks.push(bytes.slice()); },
    commit() { committed = true; },
    abort() { chunks.length = 0; aborted = true; },
  };
  return {
    sink,
    get bytes() { return concat(chunks); },
    get committed() { return committed; },
    get aborted() { return aborted; },
  };
}

describe("shared MJKB V4 conformance corpus", () => {
  it("consumes fixture version 3", () => {
    expect(vectors.fixtureVersion).toBe(3);
  });

  it("matches deterministic CBOR primitive and unsigned integer boundary vectors", () => {
    const minimal = encodeDeterministicCbor(
      new Map<number, unknown>([[0, 1], [1, new Uint8Array([1, 2])]]) as never,
    );
    expect(hex(minimal)).toBe(vectors.cbor.minimalIntegerMap.encodedHex);

    const values = vectors.cbor.unsignedIntegerBoundaries.values.map(
      (value: number | string) => typeof value === "string" ? BigInt(value) : value,
    );
    expect(hex(encodeDeterministicCbor(values))).toBe(
      vectors.cbor.unsignedIntegerBoundaries.encodedHex,
    );
    expect(decodeDeterministicCbor(minimal)).toEqual(
      new Map([[0, 1], [1, new Uint8Array([1, 2])]]),
    );
  });

  it("matches single-recipient null-metadata and multi-recipient u64::MAX payload bytes", () => {
    for (const key of ["singleRecipientNullMetadata", "multipleRecipientsUint64Max"] as const) {
      const expected = vectors.cbor[key];
      const encoded = encodeMjkbV4Payload(makePayload(expected));
      expectPayloadCommitment(encoded, expected);
      expect(encodeMjkbV4Payload(decodeMjkbV4Payload(encoded))).toEqual(encoded);
    }
    expect(decodeMjkbV4Payload(
      encodeMjkbV4Payload(makePayload(vectors.cbor.multipleRecipientsUint64Max)),
    ).file.originalSize).toBe(0xffff_ffff_ffff_ffffn);
  });

  it("matches the KEM fingerprint, HKDF transcript, wrapper AAD, and AES-GCM known answer", async () => {
    const context = makeTranscriptContext();
    const kem = vectors.transcripts.kemPublicKeyFingerprint;
    expect(hex(computeMjkbV4KemPublicKeyFingerprint(
      vectors.constants.kemKeyId, patterned(kem.publicKeyLength),
    ))).toBe(kem.digestHex);

    const hkdf = vectors.transcripts.recipientWrappingHkdf;
    expect(hex(buildMjkbV4RecipientWrapKeySalt(context))).toBe(hkdf.saltHex);
    expect(hex(buildMjkbV4RecipientWrapKeyInfo(context))).toBe(hkdf.infoHex);
    expect(hex(await deriveMjkbV4RecipientWrappingKey(fromHex(hkdf.sharedSecretHex), context)))
      .toBe(hkdf.outputKeyHex);

    const wrapper = vectors.transcripts.recipientWrapperAead;
    const aad = buildMjkbV4RecipientWrapAad(context);
    expect(hex(aad)).toBe(wrapper.associatedDataHex);
    const ciphertext = AES_256_GCM_HANDLER.encrypt({
      key: fromHex(wrapper.keyHex),
      nonce: fromHex(wrapper.nonceHex),
      plaintext: fromHex(wrapper.plaintextHex),
      associatedData: aad,
    });
    expect(hex(ciphertext)).toBe(wrapper.ciphertextAndTagHex);
    expect(AES_256_GCM_HANDLER.decrypt({
      key: fromHex(wrapper.keyHex),
      nonce: fromHex(wrapper.nonceHex),
      ciphertext,
      associatedData: aad,
    })).toEqual(fromHex(wrapper.plaintextHex));

    const wrongRecipientAad = buildMjkbV4RecipientWrapAad({
      ...context,
      identityFingerprint: "account:mallory",
      identityPublicKey: "did:majik:mallory",
    });
    expect(AES_256_GCM_HANDLER.decrypt({
      key: fromHex(wrapper.keyHex),
      nonce: fromHex(wrapper.nonceHex),
      ciphertext,
      associatedData: wrongRecipientAad,
    })).toBeNull();

    const tamperedCiphertext = ciphertext.slice();
    tamperedCiphertext[0] ^= 1;
    expect(AES_256_GCM_HANDLER.decrypt({
      key: fromHex(wrapper.keyHex),
      nonce: fromHex(wrapper.nonceHex),
      ciphertext: tamperedCiphertext,
      associatedData: aad,
    })).toBeNull();
  });

  it("matches metadata digest, chunk/manifest AAD, and nonce schedule vectors", () => {
    const metadata = vectors.transcripts.metadataDigest;
    const header = fromHex(metadata.headerHex);
    const payload = encodeMjkbV4Payload(makePayload(vectors.cbor.singleRecipientNullMetadata));
    expect(hex(computeMjkbV4MetadataDigest(header, payload))).toBe(metadata.digestHex);

    const chunk = vectors.transcripts.chunkAad;
    expect(hex(buildMjkbV4ChunkAad(
      fromHex(chunk.metadataDigestHex), BigInt(chunk.counter), chunk.ciphertextLength,
    ))).toBe(chunk.aadHex);

    const manifest = vectors.transcripts.manifestAad;
    expect(hex(buildMjkbV4ManifestAad(
      fromHex(manifest.metadataDigestHex), BigInt(manifest.counter), manifest.ciphertextLength,
    ))).toBe(manifest.aadHex);

    const nonce = vectors.transcripts.nonceSchedule;
    for (const [counter, expected] of Object.entries(nonce.counters)) {
      expect(hex(deriveMjkbV4StreamNonce(fromHex(nonce.nonceBaseHex), BigInt(counter))))
        .toBe(expected);
    }
  });

  it("decrypts the static authenticated stream and discards staged bytes after tampering", async () => {
    const vector = vectors.authenticatedStream;
    const metadata = vectors.transcripts.metadataDigest;
    const payload = encodeMjkbV4Payload(makePayload(vectors.cbor.singleRecipientNullMetadata));
    const container = concat([
      fromHex(metadata.headerHex), payload,
      fromHex(vector.dataRecordHeaderHex), fromHex(vector.dataCiphertextAndTagHex),
      fromHex(vector.manifestRecordHeaderHex), fromHex(vector.manifestCiphertextAndTagHex),
    ]);

    const staging = createStaging();
    const result = await decryptMjkbV4ContainerStream(container, staging.sink, {
      contentKey: fromHex(vector.contentKeyHex),
    });
    expect(staging.committed).toBe(true);
    expect(staging.aborted).toBe(false);
    expect(hex(staging.bytes)).toBe(vector.plaintextHex);
    expect(hex(result.contentDigest)).toBe(vector.contentDigestHex);

    const tampered = container.slice();
    const payloadLength = new DataView(tampered.buffer, tampered.byteOffset, tampered.byteLength)
      .getUint32(17, false);
    const dataCiphertextOffset = 21 + payloadLength + 13;
    tampered[dataCiphertextOffset] ^= 1;
    const rejected = createStaging();
    await expect(decryptMjkbV4ContainerStream(tampered, rejected.sink, {
      contentKey: fromHex(vector.contentKeyHex),
    })).rejects.toThrow();
    expect(rejected.committed).toBe(false);
    expect(rejected.aborted).toBe(true);
    expect(rejected.bytes.length).toBe(0);
  });

  it("rejects malformed deterministic-CBOR fixtures", () => {
    for (const key of [
      "duplicateCborMapKeysHex",
      "outOfOrderCborMapKeysHex",
      "nonShortestCborIntegerHex",
      "indefiniteLengthCborHex",
    ] as const) {
      expect(() => decodeDeterministicCbor(
        fromHex(vectors.negativeInputs[key]),
      )).toThrow();
    }
  });
  it("parses shared fixed-header and record-framing positive vectors", () => {
    const header = parseMjkbV4Header(
      fromHex(vectors.transcripts.metadataDigest.headerHex),
    );
    expect(header.formatVersion).toBe(vectors.constants.formatVersion);
    expect(header.payloadLength).toBe(
      vectors.cbor.singleRecipientNullMetadata.encodedLength,
    );

    const payload = encodeMjkbV4Payload(
      makePayload(vectors.cbor.singleRecipientNullMetadata),
    );
    const parsed = parseMjkbV4Metadata(
      fromHex(vectors.transcripts.metadataDigest.headerHex),
      payload,
    );
    expect(parsed.payload).toEqual(makePayload(vectors.cbor.singleRecipientNullMetadata));

    const stream = vectors.authenticatedStream;
    expect(parseMjkbV4RecordHeader(fromHex(stream.dataRecordHeaderHex)).type).toBe("data");
    expect(parseMjkbV4RecordHeader(fromHex(stream.manifestRecordHeaderHex)).type)
      .toBe("manifest");
  });

  it("rejects shared malformed fixed headers and metadata length mismatches", () => {
    const invalid = vectors.negativeInputs.fixedHeaders;
    for (const key of [
      "invalidMagicHex",
      "unsupportedVersionHex",
      "zeroPayloadLengthHex",
      "oversizedPayloadLengthHex",
      "truncatedFixedHeaderHex",
    ] as const) {
      expect(() => parseMjkbV4Header(fromHex(invalid[key]))).toThrow();
    }

    const payload = encodeMjkbV4Payload(
      makePayload(vectors.cbor.singleRecipientNullMetadata),
    );
    for (const key of ["payloadLengthTooShortHex", "payloadLengthTooLongHex"] as const) {
      expect(() => parseMjkbV4Metadata(fromHex(invalid[key]), payload)).toThrow();
    }
  });

  it("rejects shared malformed record headers and record frames", () => {
    const headers = vectors.negativeInputs.recordHeaders;
    for (const key of [
      "unknownRecordTypeHex",
      "counterAboveMaximumHex",
      "reservedDataCounterHex",
      "undersizedDataCiphertextHex",
      "oversizedDataCiphertextHex",
      "oversizedManifestCiphertextHex",
      "truncatedRecordHeaderHex",
    ] as const) {
      expect(() => parseMjkbV4RecordHeader(fromHex(headers[key]))).toThrow();
    }

    const records = vectors.negativeInputs.records;
    expect(() =>
      decodeMjkbV4Record(fromHex(records.truncatedCiphertextRecordHex)),
    ).toThrow();
    expect(() =>
      decodeMjkbV4Record(fromHex(records.trailingByteRecordHex)),
    ).toThrow();
  });

  it("rejects shared invalid record sequences", () => {
    const negative = vectors.negativeInputs;
    const gap = new MjkbV4RecordSequenceValidator();
    expect(() => gap.accept(parseMjkbV4RecordHeader(
      fromHex(negative.dataRecordCounterGapHeaderHex),
    ))).toThrow();

    const shortNonFinal = new MjkbV4RecordSequenceValidator();
    const [shortFirst, shortSecond] = negative.recordSequences.shortNonFinalDataHeadersHex;
    shortNonFinal.accept(parseMjkbV4RecordHeader(fromHex(shortFirst)));
    expect(() => shortNonFinal.accept(
      parseMjkbV4RecordHeader(fromHex(shortSecond)),
    )).toThrow();

    const mismatch = new MjkbV4RecordSequenceValidator();
    expect(() => mismatch.accept(parseMjkbV4RecordHeader(
      fromHex(negative.recordSequences.manifestCounterMismatchHex),
    ))).toThrow();

    for (const headers of [
      negative.recordSequences.dataAfterManifestHeadersHex,
      negative.recordSequences.duplicateManifestHeadersHex,
    ]) {
      const sequence = new MjkbV4RecordSequenceValidator();
      sequence.accept(parseMjkbV4RecordHeader(fromHex(headers[0])));
      expect(() => sequence.accept(
        parseMjkbV4RecordHeader(fromHex(headers[1])),
      )).toThrow();
    }
  });

});
