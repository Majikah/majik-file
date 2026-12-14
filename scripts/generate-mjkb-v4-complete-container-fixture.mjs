import { createHash } from "node:crypto";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import {
  MJKB_V4_KEM_ID,
  MJKB_V4_PAYLOAD_SCHEMA,
  MJKB_V4_SUITE_ID,
  MJKB_V4_WRAPPING_AEAD_ID,
  MJKB_V4_CHUNK_SIZE_BYTES,
} from "../dist/core/cbor/mjkb-v4-payload.js";
import {
  buildMjkbV4RecipientWrapAad,
  computeMjkbV4KemPublicKeyFingerprint,
  deriveMjkbV4RecipientWrappingKey,
} from "../dist/core/crypto/transcripts/mjkb-v4.js";
import { HKDF_SHA256_HANDLER } from "../dist/core/crypto/kdf/hkdf-sha256.js";
import { AES_256_GCM_HANDLER } from "../dist/core/crypto/encryption/aes-256-gcm.js";
import { encodeMjkbV4Metadata } from "../dist/protocol/v4/header.js";
import { encryptMjkbV4ContainerStream } from "../dist/protocol/v4/stream.js";

const fromHex = (value) =>
  Uint8Array.from(value.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));
const toHex = (value) =>
  Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join("");
const concat = (parts) => {
  const length = parts.reduce((total, part) => total + part.byteLength, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.byteLength;
  }
  return output;
};
const findUnique = (haystack, needle, label) => {
  let found = -1;
  for (let offset = 0; offset <= haystack.byteLength - needle.byteLength; offset += 1) {
    let matches = true;
    for (let index = 0; index < needle.byteLength; index += 1) {
      if (haystack[offset + index] !== needle[index]) {
        matches = false;
        break;
      }
    }
    if (!matches) continue;
    if (found !== -1) throw new Error(`${label} occurs more than once in the fixture container`);
    found = offset;
  }
  if (found === -1) throw new Error(`${label} was not found in the fixture container`);
  return found;
};
const readU32be = (bytes, offset) =>
  (bytes[offset] * 0x1000000) +
  (bytes[offset + 1] * 0x10000) +
  (bytes[offset + 2] * 0x100) +
  bytes[offset + 3];

const kemKeySeed = fromHex(
  "000102030405060708090a0b0c0d0e0f" +
  "101112131415161718191a1b1c1d1e1f" +
  "202122232425262728292a2b2c2d2e2f" +
  "303132333435363738393a3b3c3d3e3f",
);
const encapsulationMessage = fromHex(
  "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf" +
  "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
);
const containerId = fromHex("101112131415161718191a1b1c1d1e1f");
const contentKey = fromHex(
  "606162636465666768696a6b6c6d6e6f" +
  "707172737475767778797a7b7c7d7e7f",
);
const wrappingNonce = fromHex("202122232425262728292a2b");
const streamNonceBase = fromHex("303132333435363738393a3b");
const identityFingerprint = "account:shared-fixture-owner";
const identityPublicKey = "did:majik:shared-fixture-owner";
const plaintext = new TextEncoder().encode(
  "Majik File V4 complete shared-container conformance fixture.\n",
);

const kemKeypair = ml_kem768.keygen(kemKeySeed);
const kemFingerprint = computeMjkbV4KemPublicKeyFingerprint(
  MJKB_V4_KEM_ID,
  kemKeypair.publicKey,
);
const encapsulated = ml_kem768.encapsulate(
  kemKeypair.publicKey,
  encapsulationMessage,
);
const context = {
  suiteId: MJKB_V4_SUITE_ID,
  containerId,
  identityFingerprint,
  identityPublicKey,
  kemKeyId: MJKB_V4_KEM_ID,
  kemKeyFingerprint: kemFingerprint,
  encapsulation: encapsulated.cipherText,
};
const wrappingKey = await deriveMjkbV4RecipientWrappingKey(
  encapsulated.sharedSecret,
  context,
  HKDF_SHA256_HANDLER,
);
const wrapperAad = buildMjkbV4RecipientWrapAad(
  context,
  MJKB_V4_WRAPPING_AEAD_ID,
);
const wrapperCiphertext = AES_256_GCM_HANDLER.encrypt({
  key: wrappingKey,
  nonce: wrappingNonce,
  plaintext: contentKey,
  associatedData: wrapperAad,
});
const recipient = {
  identityFingerprint,
  identityPublicKey,
  kemKeyId: MJKB_V4_KEM_ID,
  kemKeyFingerprint: kemFingerprint,
  encapsulation: encapsulated.cipherText,
  wrapping: {
    algorithm: MJKB_V4_WRAPPING_AEAD_ID,
    nonce: wrappingNonce,
    ciphertext: wrapperCiphertext,
  },
};
const payload = {
  schemaVersion: MJKB_V4_PAYLOAD_SCHEMA,
  containerId,
  mode: "shared",
  suiteId: MJKB_V4_SUITE_ID,
  file: {
    name: "shared-container-vector.txt",
    mimeType: "text/plain",
    originalSize: BigInt(plaintext.byteLength),
  },
  recipients: [recipient],
  stream: {
    compressionApplied: false,
    chunkSize: MJKB_V4_CHUNK_SIZE_BYTES,
  },
};
const metadata = encodeMjkbV4Metadata(streamNonceBase, payload);
const chunks = [];
const destination = new WritableStream({
  write(chunk) {
    chunks.push(chunk.slice());
  },
});
const streamResult = await encryptMjkbV4ContainerStream(
  plaintext,
  destination,
  metadata,
  { contentKey },
);
const container = concat(chunks);
const dataRecordOffset = metadata.bytes.byteLength;
const dataCiphertextLength = readU32be(container, dataRecordOffset + 9);
const manifestRecordOffset = dataRecordOffset + 13 + dataCiphertextLength;
const manifestCiphertextOffset = manifestRecordOffset + 13;
if (container[0] !== 0x4d || container[1] !== 0x4a ||
    container[2] !== 0x4b || container[3] !== 0x42 || container[4] !== 0x04) {
  throw new Error("Generated bytes do not begin with the MJKB V4 fixed header");
}
if (manifestRecordOffset + 13 >= container.byteLength) {
  throw new Error("Generated container does not include an encrypted final manifest");
}
const fixture = {
  format: "majikah.mjkb-v4.complete-shared-container",
  fixtureVersion: 1,
  testOnly: true,
  description: "A complete, decryptable MJKB V4 shared container built from deterministic ML-KEM-768 key-generation and encapsulation inputs. Every key and byte string is public test material and must never be reused in production.",
  identity: {
    fingerprint: identityFingerprint,
    publicKey: identityPublicKey,
    kemKeySeedHex: toHex(kemKeySeed),
    kemPublicKeyHex: toHex(kemKeypair.publicKey),
  },
  construction: {
    encapsulationMessageHex: toHex(encapsulationMessage),
    containerIdHex: toHex(containerId),
    contentKeyHex: toHex(contentKey),
    wrappingNonceHex: toHex(wrappingNonce),
    streamNonceBaseHex: toHex(streamNonceBase),
    kemEncapsulationHex: toHex(encapsulated.cipherText),
    wrapperCiphertextHex: toHex(wrapperCiphertext),
  },
  plaintextHex: toHex(plaintext),
  contentDigestHex: toHex(streamResult.contentDigest),
  dataChunkCount: Number(streamResult.dataChunkCount),
  transformedStreamBytes: Number(streamResult.transformedStreamBytes),
  metadataByteLength: metadata.bytes.byteLength,
  containerByteLength: container.byteLength,
  containerSha256Hex: createHash("sha256").update(container).digest("hex"),
  offsets: {
    wrapperCiphertext: findUnique(container, wrapperCiphertext, "CEK wrapper ciphertext"),
    dataCiphertext: dataRecordOffset + 13,
    manifestCiphertext: manifestCiphertextOffset,
  },
  containerHex: toHex(container),
};
console.log(JSON.stringify(fixture));
kemKeypair.secretKey.fill(0);
encapsulated.sharedSecret.fill(0);
wrappingKey.fill(0);
contentKey.fill(0);
kemKeySeed.fill(0);
encapsulationMessage.fill(0);
