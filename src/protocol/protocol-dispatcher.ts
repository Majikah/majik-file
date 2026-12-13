import { MJKB_MAGIC } from "../core/mjkb-codec.js";
import {
  MJKB_VERSION,
  MJKB_VERSION_LEGACY,
  MJKB_VERSION_V2,
  MJKB_SUPPORTED_VERSIONS,
} from "../core/crypto/constants.js";
import { MajikFileError } from "../core/error.js";
import { mjkbV1ProtocolHandler } from "./v1/handler.js";
import { mjkbV2ProtocolHandler } from "./v2/handler.js";
import { mjkbV3ProtocolHandler } from "./v3/handler.js";
import type {
  MjkbProtocolVersion,
  ProtocolDecryptIdentity,
  ProtocolDecryptResult,
  ProtocolHandler,
} from "./protocol-handler.js";
import type {
  DecryptCompressionOptions,
  DecodedMjkb,
} from "../core/types.js";

const protocolHandlers: ReadonlyMap<number, ProtocolHandler> = new Map<number, ProtocolHandler>([
  [MJKB_VERSION_LEGACY, mjkbV1ProtocolHandler],
  [MJKB_VERSION_V2, mjkbV2ProtocolHandler],
  [MJKB_VERSION, mjkbV3ProtocolHandler],
]);

function readDeclaredVersion(binary: Uint8Array): MjkbProtocolVersion {
  if (binary.byteLength < MJKB_MAGIC.length + 1) {
    throw MajikFileError.formatError(
      "Malformed .mjkb: too short to contain a valid header",
    );
  }

  for (let index = 0; index < MJKB_MAGIC.length; index += 1) {
    if (binary[index] !== MJKB_MAGIC[index]) {
      throw MajikFileError.formatError(
        'Malformed .mjkb: missing "MJKB" magic bytes',
      );
    }
  }

  const version = binary[MJKB_MAGIC.length];
  if (!(MJKB_SUPPORTED_VERSIONS as readonly number[]).includes(version)) {
    throw MajikFileError.unsupportedVersion(version, MJKB_VERSION);
  }
  return version as MjkbProtocolVersion;
}

export interface ParsedMjkbProtocol {
  readonly version: MjkbProtocolVersion;
  readonly decoded: DecodedMjkb;
}

/**
 * Select and parse exactly one protocol handler using the declared version
 * byte. A malformed version-specific payload is terminal; the dispatcher
 * never probes another reader.
 *
 * The input must contain the MJKB body only; strip an optional MJKS trailer
 * before calling this function.
 */
export function parseMjkbWithProtocol(binary: Uint8Array): ParsedMjkbProtocol {
  const version = readDeclaredVersion(binary);
  const handler = protocolHandlers.get(version);
  if (!handler) {
    throw MajikFileError.unsupportedVersion(version, MJKB_VERSION);
  }

  const decoded = handler.parse(binary);
  if (decoded.version !== version) {
    throw MajikFileError.formatError(
      `MJKB dispatcher selected v${version} but parser returned v${decoded.version}`,
    );
  }

  return { version, decoded };
}

/**
 * Decrypt a container using the single handler chosen by its declared version.
 * No parse, authentication, decompression, or key error causes version fallback.
 */
export async function decryptMjkbWithProtocol(
  binary: Uint8Array,
  identity: ProtocolDecryptIdentity,
  options?: DecryptCompressionOptions,
): Promise<ProtocolDecryptResult> {
  const { version, decoded } = parseMjkbWithProtocol(binary);
  const handler = protocolHandlers.get(version);
  if (!handler) {
    throw MajikFileError.unsupportedVersion(version, MJKB_VERSION);
  }

  return handler.decrypt({ binary, decoded, identity, options });
}
