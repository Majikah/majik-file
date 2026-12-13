import type { HashAlgorithmId } from "@majikah/majik-signature";
import { MajikFileError } from "../../error.js";
import { ImmutableHandlerRegistry } from "../internal/immutable-registry.js";
import type { KEMHandlerRegistry } from "../kem/registry.js";
import type { EncryptionHandlerRegistry } from "../encryption/registry.js";
import type { KeyDerivationHandlerRegistry } from "../kdf/registry.js";
import type { CompressionCodecRegistry } from "../compression/registry.js";
import type { CryptoSuiteV4 } from "./types.js";

export interface CryptoSuiteRegistryDependencies {
  readonly kems: KEMHandlerRegistry;
  readonly encryptions: EncryptionHandlerRegistry;
  readonly kdfs: KeyDerivationHandlerRegistry;
  readonly hashes: { has(id: HashAlgorithmId): boolean };
  readonly compressions: CompressionCodecRegistry;
  /** Stream profile IDs explicitly reviewed for this registry instance. */
  readonly streamProfiles: readonly string[];
}

/**
 * Immutable registry of reviewed V4 primitive combinations. A suite is
 * accepted only when all referenced algorithms exist in the supplied
 * registries and its stream profile is explicitly enabled.
 */
export class CryptoSuiteRegistry extends ImmutableHandlerRegistry<CryptoSuiteV4> {
  constructor(
    suites: readonly CryptoSuiteV4[],
    dependencies: CryptoSuiteRegistryDependencies,
  ) {
    const streams = new Set(dependencies.streamProfiles);
    for (const suite of suites) {
      if (!suite || typeof suite !== "object") {
        throw new TypeError("Crypto suite entries must be objects");
      }
      if (
        typeof suite.id !== "string" ||
        !suite.id.startsWith("suite:") ||
        suite.id.trim().length === "suite:".length
      ) {
        throw new TypeError("Crypto suite ID must use the non-empty suite: namespace");
      }
      if (suite.protocolVersion !== 4) {
        throw new TypeError(`Crypto suite ${suite.id} must target protocol version 4`);
      }
      if (!dependencies.kems.has(suite.kemKeyId)) {
        throw new TypeError(`Crypto suite ${suite.id} references an unavailable KEM: ${suite.kemKeyId}`);
      }
      if (!dependencies.kdfs.has(suite.kdf)) {
        throw new TypeError(`Crypto suite ${suite.id} references an unavailable KDF: ${suite.kdf}`);
      }
      if (!dependencies.encryptions.has(suite.encryption)) {
        throw new TypeError(`Crypto suite ${suite.id} references an unavailable AEAD: ${suite.encryption}`);
      }
      if (!dependencies.hashes.has(suite.hash)) {
        throw new TypeError(`Crypto suite ${suite.id} references an unavailable hash: ${suite.hash}`);
      }
      if (!dependencies.compressions.has(suite.compression)) {
        throw new TypeError(`Crypto suite ${suite.id} references an unavailable compression codec: ${suite.compression}`);
      }
      if (!streams.has(suite.stream)) {
        throw new TypeError(`Crypto suite ${suite.id} references an unapproved stream profile: ${suite.stream}`);
      }
    }

    super(suites, (suite) => suite.id, "crypto suite");
  }

  require(id: string): CryptoSuiteV4 {
    const suite = this.get(id);
    if (!suite) {
      throw MajikFileError.invalidInput(`Unsupported MJKB V4 crypto suite: ${id}`);
    }
    return suite;
  }
}
