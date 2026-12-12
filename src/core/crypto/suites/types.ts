import type { KeyId } from "@majikah/majik-key";
import type { EncryptionAlgorithmId } from "../encryption/handler.js";
import type { KDFAlgorithmId } from "../kdf/handler.js";

/** Stable namespace for reviewed, version-scoped cryptographic suites. */
export type CryptoSuiteId = \`suite:\${string}\`;

/**
 * Immutable suite descriptor. This is a protocol-level combination, not an
 * arbitrary selection of otherwise available primitives. Runtime registries
 * must validate every referenced handler and reject unreviewed combinations.
 */
export interface CryptoSuite {
  readonly id: CryptoSuiteId;
  readonly protocolVersion: 4;
  readonly kemKeyId: KeyId;
  readonly kdf: KDFAlgorithmId;
  readonly encryption: EncryptionAlgorithmId;
  readonly hash: string;
  readonly compression: string;
  readonly stream: string;
}
