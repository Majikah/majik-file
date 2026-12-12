import type {
  AnyMjkbPayload,
  DecodedMjkb,
  DecryptCompressionOptions,
  MajikFileIdentity,
} from "../core/types.js";

export type MjkbProtocolVersion = 1 | 2 | 3;

export type ProtocolDecryptIdentity = Pick<
  MajikFileIdentity,
  "fingerprint" | "mlKemSecretKey"
>;

export interface ProtocolDecryptContext {
  readonly binary: Uint8Array;
  readonly decoded: DecodedMjkb;
  readonly identity: ProtocolDecryptIdentity;
  readonly options?: DecryptCompressionOptions;
}

export interface ProtocolDecryptResult {
  readonly bytes: Uint8Array;
  readonly payload: AnyMjkbPayload;
}

/**
 * A version-specific MJKB reader. parse() validates the declared format
 * version and returns its structural representation; decrypt() consumes
 * that parsed representation without changing the selected version.
 */
export interface ProtocolHandler<
  V extends MjkbProtocolVersion = MjkbProtocolVersion,
> {
  readonly version: V;
  parse(binary: Uint8Array): DecodedMjkb;
  decrypt(context: ProtocolDecryptContext): Promise<ProtocolDecryptResult>;
}
