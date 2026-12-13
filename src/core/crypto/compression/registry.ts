import { ZSTD_CODEC } from "../../compressor/majik-compressor.js";
import { ImmutableHandlerRegistry } from "../internal/immutable-registry.js";
import { assertNonEmptyString } from "../registry-utils.js";
import type { CompressionCodec } from "../../types.js";

/**
 * Immutable registry for CompressionCodec implementations. Majik File
 * deliberately reuses the existing codec contract instead of adding a
 * second, incompatible compression-handler interface.
 */
export class CompressionCodecRegistry extends ImmutableHandlerRegistry<CompressionCodec> {
  constructor(codecs: readonly CompressionCodec[]) {
    for (const codec of codecs) {
      if (!codec || typeof codec !== "object") {
        throw new TypeError("Compression registry entries must be codec objects");
      }
      assertNonEmptyString(codec.alg, "Compression codec alg");
      if (
        typeof codec.compress !== "function" ||
        typeof codec.decompress !== "function"
      ) {
        throw new TypeError(`Compression codec ${codec.alg} must implement compress and decompress`);
      }
    }
    super(codecs, (codec) => codec.alg, "compression");
  }
}

export const COMPRESSION_CODEC_REGISTRY = new CompressionCodecRegistry([
  ZSTD_CODEC,
]);
