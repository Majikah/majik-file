/**
 * Hash agility is intentionally shared with Majik Signature. Majik File's
 * suite registry consumes the same immutable registry and MajikHash value
 * object used by signing, serialization, and streaming digest operations.
 */
export {
  MajikHash,
  HASH_ALGORITHM_ID,
  HASH_HANDLER_REGISTRY,
  HashHandlerRegistry,
  MajikHashHandler,
} from "@majikah/majik-signature";
export type {
  HashAlgorithmId,
  HashAlgorithmInfo,
  HashEntry,
  MajikHashJSON,
  MajikHashBase64JSON,
  MajikHashCBOR,
  MajikHashWriter,
  HashHandler,
  IncrementalHasher,
  MajikHashHandlerOptions,
} from "@majikah/majik-signature";
