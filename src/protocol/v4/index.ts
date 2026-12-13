export {
  encodeMjkbV4Header,
  encodeMjkbV4Metadata,
  parseMjkbV4Header,
  parseMjkbV4Metadata,
} from "./header.js";
export type {
  MjkbV4EncodedMetadata,
  MjkbV4Header,
  MjkbV4ParsedMetadata,
} from "./header.js";

export {
  decodeMjkbV4Record,
  encodeMjkbV4Record,
  encodeMjkbV4RecordHeader,
  parseMjkbV4RecordHeader,
  MjkbV4RecordSequenceValidator,
  MJKB_V4_DATA_RECORD_TYPE,
  MJKB_V4_GCM_TAG_BYTES,
  MJKB_V4_MANIFEST_RECORD_TYPE,
  MJKB_V4_RECORD_HEADER_BYTES,
} from "./record-framing.js";
export type {
  MjkbV4Record,
  MjkbV4RecordHeader,
  MjkbV4RecordSequenceSummary,
  MjkbV4RecordType,
} from "./record-framing.js";

export {
  decodeMjkbV4Manifest,
  encodeMjkbV4Manifest,
  MJKB_V4_MANIFEST_SCHEMA,
  MJKB_V4_MAX_MANIFEST_PLAINTEXT_BYTES,
} from "./manifest.js";
export type { MjkbV4Manifest } from "./manifest.js";

export {
  decryptMjkbV4ContainerStream,
  encryptMjkbV4ContainerStream,
} from "./stream.js";
export type {
  MjkbV4ByteSource,
  MjkbV4DecryptOptions,
  MjkbV4DecryptionResult,
  MjkbV4StagingSink,
  MjkbV4StreamOptions,
  MjkbV4StreamProgress,
  MjkbV4StreamResult,
} from "./stream.js";

export {
  MJKB_V4_DEFAULT_MAX_ZSTD_WINDOW_BYTES,
  MJKB_V4_DEFAULT_ZSTD_COMPRESSION_LEVEL,
} from "./stream.js";
export { MjkbV4ZstdFrameTracker } from "./zstd-frame-tracker.js";

export {
  MjkbV4RecipientKeyHandler,
} from "./recipient-key-handler.js";
export type {
  MjkbV4PreparedPerRecipientKeys,
  MjkbV4PreparedSharedKeys,
  MjkbV4PrepareSharedInput,
  MjkbV4RecipientKeyEnvelope,
  MjkbV4RecipientKeyHandlerOptions,
} from "./recipient-key-handler.js";

export {
  decryptMjkbV4SharedContainer,
  encryptMjkbV4SharedContainer,
} from "./container.js";
export type {
  MjkbV4SharedContainerDecryptOptions,
  MjkbV4SharedContainerEncryptInput,
  MjkbV4SharedContainerEncryptOptions,
} from "./container.js";

export {
  decryptMjkbV4PerRecipientContainer,
  encryptMjkbV4PerRecipientDistribution,
} from "./container.js";
export type {
  MjkbV4DistributionParticipant,
  MjkbV4PerRecipientDistributionInput,
  MjkbV4PerRecipientDistributionOptions,
  MjkbV4PerRecipientDistributionResult,
  MjkbV4PerRecipientOutput,
} from "./container.js";
