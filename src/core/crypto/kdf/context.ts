/**
 * Reserved purpose labels for generic HKDF-handler tests and integrations.
 *
 * MJKB V4 production recipient wrapping does not pass either bare label as
 * HKDF info. It uses the complete, versioned byte transcript assembled by
 * buildMjkbV4RecipientWrapKeyInfo() in ../transcripts/mjkb-v4.ts. CONTENT_KEY
 * is reserved and is not used by the current V4 suite.
 */
export const MJKB_V4_KDF_INFO_LABELS = Object.freeze({
  CONTENT_KEY: "MajikFile/MJKB/V4/content-key/v1",
  RECIPIENT_WRAP_KEY: "MajikFile/MJKB/V4/recipient-wrap-key/v1",
} as const);
