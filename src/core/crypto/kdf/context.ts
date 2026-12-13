/** Provisional V4 HKDF purpose labels; final transcript serialization is a Phase 4 wire-spec gate. */
export const MJKB_V4_KDF_INFO_LABELS = Object.freeze({
  CONTENT_KEY: "MajikFile/MJKB/V4/content-key/v1",
  RECIPIENT_WRAP_KEY: "MajikFile/MJKB/V4/recipient-wrap-key/v1",
} as const);
