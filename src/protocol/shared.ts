import { MajikFileError } from "../core/error.js";
import type { DecodedMjkb } from "../core/types.js";
import type { MjkbProtocolVersion } from "./protocol-handler.js";

export function assertProtocolVersion<V extends MjkbProtocolVersion>(
  decoded: DecodedMjkb,
  expected: V,
): DecodedMjkb {
  if (decoded.version !== expected) {
    throw MajikFileError.formatError(
      `MJKB v${expected} handler received a v${decoded.version} container`,
    );
  }
  return decoded;
}
