import { decodeMjkb } from "../../core/mjkb-codec.js";
import { assertProtocolVersion } from "../shared.js";
import { decryptLegacyWholeBuffer } from "../legacy/decrypt.js";
import type { ProtocolHandler } from "../protocol-handler.js";

export const mjkbV1ProtocolHandler: ProtocolHandler<1> = {
  version: 1,

  parse(binary) {
    return assertProtocolVersion(decodeMjkb(binary), 1);
  },

  decrypt(context) {
    return decryptLegacyWholeBuffer(
      context.decoded,
      context.identity,
      context.options,
    );
  },
};
