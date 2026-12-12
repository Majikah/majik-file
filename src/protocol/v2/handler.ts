import { decodeMjkb } from "../../core/mjkb-codec.js";
import { assertProtocolVersion } from "../shared.js";
import { decryptLegacyWholeBuffer } from "../legacy/decrypt.js";
import type { ProtocolHandler } from "../protocol-handler.js";

export const mjkbV2ProtocolHandler: ProtocolHandler<2> = {
  version: 2,

  parse(binary) {
    return assertProtocolVersion(decodeMjkb(binary), 2);
  },

  decrypt(context) {
    return decryptLegacyWholeBuffer(
      context.decoded,
      context.identity,
      context.options,
    );
  },
};
