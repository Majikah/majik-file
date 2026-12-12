import { decodeMjkb } from "../../core/mjkb-codec.js";
import { decryptMjkbV3ToBuffer } from "../../core/streaming.js";
import { assertProtocolVersion } from "../shared.js";
import type { ProtocolHandler } from "../protocol-handler.js";

export const mjkbV3ProtocolHandler: ProtocolHandler<3> = {
  version: 3,

  parse(binary) {
    return assertProtocolVersion(decodeMjkb(binary), 3);
  },

  async decrypt(context) {
    const streamed = await decryptMjkbV3ToBuffer(
      context.binary,
      context.identity,
    );
    return {
      bytes: streamed.bytes,
      payload: streamed.result.payload,
    };
  },
};
