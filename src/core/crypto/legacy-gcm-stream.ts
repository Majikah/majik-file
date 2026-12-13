import initWasm, { Decryptor } from "./wasm/majik_legacy_gcm.js";
import { LEGACY_GCM_WASM_BASE64 } from "./wasm/majik_legacy_gcm_embedded.js";

const MAX_INPUT_CHUNK_BYTES = 64 * 1024;
let initialization: Promise<unknown> | undefined;

function embeddedWasmBytes(): Uint8Array {
  const binary = atob(LEGACY_GCM_WASM_BASE64);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

async function ensureInitialized(): Promise<void> {
  initialization ??= initWasm(embeddedWasmBytes()).catch((error: unknown) => {
    initialization = undefined;
    throw error;
  });
  await initialization;
}

/**
 * Incrementally decrypt one legacy AES-256-GCM ciphertext-plus-tag Blob.
 *
 * Chunks produced before the final tag is checked are unauthenticated
 * provisional plaintext. Consumers must keep them private and unpublished
 * until this generator completes successfully. Migration sends them only to
 * a V4 encryptor backed by a transactional destination and aborts that
 * destination if finalization fails.
 */
export async function* decryptLegacyAesGcmBlob(
  ciphertextAndTag: Blob,
  key: Uint8Array,
  nonce: Uint8Array,
): AsyncGenerator<Uint8Array> {
  if (!(ciphertextAndTag instanceof Blob)) {
    throw new TypeError("Legacy AES-GCM source must be a Blob");
  }
  if (!(key instanceof Uint8Array) || key.byteLength !== 32) {
    throw new TypeError("Legacy AES-256-GCM key must be exactly 32 bytes");
  }
  if (!(nonce instanceof Uint8Array) || nonce.byteLength !== 12) {
    throw new TypeError("Legacy AES-GCM nonce must be exactly 12 bytes");
  }
  if (ciphertextAndTag.size < 16) {
    throw new TypeError("Legacy AES-GCM source is truncated before its tag");
  }

  await ensureInitialized();
  // Pass disposable copies because the WASM constructor wipes its copied
  // slice arguments before returning. This does not consume the reusable key
  // needed by the second migration pass.
  const keyCopy = key.slice();
  const nonceCopy = nonce.slice();
  let decryptor: Decryptor;
  try {
    decryptor = new Decryptor(keyCopy, nonceCopy);
  } finally {
    keyCopy.fill(0);
    nonceCopy.fill(0);
  }
  const reader = ciphertextAndTag.stream().getReader();
  let sourceDone = false;

  try {
    while (true) {
      const next = await reader.read();
      if (next.done) {
        sourceDone = true;
        break;
      }
      if (!(next.value instanceof Uint8Array)) {
        throw new TypeError("Legacy AES-GCM Blob stream yielded a non-byte chunk");
      }

      for (
        let offset = 0;
        offset < next.value.byteLength;
        offset += MAX_INPUT_CHUNK_BYTES
      ) {
        const input = next.value.subarray(
          offset,
          Math.min(offset + MAX_INPUT_CHUNK_BYTES, next.value.byteLength),
        );
        const output = new Uint8Array(input.byteLength + 16);
        try {
          const written = decryptor.update_into(input, output);
          if (
            !Number.isSafeInteger(written) ||
            written < 0 ||
            written > output.byteLength
          ) {
            throw new Error("Legacy AES-GCM WASM returned an invalid output length");
          }
          if (written > 0) {
            try {
              yield output.subarray(0, written);
            } finally {
              output.fill(0);
            }
          } else {
            output.fill(0);
          }
        } catch (error) {
          output.fill(0);
          throw error;
        }
      }
    }

    const finalOutput = new Uint8Array(16);
    try {
      const written = decryptor.finalize_into(finalOutput);
      if (!Number.isSafeInteger(written) || written < 0 || written > finalOutput.byteLength) {
        throw new Error("Legacy AES-GCM WASM returned an invalid final output length");
      }
      if (written > 0) {
        try {
          yield finalOutput.subarray(0, written);
        } finally {
          finalOutput.fill(0);
        }
      } else {
        finalOutput.fill(0);
      }
    } catch (error) {
      finalOutput.fill(0);
      throw error;
    }
  } finally {
    if (!sourceDone) {
      try {
        await reader.cancel();
      } catch {
        // Preserve the authentication, cancellation, or stream error.
      }
    }
    reader.releaseLock();
    decryptor.free();
  }
}
