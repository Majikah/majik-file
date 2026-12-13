export class Decryptor {
  free(): void;
  constructor(key: Uint8Array, nonce: Uint8Array);
  update_into(input: Uint8Array, output: Uint8Array): number;
  finalize_into(output: Uint8Array): number;
}

export default function init(
  input?: Uint8Array | ArrayBuffer | WebAssembly.Module | Response | URL,
): Promise<unknown>;
