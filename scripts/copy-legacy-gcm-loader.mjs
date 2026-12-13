import { copyFileSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(new URL("..", import.meta.url)));
const source = resolve(root, "src/core/crypto/wasm");
const destination = resolve(root, "dist/core/crypto/wasm");
mkdirSync(destination, { recursive: true });
copyFileSync(
  resolve(source, "majik_legacy_gcm.js"),
  resolve(destination, "majik_legacy_gcm.js"),
);
copyFileSync(
  resolve(source, "majik_legacy_gcm_bg.wasm"),
  resolve(destination, "majik_legacy_gcm_bg.wasm"),
);
