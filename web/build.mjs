import { build } from "esbuild";
import { cpSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const distDir = resolve(__dirname, "dist");
const assetsDir = resolve(distDir, "assets");
const srcAssetsDir = resolve(__dirname, "src", "assets");
const wasmPkgDir = resolve(__dirname, "..", "crates", "crypto", "pkg");

if (!existsSync(resolve(wasmPkgDir, "nulldrop_crypto.js"))) {
  throw new Error(
    "Missing crates/crypto/pkg/nulldrop_crypto.js — run: wasm-pack build crates/crypto --target web --features wasm"
  );
}

rmSync(distDir, { recursive: true, force: true });
mkdirSync(assetsDir, { recursive: true });

await build({
  entryPoints: [resolve(__dirname, "src", "main.ts")],
  outfile: resolve(assetsDir, "app.js"),
  bundle: true,
  format: "esm",
  target: "es2022",
  sourcemap: false,
  minify: true,
});

await build({
  entryPoints: [resolve(__dirname, "src", "pow-worker.ts")],
  outfile: resolve(assetsDir, "pow-worker.js"),
  bundle: true,
  format: "esm",
  target: "es2022",
  sourcemap: false,
  minify: true,
});

await build({
  entryPoints: [resolve(__dirname, "src", "kdf-worker.ts")],
  outfile: resolve(assetsDir, "kdf-worker.js"),
  bundle: true,
  format: "esm",
  target: "es2022",
  sourcemap: false,
  minify: true,
});

if (existsSync(srcAssetsDir)) {
  cpSync(srcAssetsDir, assetsDir, { recursive: true });
}

cpSync(resolve(__dirname, "src", "index.html"), resolve(distDir, "index.html"));
cpSync(
  resolve(__dirname, "src", "styles.css"),
  resolve(assetsDir, "styles.css")
);
cpSync(
  resolve(wasmPkgDir, "nulldrop_crypto_bg.wasm"),
  resolve(assetsDir, "nulldrop_crypto_bg.wasm")
);
