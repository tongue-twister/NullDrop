// Ephemeral same-origin Web Worker for Argon2id DEK wrapping/unwrapping.
// Spawned per operation and terminated immediately after so the 64 MiB WASM
// linear memory allocation is reclaimed. Never logs or accesses storage.

import initWasm, {
  unwrap_dek_with_password_wasm,
  wrap_dek_with_password_wasm,
} from "../../crates/crypto/pkg/nulldrop_crypto.js";

type KdfRequest =
  | { op: "wrap"; password: string; dek: Uint8Array }
  | { op: "unwrap"; password: string; salt: Uint8Array; wrapped: Uint8Array };

self.addEventListener("message", async (event: MessageEvent<KdfRequest>) => {
  try {
    await initWasm({
      module_or_path: "/assets/nulldrop_crypto_bg.wasm",
    });
    const req = event.data;
    if (req.op === "wrap") {
      const result = wrap_dek_with_password_wasm(req.password, req.dek);
      const salt = result.salt;
      const wrapped = result.wrapped;
      result.free();
      self.postMessage({ ok: true, salt, wrapped });
    } else if (req.op === "unwrap") {
      const dek = unwrap_dek_with_password_wasm(
        req.password,
        req.salt,
        req.wrapped
      );
      self.postMessage({ ok: true, dek });
    } else {
      self.postMessage({ ok: false, error: "unknown op" });
    }
  } catch (err) {
    self.postMessage({
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
});
