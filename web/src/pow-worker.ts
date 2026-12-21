// Same-origin Web Worker for solving NullDrop PoW challenges.
// Never uses blob: URLs; never logs or accesses storage.

import { solvePow } from "./sha256";

interface PowRequest {
  nonce: string;
  difficulty: number;
}

self.addEventListener("message", (event: MessageEvent<PowRequest>) => {
  try {
    const { nonce, difficulty } = event.data;
    const counter = solvePow(nonce, difficulty);
    self.postMessage({ ok: true, counter });
  } catch (err) {
    self.postMessage({
      ok: false,
      error: err instanceof Error ? err.message : "PoW failed",
    });
  }
});
