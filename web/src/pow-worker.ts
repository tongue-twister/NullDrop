// Same-origin Web Worker for solving NullDrop PoW challenges.
// Never uses blob: URLs; never logs or accesses storage.

import { isValidPowDifficulty, MAX_POW_DIFFICULTY, solvePow } from "./sha256";

interface PowRequest {
  nonce: string;
  difficulty: number;
}

self.addEventListener("message", (event: MessageEvent<PowRequest>) => {
  try {
    const { nonce, difficulty } = event.data;
    if (!isValidPowDifficulty(difficulty)) {
      throw new Error(
        `invalid PoW difficulty (must be integer 0..=${MAX_POW_DIFFICULTY})`
      );
    }
    const counter = solvePow(nonce, difficulty);
    self.postMessage({ ok: true, counter });
  } catch (err) {
    self.postMessage({
      ok: false,
      error: err instanceof Error ? err.message : "PoW failed",
    });
  }
});
