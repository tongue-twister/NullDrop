---
title: v2.2 — WebCrypto AES-GCM Hardware Acceleration
slug: v2-2-webcrypto-aes-gcm
status: done
baseline: v2.1.0 (3299816)
phase: Phase 19
---

# v2.2 — WebCrypto AES-GCM Hardware Acceleration

## Goal
Accelerate browser encryption and decryption by 10–30× using native hardware-accelerated `crypto.subtle` (`AES-GCM`) while keeping 100% of STREAM framing, HKDF, PURB padding, nonce construction, and v1/v2 metadata validation inside `crates/crypto` (WASM) — with automatic fallback to pure WASM in non-secure contexts (`http://` LAN) and byte-for-byte KAT parity (`v01`–`v08`).

## Non-Goals
- No wire-format changes (`version = 0x01` and `0x02` byte-identical).
- No relay or CLI changes (`crates/relay/**`, `crates/cli/**` untouched).
- No changes to `crates/crypto/src/format.rs`, `docs/THREAT_MODEL.md`, `docs/FORMAT.md §9`, `Cargo.lock`, or `web/package-lock.json`.
- No pure-TS reimplementation of HKDF, PURB, preamble parsing, or STREAM framing.
- No Argon2id changes (WebCrypto does not implement Argon2id; `#p1.` stays in the ephemeral WASM Worker).

## Locked Decisions
See [[02-ADRs/ADR-006-WebCrypto-AES-GCM-Acceleration|ADR-006: Hybrid WASM Framing + WebCrypto AES-GCM]].

## Exact Files to Touch

### Stage 1 — Spec-Fix (Docs Commit First)
- `harness/phase-19-webcrypto.md`: Phase 19 checklist & acceptance criteria (KAT parity `v01`–`v08`, cross-interop, fallback test, negative tests).
- `CHANGELOG.md`: Add `## [2.2.0]` entry.

### Stage 2 — Implementation
1. **`crates/crypto/src/metadata.rs` & `crates/crypto/src/incremental.rs`** (do NOT touch `format.rs`):
   - Expose `pub fn derive_stream_key_from_preamble(key: &[u8; 32], preamble: &[u8]) -> Result<Zeroizing<[u8; 32]>, FormatError>` (validates preamble v1/v2, derives 32-byte HKDF key with version-matched info `"nulldrop/v1/segment"` or `"nulldrop/v2/segment"`).
   - Add split-step helpers on `StreamSealer`:
     - `pub fn preamble(&self) -> [u8; HEADER_LEN]`
     - `pub fn prepare_next_chunk(&mut self, plaintext: &[u8]) -> Result<PreparedSealChunk, FormatError>` returning `{ index: u32, is_final: bool, nonce: [u8; 12], framed_plaintext: Vec<u8>, include_preamble: bool }`. Refactor `seal_next_chunk` to call `prepare_next_chunk` + `self.cipher.encrypt(...)` so both paths share 100% identical framing/padding/nonce logic!
   - Add split-step helpers on `StreamOpener`:
     - Add `poisoned: bool` field (initialized `false`). Any error in `open_chunk`, `prepare_open_chunk`, or `finish_open_chunk` sets `self.poisoned = true`; all methods reject immediately with `FormatError::ChunkAuth` once poisoned.
     - `pub fn preamble(&self) -> [u8; HEADER_LEN]`
     - `pub fn poison(&mut self)`
     - `pub fn prepare_open_chunk(&self, index: u32, frame_len: usize, is_final: bool) -> Result<[u8; 12], FormatError>` (read-only: validates `!poisoned`, `!done`, `index == expected_index`, `frame_len >= TAG_LEN && frame_len <= FRAME_MAX_LEN`, returns exact 12-byte nonce).
     - `pub fn finish_open_chunk(&mut self, index: u32, plaintext: &[u8], is_final: bool) -> Result<Vec<u8>, FormatError>` (validates `!poisoned`, `!done`, `index == expected_index`, parses v1/v2 length prefix & metadata, strips padding, updates `expected_index`/`done`, returns exact file bytes). Refactor `open_chunk` to call `prepare_open_chunk` -> `self.cipher.decrypt(...)` (poisoning on failure) -> `finish_open_chunk` so both paths share 100% identical state-machine logic!
   - Unit tests in `crates/crypto`: cross-check `prepare_next_chunk` + external `Aes256Gcm::encrypt` == `seal_next_chunk` byte-for-byte on `v01`–`v08`, and `prepare_open_chunk` + `finish_open_chunk` + `poison()` negative tests.

2. **`crates/crypto/src/wasm.rs`**:
   - Export `deriveStreamKey(key: &[u8], preamble: &[u8]) -> Result<Vec<u8>, JsValue>`.
   - Export `PreparedSealChunk` (`nonce()`, `framedPlaintext()`, `includePreamble()`, `isFinal()`, `index()`) and `preamble()` / `prepareNextChunk(plaintext)` on both `WasmStreamSealer` and `WasmStreamSealerV2`.
   - Export `preamble()`, `poison()`, `prepareOpenChunk(index, frameLen, isFinal)`, and `finishOpenChunk(index, plaintext, isFinal)` on `WasmStreamOpener`.

3. **`web/src/crypto.ts`** (new module) + **`web/src/main.ts`**:
   - Feature-detect `isWebCryptoAesGcmAvailable()` (`typeof globalThis.crypto?.subtle?.importKey === "function"`).
   - Implement `AsyncStreamSealer` and `AsyncStreamOpener` wrappers in `web/src/crypto.ts`:
     - When WebCrypto is available: call `deriveStreamKey(dek, sealer.preamble())`, import non-extractable `CryptoKey` (`{ name: "AES-GCM" }`, `extractable: false`, `["encrypt"]` or `["decrypt"]`), immediately `keyBytes.fill(0)`.
     - `sealBatch(slices)`: prepare chunks sequentially via `prepareNextChunk`, encrypt all chunks in the batch concurrently via `Promise.all(prepared.map(p => crypto.subtle.encrypt({ name: "AES-GCM", iv: p.nonce, additionalData: preamble, tagLength: 128 }, cryptoKey, p.framedPlaintext)))`, zeroize each `framedPlaintext` immediately after encrypt, prepend `preamble` on chunk 0 (`includePreamble === true`), return wire chunks in exact order.
     - `openBatch(frames)`: prepare nonces in order (`prepareOpenChunk` for each frame — note: since `prepareOpenChunk` checks `index == expected_index`, pass `expected_index` or add a batch-friendly `prepareOpenBatch(startIndex, frameLens, finalFlags)` / compute nonces in order while keeping strict monotonicity; simplest & cleanest: validate `frame_len` + `index` contiguity in WASM via `prepareOpenChunkAt(index, frameLen, isFinal)` or decrypt batch concurrently and feed `finishOpenChunk(index, pt, isFinal)` strictly in order `0..k-1`, calling `opener.poison()` and aborting immediately if ANY decrypt throws `OperationError`!).
     - Fallback: when `crypto.subtle` is unavailable (or `forceWasm` test option is set), transparently delegate to existing `sealer.sealNextChunk(...)` and `opener.openChunk(...)`.
   - Wire `web/src/main.ts` send & receive paths (single-file v1/v2 + multi-file v2 bundles) to use `AsyncStreamSealer` / `AsyncStreamOpener`.

4. **Tests (`web/tests/unit/web.test.mjs`, `web/tests/e2e/nulldrop.spec.ts`)**:
   - **KAT parity (`v01`–`v08`):** Load `tests/vectors/v01`–`v08` in Node 22 unit tests and assert WebCrypto `AsyncStreamOpener` decrypts all 8 KAT streams to exact expected plaintext + metadata, and WebCrypto-encrypted streams open cleanly in WASM `StreamOpener` (and vice-versa).
   - **Negative tests:** Tampered ciphertext/tag -> `ChunkAuth` + opener poisoned (subsequent chunk rejected); reordered chunk -> rejected; truncated stream (missing `final_flag`) -> rejected; duplicated chunk -> rejected.
   - **Fallback test:** With `forceWasm: true` (simulating plain HTTP LAN without `crypto.subtle`), round-trip v1, v2, and v2 bundle succeed identically.
   - **Playwright e2e:** Existing 24 e2e tests pass green over the accelerated WebCrypto path.

## Security Invariants Check
- **Rule 1 & 7:** Raw `streamKey` zeroized right after `importKey(..., extractable = false)`; `framedPlaintext` zeroized after `encrypt`; zero browser storage; zero `console.*`.
- **Rule 4:** Nonces, AAD, `final_flag`, monotonicity, and padding stay 100% inside Rust/WASM. Opener poisons on first error.
- **Protected boundaries untouched:** `crates/crypto/src/format.rs`, `crates/relay/**`, `crates/license/**`, `docs/THREAT_MODEL.md`, `docs/FORMAT.md §9`, `Cargo.lock`, `web/package-lock.json`.

## Verification ("Done Means")
- `cargo fmt --check`
- `cargo clippy --workspace -- -D warnings`
- `cargo test --workspace`
- `cargo test -p nulldrop-crypto --features wasm`
- `cargo audit --deny warnings`
- `wasm-pack build crates/crypto --target web --features wasm`
- `cd web; npm run typecheck; npm run build; npm run test; npm run test:e2e`
- Fresh-session security review against `harness/review-security.md` -> `SHIP`
