# Phase 19 — Hybrid WebCrypto AES-GCM Hardware Acceleration (v2.2.0)

## Goal
Accelerate browser chunk encryption and decryption by 10–30× using native
hardware-accelerated `crypto.subtle` (`AES-256-GCM`) while keeping 100% of
STREAM framing, 40-byte preamble validation, HKDF-SHA256 derivation, PURB
padding, nonce construction, chunk monotonicity, `final_flag` checks, and
v1/v2 metadata parsing inside `crates/crypto` (WASM) — with automatic fallback
to pure WASM in non-secure contexts (`http://` LAN) and byte-for-byte KAT
parity across `v01`–`v08`.

## Normative constraints
- Zero changes to `crates/crypto/src/format.rs`, `crates/relay/**`,
  `crates/cli/**`, `crates/license/**`, `docs/THREAT_MODEL.md`,
  `docs/FORMAT.md §9`, `Cargo.lock`, or `web/package-lock.json`.
- Zero new Rust crates or npm dependencies.
- Zero reimplementation of HKDF, PURB padding, preamble parsing, or nonce
  construction in TypeScript.
- Raw `streamKey` bytes imported as non-extractable `CryptoKey`
  (`extractable: false`) and immediately zeroized (`keyBytes.fill(0)`);
  `framedPlaintext` zeroized immediately after `crypto.subtle.encrypt`.
- Fail-closed opener poisoning: `StreamOpener` enters a permanent poisoned
  state on any error (`open_chunk`, `prepare_open_chunk`, `finish_open_chunk`,
  or explicit `poison()` on WebCrypto `OperationError`), rejecting all future
  calls with `FormatError::ChunkAuth`.
- Zero browser storage (`localStorage`, `sessionStorage`, `indexedDB`,
  `document.cookie`) and zero `console.*` in `web/src/**` (Rule 7).

## Deliverables
1. **Docs & Harness:**
   - `harness/phase-19-webcrypto.md`
   - `CHANGELOG.md` (`## [2.2.0]` entry)
2. **Rust/WASM Split-Step Primitives (`crates/crypto`):**
   - `crates/crypto/src/metadata.rs`: `derive_stream_key_from_preamble`.
   - `crates/crypto/src/incremental.rs`: `PreparedSealChunk`,
     `StreamSealer::{preamble, prepare_next_chunk}` (shared with
     `seal_next_chunk`), `StreamOpener::{poisoned, preamble, poison,
     prepare_open_chunk, prepare_open_batch_nonces, finish_open_chunk}` (shared
     with `open_chunk`), plus Rust unit tests for `v01`–`v08` split-step parity
     and poisoning.
   - `crates/crypto/src/wasm.rs`: `deriveStreamKey`, `PreparedSealChunk`,
     `preamble()` / `prepareNextChunk()` on `StreamSealer` & `StreamSealerV2`,
     `preamble()` / `poison()` / `prepareOpenChunk()` / `prepareOpenBatch()` /
     `finishOpenChunk()` on `StreamOpener`.
3. **WebCrypto Engine & Web Wiring:**
   - `web/src/crypto.ts`: `isWebCryptoAesGcmAvailable()`, `AsyncStreamSealer`,
     `AsyncStreamOpener` with up to 64-chunk `Promise.all` batch concurrency,
     non-extractable `CryptoKey`, immediate buffer zeroization, fail-closed
     poisoning, and automatic WASM fallback (`forceWasm` option for testing).
   - `web/src/main.ts`: wired single-file v1/v2 and v2 multi-file bundle send
     and receive paths to `AsyncStreamSealer` / `AsyncStreamOpener`.
4. **Tests:**
   - Node 22 unit tests (`web/tests/unit/web.test.mjs`):
     - All 8 KAT vectors (`tests/vectors/v01`–`v08`) verified byte-for-byte
       through WebCrypto `AsyncStreamOpener`.
     - Cross-interop: WebCrypto seal -> WASM open and WASM seal -> WebCrypto
       open (v1, v2, v2 bundle).
     - Negative tests: tampered ciphertext/tag -> `ChunkAuth` + poisoned opener
       rejects subsequent chunks; reordered, duplicated, and truncated streams
       rejected.
     - Fallback test: `forceWasm: true` succeeds identically on v1, v2, and v2
       bundle.
   - Playwright e2e suite (`web/tests/e2e/nulldrop.spec.ts`): all tests pass
     green over the WebCrypto-accelerated path.

## Out of scope
- Pure-TS crypto rewrite.
- Moving Argon2id out of the ephemeral WASM Worker (WebCrypto has no Argon2id).
- Wire format version changes or relay/CLI changes.

## Done means
- `cargo fmt --check`
- `cargo clippy --workspace -- -D warnings`
- `cargo test --workspace`
- `cargo test -p nulldrop-crypto --features wasm`
- `cargo audit --deny warnings`
- `wasm-pack build crates/crypto --target web --features wasm`
- `cd web; npm run typecheck; npm run build; npm run test; npm run test:e2e`
- `git diff --name-only` confirms zero protected boundary files were touched.
- Fresh-session security review against `harness/review-security.md` -> `SHIP`.
