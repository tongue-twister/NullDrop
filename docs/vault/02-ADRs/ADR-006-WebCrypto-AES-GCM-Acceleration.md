---
title: ADR-006 — Hybrid WASM Framing + WebCrypto AES-256-GCM Acceleration
status: accepted
date: 2026-12-29
baseline: v2.1.0 (3299816)
tags:
  - adr
  - crypto
  - webcrypto
  - wasm
  - performance
---

# ADR-006: Hybrid WASM Framing + WebCrypto AES-256-GCM Acceleration

## Context
In `v1.0.0`–`v2.1.0`, the browser client executes every 64 KiB chunk's AES-256-GCM inside pure-Rust software WASM (`aes-gcm` compiled for `wasm32-unknown-unknown`, which lacks AES-NI / ARMv8 Crypto extensions). This caps browser throughput at ~25–50 MB/s on desktop (~10–15 MB/s on mobile) and blocks the main UI thread per chunk.

## Decisions

### 1. Hybrid Architecture: WASM Owns Framing, WebCrypto Owns AES-256-GCM
- **Choice:** Keep 100% of protocol framing, 40-byte preamble generation/validation, HKDF-SHA256 derivation, PURB padding, nonce construction (`nonce_prefix(7) || uint32_be(index) || final_flag(1)`), chunk monotonicity, `final_flag` checks, and v1/v2 metadata/length-prefix parsing inside `crates/crypto` (WASM). Delegate **only** the raw per-chunk `AES-256-GCM(streamKey, nonce12, aad40, bytes)` primitive to native `crypto.subtle`.
- **Why:** Single audited source of truth for all STREAM security invariants; zero duplication of 600+ lines of framing/padding code in TypeScript; `crates/crypto/src/format.rs` remains untouched; hardware AES-NI / ARMv8 CE runs off the main thread at 10–30× WASM speed.
- **Rejected:** Reimplementing STREAM, HKDF, PURB, and v1/v2 framing in pure TypeScript.

### 2. Stateless `deriveStreamKey` + Non-Extractable `CryptoKey`
- **Choice:** Export a minimal `deriveStreamKey(dek, preamble)` WASM helper (validates the 40-byte preamble, derives `StreamKey = HKDF-SHA256(DEK, salt, version_info)`, returns 32 bytes). `web/src/crypto.ts` immediately imports it into `crypto.subtle.importKey("raw", ..., { name: "AES-GCM" }, false, ["encrypt"|"decrypt"])` (**non-extractable**) and immediately calls `keyBytes.fill(0)`. Neither `StreamSealer` nor `StreamOpener` holds raw key bytes in struct memory.
- **Why:** Minimizes raw key lifetime in both WASM and JS heaps (Rules 1 & 7).
- **Rejected:** Storing raw `stream_key` bytes inside JS objects or long-lived WASM structs.

### 3. Fail-Closed Opener Poisoning & Automatic WASM Fallback
- **Choice:** `StreamOpener::prepare_open_chunk` validates monotonicity, `final_flag`, and frame length bounds without mutating state. Only after `crypto.subtle.decrypt` authenticates the tag does `finish_open_chunk` validate length/metadata/padding and advance `expected_index`/`done`. If `crypto.subtle.decrypt` throws `OperationError`, JS immediately calls `opener.poison()` (all future calls fail with `ChunkAuth`) and surfaces the exact same generic error. When `crypto.subtle` is unavailable (e.g., plain `http://192.168.x.x` LAN self-hosting), `web/src/crypto.ts` transparently falls back to existing WASM `sealNextChunk`/`openChunk`.
- **Why:** Preserves strict fail-closed Rule 4 authentication guarantees while keeping non-HTTPS LAN self-hosting working with zero configuration.
- **Rejected:** Requiring HTTPS-only (breaks LAN self-hosting) or mutating opener state before tag verification.

### 4. Bounded Batch Parallelism (`Promise.all`)
- **Choice:** On upload and download batches (up to 64 chunks = 4 MiB, matching NullDrop's HTTP batch size), prepare chunks in order via WASM, run `crypto.subtle.encrypt` / `crypto.subtle.decrypt` concurrently via `Promise.all`, zeroize framed plaintext buffers immediately after encrypt, and feed decrypted chunks to `finishOpenChunk` strictly in index order `0..N-1`.
- **Why:** Amortizes JS↔C++ microtask overhead per 64 KiB chunk and saturates hardware AES-NI without exceeding existing 4 MiB batch memory bounds.
- **Rejected:** Strictly serial `await` per 64 KiB chunk.

## Links
- Spec: [[03-Specs/v2-2-webcrypto-aes-gcm|v2.2 WebCrypto AES-GCM Spec]]
- [[01-Architecture/System-Overview|System Overview]]
- [[02-ADRs/ADR-001-Wire-Format-v1-and-v2|ADR-001: Wire Format v1 & v2]]
