---
title: ADR-001 — Wire Format v1 & v2, Crypto Crate Structure
status: accepted
tags:
  - adr
  - crypto
  - wire-format
---

# ADR-001: Wire Format v1 & v2 and Crypto Crate Structure

## Context
NullDrop needs a streaming authenticated encryption format that works identically in native Rust (CLI) and WebAssembly (browser), prevents truncation/reordering/duplication/extension, hides exact file sizes, and protects metadata (filename/MIME) without giving the relay any visibility.

## Decisions

### 1. STREAM Construction & 40-Byte Preamble (`v1.0.0`)
- **Choice:** AES-256-GCM, 64 KiB plaintext chunks, 96-bit nonce `nonce_prefix(7) || uint32_be(index) || final_flag(1)`, 128-bit tag. 40-byte preamble (`NDRP`, version, chunk_size, 20B random salt, reserved, 7B `nonce_prefix`, reserved2) is AAD to every chunk. `StreamKey = HKDF-SHA256(DEK, salt, info)`.
- **Why:** Placing `nonce_prefix` in the fixed preamble lets `open_stream` derive the key and validate the nonce space before reading chunks; `final_flag` prevents silent truncation/extension; rejecting non-zero reserved fields prevents silent downgrade.
- **Rejected:** 32-byte header with per-chunk nonce prefix; pure counter nonce without `final_flag`; ignoring unknown reserved bytes.

### 2. PURB Length Buckets & Last-Chunk Padding (`v1.0.0`)
- **Choice:** Sender pads ciphertext up to the next PURB bucket `{ m * 2^e | e in 0..48, 1 <= m <= 255 }` (~12% worst-case overhead, `O(log log M)` length leakage). Padding lives inside the last chunk's plaintext (never extra padding chunks).
- **Why:** Constant-block padding leaks exact size modulo block size; extra padding chunks complicate CLI resume and allow padding-chunk tampering. Keeping the bucket rule sender-side lets it evolve without breaking wire compatibility.
- **Rejected:** Constant-block padding; separate trailing padding chunks.

### 3. Single `crates/crypto` Crate with Incremental + WASM Adapter (`v1.0.0`–`v2.0.0`)
- **Choice:** One pure-Rust crate (`crates/crypto`, no I/O) providing `seal_stream`/`open_stream`, incremental `StreamSealer`/`StreamSealerV2`/`StreamOpener`, `password.rs`, `metadata.rs`, and `wasm.rs` (`wasm-bindgen`). `crates/crypto/src/format.rs` is a protected boundary.
- **Why:** Single audited crypto implementation across CLI and Web; byte-identical cross-checks against KAT vectors `v01`–`v08`.
- **Rejected:** Reimplementing AEAD in TypeScript/WebCrypto (deferred to optional `v2.2` hardware-accel exploration); separate `crypto-wasm` crate.

### 4. Wire Format v2 Encrypted Metadata (`v2.0.0`, `5e42085`)
- **Choice:** Version `0x02`, HKDF info `"nulldrop/v2/segment"` (domain separation), plaintext framing `uint64_be(original_len) || uint32_be(metadata_len) || metadata_json (<= 4096 B, fits chunk 0) || file_bytes || padding`. Omit `&n=` from URL fragment; `--wire-format <v1|v2>` defaults to `v2`. Receivers auto-detect v1/v2 indefinitely.
- **Why:** Closes the `&n=` URL-fragment filename leak (including on `#p1.` password-protected links). Keeping `crates/crypto` free of JSON parsing enforces strict separation: crypto validates `<= 4096 B` and UTF-8, while CLI/Web parse JSON and run `sanitize_filename`.
- **Rejected:** Parsing JSON inside `crates/crypto`; dropping v1 backward compatibility.

### 5. Post-Quantum Crypto Deferred (`Phase 05+`)
- **Choice:** Defer PQ asymmetric crypto. NullDrop's symmetric AES-256-GCM DEK already provides ~128-bit post-quantum security against Grover's algorithm.
- **Rejected:** Carrying over NullTrace's PQXDH/Double Ratchet design (wrong primitive for one-time symmetric file drops).

## Links
- Normative spec: `docs/FORMAT.md`
- [[01-Architecture/System-Overview|System Overview]]
- [[04-Gotchas/Engineering-Gotchas|Engineering Gotchas]]
