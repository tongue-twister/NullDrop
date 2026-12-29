---
title: v2.3 — Pipelined CLI Batching & Dockerfile Toolchain Sync
slug: v2-3-cli-pipelining
status: done
baseline: v2.2.0 (1872af2)
phase: Phase 20
---

# v2.3 — Pipelined CLI Batching (`std::thread` Only) & `Dockerfile` Toolchain Sync

## Goal
Overlap CLI disk/AEAD work with HTTP batch I/O using a bounded 1-deep `std::thread::scope` + `mpsc::sync_channel(1)` pipeline for both batched uploads and batched downloads — with zero new crates, zero relay/crypto/web changes, and full preservation of Rules 1, 8, 9, and resume/cleanup invariants. Align `Dockerfile` Rust base image with CI's pinned `1.100.1`.

## Non-Goals
- No changes to `crates/crypto/**`, `crates/relay/**`, `crates/license/**`, `web/**`, `docs/THREAT_MODEL.md`, `docs/FORMAT.md`, `Cargo.lock`, or `web/package-lock.json`.
- No new dependencies (`std::thread`, `std::sync::mpsc`, `std::sync::atomic` only).
- No concurrent multi-connection HTTP `PUT` batches (relay requires contiguous chunk indices).

## Locked Decisions
See [[02-ADRs/ADR-007-Pipelined-CLI-Batching|ADR-007: Bounded 1-Deep Pipelined CLI Batching]].

## Exact Files to Touch

### Stage 1 — Docs & Harness
- `harness/phase-20-cli-pipelining.md`: Phase 20 acceptance checklist (upload/download pipelining, resume, Ctrl-C, fault-injected TCP proxy errors, tampered stream cleanup, `--no-resume`, bundles).
- `CHANGELOG.md`: Add `## [2.3.0]` entry (do NOT bump `Cargo.toml` / `web/package.json` yet).

### Stage 2 — Implementation
1. **`crates/cli/src/commands.rs`** (batched upload & download loops):
   - **Small-transfer / single-chunk bypass:** Keep existing synchronous loop when `batch_size <= 1` or when `<= 1` batch remains.
   - **Pipelined batched upload (`upload_stream_chunks`):**
     - If `first_resumed_chunk == true`, run the first resumed batch synchronously (exact existing `409 OutOfOrder { expected_index }` seek logic).
     - When `>= 2` batches remain and `!first_resumed_chunk`, run inside `std::thread::scope` with `sync_channel::<Result<SealedBatch, CliError>>(1)` and a local `AtomicBool` `stop_flag`:
       - **Producer thread:** Reads & seals next batch (`Zeroizing` slice buffer -> `batch_body`) until `sealer.is_done()` or `stop_flag` / `interrupted` is set, sending each `SealedBatch { start_idx, count, is_final, body, wire_bytes, next_chunk_index }` over `tx`. On local read/seal error, sends `Err(e)` and exits.
       - **Main/Sender thread:** Receives `SealedBatch` from `rx`, uploads via `p.client.batch_put_chunks(...)`, updates progress and checkpoints `UploadState` only after relay ACK (`st.next_chunk_index = batch.next_chunk_index`). On any `Err(err)` (from `rx` or `batch_put_chunks`) or `interrupted`, sets `stop_flag = true`, drops `rx` (unblocking producer if blocked on `tx.send`), unlinks `UploadState` (DEK) if unrecoverable (Rule 1) or flushes checkpoint if resumable, finishes progress, and returns `Err`.
       - *Note:* If producer owns `&mut StreamSealer` and `&mut UploadSource`, pass them into the scoped producer thread cleanly (only producer mutates `sealer`/`source`; main thread only reads `batch.next_chunk_index` from the channel!).
   - **Pipelined batched download (`run_receive`):**
     - When `batch_size > 1` and remaining chunks `> batch_size`, run inside `std::thread::scope` with `sync_channel::<Result<FetchedBatch, CliError>>(1)` and a combined `fetch_cancel: AtomicBool` (polled alongside `interrupted` — or pass a combined interrupt flag / check `fetch_cancel || interrupted` before each `batch_get_chunks` AND wire `fetch_cancel` into `batch_get_chunks` so an in-flight HTTP read/retry aborts promptly when main errors!):
       - **Fetcher thread:** Loops `start_idx` from `dl_state.next_chunk_index` stepping by `batch_size` until `chunk_count`, calling `client.batch_get_chunks(...)` and sending `FetchedBatch { start_idx, count, resp }` over `tx`. Stops immediately if `fetch_cancel` or `interrupted` is set or `tx.send` fails (receiver dropped).
       - **Main thread:** Receives `FetchedBatch`, decrypts chunks in exact order `0..count`, initializes `sink` on `idx == 0`, hashes & writes to `0600` `.part` files, updates `dl_state` and checkpoints. On ANY error (`FormatError`, `Interrupted`, `404`/`410`, `--no-resume` network error, sink error), sets `fetch_cancel = true`, drops `rx` so Fetcher exits cleanly, runs `sink.cleanup(...)` when required (Rule 8), finishes progress, and returns `Err`.
   - *Important:* Verify `batch_get_chunks` / `batch_put_chunks` interrupt checking respects `fetch_cancel` (or pass `&fetch_cancel` synchronized with `interrupted` — e.g., a small helper or `Arc<AtomicBool>`).
2. **`Dockerfile` & `docs/INSTALL.md`:**
   - Update `Dockerfile:4` (`FROM rust:1.89.0-bookworm AS wasm-build` -> `FROM rust:1.100.1-bookworm AS wasm-build`, verifying the tag exists on Docker Hub; fall back to `rust:1.100-bookworm` if needed).
   - Update `docs/INSTALL.md:213` to match.
3. **Tests (`crates/cli/tests/batch_transfer.rs` and/or `crates/cli/tests/bundles.rs`):**
   - Multi-batch upload + download round-trip (e.g., `>= 4` batches, both single-file v2 and multi-file bundle) with exact SHA-256 verification.
   - Interrupted mid-pipeline upload & download via fault-injecting TCP proxy (`std::net` only) -> clean resume -> exact SHA-256 match.
   - Mid-pipeline `--no-resume` failure -> zero `.part` files and zero dangling bundle dir left on disk (Rule 8).
   - Mid-pipeline tampered chunk -> `FormatError` + fetcher cleanly stops + zero `.part` files left on disk.
   - Mid-pipeline local source truncation on upload -> `UploadState` (DEK) unlinked (Rule 1).

## Security Invariants Check
- **Rule 1:** `UploadState` (DEK) unlinked on any unrecoverable producer or sender error; `Zeroizing` buffers used for plaintext slices.
- **Rule 8:** `DownloadState` never holds DEK/password; all `.part` files `0600` and unlinked on `FormatError`, `404`/`410`, or `--no-resume` failure.
- **Rule 9:** Tor `socks5h://` fail-closed behavior unchanged (`RelayHttpClient` untouched).
- **Protected boundaries untouched:** `crates/crypto/src/format.rs`, `crates/relay/**`, `crates/license/**`, `docs/THREAT_MODEL.md`, `docs/FORMAT.md`, `Cargo.lock`, `web/package-lock.json`.

## Verification ("Done Means")
- `cargo fmt --check`
- `cargo clippy --workspace -- -D warnings`
- `cargo test --workspace` (including all new pipelining & fault-injection tests)
- `cargo audit --deny warnings`
- `git diff --name-only` confirms zero protected boundary files were touched.
- Fresh-session security review against `harness/review-security.md` -> `SHIP`.
