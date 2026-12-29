# Phase 20 — Pipelined CLI Batching (`std::thread` Only) & Dockerfile Toolchain Sync (v2.3.0)

## Goal
Overlap CLI disk/AEAD work with HTTP batch I/O using a bounded 1-deep
`std::thread::scope` + `std::sync::mpsc::sync_channel(1)` pipeline for both
batched uploads and batched downloads — with zero new crates, zero relay /
crypto / web changes, and full preservation of Rules 1, 8, 9, and resume /
cleanup invariants. Align `Dockerfile` and `docs/INSTALL.md` with CI's pinned
Rust `1.100.1`.

## Normative constraints
- Zero changes to `crates/crypto/**`, `crates/relay/**`, `crates/license/**`,
  `web/**`, `docs/THREAT_MODEL.md`, `docs/FORMAT.md`, `Cargo.lock`, or
  `web/package-lock.json`.
- Zero new crates (`std::thread`, `std::sync::mpsc`, `std::sync::atomic` only).
- Strictly sequential HTTP `PUT` / `GET` batches (only one thread uses
  `RelayHttpClient`; contiguous relay chunk-index invariant preserved).
- Small transfers (`batch_size <= 1` or `<= 1` batch remaining) bypass
  threading completely.
- First resumed upload batch (`first_resumed_chunk == true`) runs synchronously
  to preserve `409 OutOfOrder { expected_index }` seek recovery cleanly.
- **Rule 1:** Producer seals into `Zeroizing` slice buffers; `UploadState`
  (transient DEK) is unlinked on any unrecoverable producer or sender error.
- **Rule 8:** `DownloadState` never stores DEK/password; all `.part` files are
  `0600` and unlinked immediately (plus newly created bundle dir) on any
  `FormatError`, `404`/`410`, or `--no-resume` failure; fetcher thread aborts
  promptly and joins cleanly via `std::thread::scope`.
- **Rule 9:** Tor `socks5h://` fail-closed behavior unchanged.

## Deliverables
1. **Docs & Harness:**
   - `harness/phase-20-cli-pipelining.md`
   - `CHANGELOG.md` (`## [2.3.0]` entry)
2. **CLI Pipelining (`crates/cli/src/commands.rs`):**
   - Bounded 1-deep `SealedBatch` producer -> sender pipeline in
     `upload_stream_chunks`.
   - Bounded 1-deep `FetchedBatch` fetcher -> decrypt/write pipeline in
     `run_receive`, with combined cancellation (`fetch_cancel` + `interrupted`).
3. **Toolchain Sync:**
   - `Dockerfile`: `FROM rust:1.100.1-bookworm AS wasm-build`.
   - `docs/INSTALL.md`: update CI image reference to `rust:1.100.1-bookworm`.
4. **Tests (`crates/cli/tests/batch_transfer.rs` / `crates/cli/tests/bundles.rs`):**
   - Multi-batch (`>= 4` batches) pipelined upload + download round-trip
     (single-file v2 AND multi-file bundle) with exact SHA-256 match.
   - Mid-pipeline fault-injected TCP proxy (`std::net` only) failure -> clean
     resume -> exact SHA-256 match.
   - Mid-pipeline `--no-resume` failure -> zero `.part` files and zero dangling
     bundle dir left on disk (Rule 8).
   - Mid-pipeline tampered chunk -> `FormatError`, fetcher exits cleanly, zero
     `.part` files left on disk.
   - Mid-pipeline local source truncation on upload -> `UploadState` (DEK)
     unlinked (Rule 1).

## Out of scope
- Multi-connection concurrent HTTP `PUT` batches.
- Async runtime (`tokio`) in CLI client transfer paths.
- Wire format, relay, crypto, or web client changes.

## Done means
- `cargo fmt --check`
- `cargo clippy --workspace -- -D warnings`
- `cargo test --workspace` (including all new pipelining & fault-injection tests)
- `cargo audit --deny warnings`
- `git diff --name-only` confirms zero protected boundary files were touched.
- Fresh-session security review against `harness/review-security.md` -> `SHIP`.
