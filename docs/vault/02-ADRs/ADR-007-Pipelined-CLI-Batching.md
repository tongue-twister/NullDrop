---
title: ADR-007 — Bounded 1-Deep Pipelined CLI Batching (std::thread Only)
status: accepted
date: 2026-12-29
baseline: v2.2.0 (1872af2)
tags:
  - adr
  - cli
  - batching
  - performance
---

# ADR-007: Bounded 1-Deep Pipelined CLI Batching (`std::thread` Only)

## Context
In `v1.6.0`–`v2.2.0`, the CLI's batched upload (`crates/cli/src/commands.rs:1330-1400`) and batched download (`crates/cli/src/commands.rs:3090-3160`) loops execute strictly stop-and-wait: CPU/disk (read + AES-GCM seal, or decrypt + SHA-256 + write) sits idle during HTTP I/O, and HTTP I/O sits idle during CPU/disk work.

## Decisions

### 1. Bounded 1-Deep `std::thread::scope` + `mpsc::sync_channel(1)` Pipeline
- **Choice:** Overlap **1 batch** of CPU/disk with **1 batch** of HTTP I/O using Rust stdlib `std::thread::scope`, `std::sync::mpsc::sync_channel(1)`, and a shared `AtomicBool` stop flag (combined with `interrupted`). Only one thread ever accesses `RelayHttpClient`, so HTTP `PUT`/`GET` requests remain strictly sequential and contiguous.
- **Why:** Eliminates idle CPU/network stalls on multi-GB and high-RTT/Tor transfers while capping extra RAM to ~4.2 MiB (1 batch in flight + 1 batch in preparation), adding zero crates (`docs/FORMAT.md §9.4`, `Cargo.lock` untouched), and guaranteeing scoped thread join before return.
- **Rejected:** Multi-connection concurrent HTTP `PUT` batches (breaks relay's contiguous chunk-index invariant); adding `tokio`, `rayon`, or `crossbeam` to CLI client paths (violates `docs/FORMAT.md §9.4`).

### 2. Synchronous First Resumed Batch & Small-File Bypass
- **Choice:** Bypass threading entirely when `batch_size <= 1` or when `<= 1` batch remains. On upload resume (`first_resumed_chunk == true`), execute the first resumed batch synchronously so `409 OutOfOrder { expected_index }` seek recovery stays simple and zero-waste; enter the pipeline for all remaining batches.
- **Why:** Zero thread-spawn overhead on small files/single-chunk fallback relays and zero race complexity on `sealer`/`source` resume seeks.
- **Rejected:** Always spawning threads or pipelining batch 0 during resume.

### 3. Deterministic Fail-Closed Error & Cleanup Semantics (Rules 1 & 8)
- **Choice:**
  - **Upload:** Producer reads/seals into `Zeroizing` buffers; sender uploads and checkpoints `UploadState` only after relay ACK. On any error (local read/seal OR unrecoverable relay error), set `stop_flag`, drop receiver so producer exits immediately, join scoped thread, and unlink `UploadState` (DEK) if unrecoverable (Rule 1).
  - **Download:** Fetcher runs `batch_get_chunks`; main thread decrypts, hashes, writes `0600` `.part` files, and checkpoints `DownloadState`. On any `FormatError`, `Interrupted`, `404`/`410`, or `--no-resume` error, main sets `stop_flag`, drops receiver so fetcher aborts immediately, joins scoped thread, and runs `sink.cleanup(...)` (Rule 8).
- **Why:** Preserves all existing Rule 1, Rule 8, and Tor fail-closed guarantees under interruption, fault injection, and tampered streams.

### 4. `Dockerfile` Rust Toolchain Alignment
- **Choice:** Bump `Dockerfile:4` from `rust:1.89.0-bookworm` to `rust:1.100.1-bookworm` (or `rust:1.100-bookworm` if patch tag unavailable on Docker Hub) and update `docs/INSTALL.md:213` to match CI's pinned `1.100.1`.
- **Why:** Eliminates toolchain drift between Docker and GitHub Actions CI.

## Links
- Spec: [[03-Specs/v2-3-cli-pipelining|v2.3 Pipelined CLI Batching Spec]]
- [[01-Architecture/System-Overview|System Overview]]
- [[02-ADRs/ADR-002-Blind-Relay-and-Batching|ADR-002: Blind Relay & Batching]]
