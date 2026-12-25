# Phase 08 — Batched chunk transfer (v1.6.5)

## Task: Add batched chunk PUT/GET endpoints and client batching to remove the per-RTT throughput bottleneck

### Read first
- `AGENTS.md`
- `docs/FORMAT.md` (§1, §5, §9)
- `docs/API.md` (§2.3, §3.2, §3.4, §3.7, §4.1)
- `docs/HOSTED.md`
- `docs/THREAT_MODEL.md`

### Instruction

#### A. Relay batch endpoints and capability advertisement
- Add `NULLDROP_MAX_BATCH_CHUNKS` (`u32`, default `64`, validated `1..=256`) to `RelayConfig` and `--max-batch-chunks N` to `nulldrop start` and `nulldrop relay serve` (forwarded to background child).
- Advertise `max_batch_chunks: u32` in both `POST /v1/drops` and `POST /v1/drops/:id/claim` responses.
- Add `PUT /v1/drops/:id/chunks?start=N&count=M[&final=true]` accepting `[u32_be(len)][bytes] × M` (`len_i` in `1..=65592`, body length == `sum(4 + len_i)`), enforcing contiguity (`start == current_chunk_count`), size/chunk/disk caps atomically in one SQLite `Immediate` transaction, and returning `X-Drop-Expires-At` when `final=true`.
- Add `GET /v1/drops/:id/chunks?start=N&count=M` returning `[u32_be(len)][bytes] × actual_count` (`actual_count = min(count, chunk_count - start)`), renewing sliding grace, and emitting `X-Drop-Expires-At`.
- Emit `X-Drop-Expires-At` on `409 DROP_FINALIZED` responses (both single-chunk and batch `PUT`) so clients can recover from a lost ack on the final batch.
- Exclude batch endpoints from IP rate limits (same as single-chunk `PUT`/`GET`).

#### B. CLI batch upload, download, Tor cap, and lost-ack recovery
- Add `--batch-size N` and `--no-batch` flags to `nulldrop send` and `nulldrop receive`.
- Effective batch size: `1` if `--no-batch` or relay `max_batch_chunks <= 1`; else `min(N, max_batch_chunks)` if `--batch-size N` is given; else `min(max_batch_chunks, 8)` in Tor mode; else `max_batch_chunks`.
- Implement `batch_put_chunks` and `batch_get_chunks` in `crates/cli/src/http.rs`, raising the response reader `.take(...)` cap to `count * (4 + 65592) + 4 + 1`.
- Persist `#[serde(default)] max_batch_chunks: Option<u32>` in `UploadState` and `DownloadState` for resumed transfers (v1.6.0 state files default to `None` -> single-chunk).
- Lost-ack recovery: treat `409 CHUNK_OUT_OF_ORDER` with `expected_index == start + count` as success; treat `409 DROP_FINALIZED` on a `final=true` batch as success (capturing `X-Drop-Expires-At` if present).

#### C. Web client batch upload, download, and lost-ack recovery
- Read `max_batch_chunks` from `POST /v1/drops` (send) and `POST /v1/drops/:id/claim` (receive); fall back to single-chunk when absent or `<= 1`.
- Implement `batchPutChunks` and `batchGetChunks` in `web/src/api.ts` with typed `CHUNK_OUT_OF_ORDER` (`expectedIndex`) and `DROP_FINALIZED` (`expiresAt`) error handling.
- In `web/src/main.ts`, assemble `[u32_be(len)][bytes]` batches on upload, parse batches chunk-by-chunk on download (keeping FSA `writable.write()` and `zeroize()` per chunk), and apply the same lost-ack recovery rules as CLI.

### Constraints
- Wire format unchanged (`docs/FORMAT.md` and `crates/crypto/` untouched).
- Relay blindness preserved: chunks remain opaque; the relay validates only framing bounds (`1..=65592`).
- Strictly additive API: v1.6.0 clients work against v1.6.5 relays, and v1.6.5 clients fall back to single-chunk against v1.6.0 relays.
- No new crates in `Cargo.lock` or `web/package-lock.json`.
- Zero browser storage, zero console logging of secrets, zero analytics/CDN.

### Done means
- [ ] `docs/API.md` and `docs/HOSTED.md` updated and committed.
- [ ] Relay batch `PUT`/`GET`, `max_batch_chunks` config & advertisement, `X-Drop-Expires-At` on `409 DROP_FINALIZED`, and `crates/relay/tests/batch.rs` passing.
- [ ] CLI batch `send`/`receive`, Tor cap (8), `--batch-size`/`--no-batch`/`--max-batch-chunks`, lost-ack recovery, and `crates/cli/tests/batch_transfer.rs` passing.
- [ ] Web batch `sendFile`/`receiveFile`, lost-ack recovery, and Playwright e2e tests (including 100 MB batch request-count check) passing.
- [ ] `cargo fmt --check`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace`, `cargo audit --deny warnings`, `web` typecheck/build/unit/e2e all green.
- [ ] `git diff v1.6.0 -- docs/FORMAT.md crates/crypto/` is empty; `Cargo.lock` diff is workspace version lines only.

### Out of scope
- Parallel / pipelined batch requests.
- Per-drop capability negotiation (relay-wide `max_batch_chunks` only).
- Pause/resume UI in the web client.
