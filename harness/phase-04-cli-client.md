# Phase 04 — CLI client

## Task: Implement the NullDrop CLI client (MVP)

### Read first
- `AGENTS.md`
- `docs/FORMAT.md` (especially §8, §9.1, §9.4)
- `docs/API.md`
- `docs/ABUSE.md`
- `docs/THREAT_MODEL.md` (especially §5)
- `crates/crypto` public API (`crates/crypto/src/lib.rs`, `crates/crypto/src/incremental.rs`)

### Instruction

#### 1. Commands & flags
- Global flags: `--host <URL>`, `--json`.
- `nulldrop send <FILE> [--no-qr] [--no-resume] [--fresh]`
  - Regular files only (no `-`/stdin in Phase 04; `original_len` must be known up front).
  - `--fresh` discards prior upload state (and best-effort `DELETE` old `drop_id` if known) and starts a new drop.
- `nulldrop receive [<URL>] [-o|--output <PATH>] [--force] [--no-resume]`
  - `<URL>` positional, or `-`/omitted reads the share URL from stdin / TTY prompt.
  - Default output filename when `-o`/`--output` is omitted: `nulldrop-<first 8 chars of drop_id>.bin` in cwd (local convention; never sent to relay).
  - Existing target file -> refuse unless `--force` is passed.
- `nulldrop cancel <DROP_ID_OR_URL>`
  - Accepts either a bare 22-char `drop_id` or a full share URL (strip `#fragment` immediately; derive host from URL unless `--host` is explicitly passed).
- Human mode: progress, QR, and status on `stderr`; bare share URL on `stdout` (so `URL=$(nulldrop send file.bin)` works cleanly).
- `--json` mode: no progress or QR; emit a single JSON object on `stdout` on success, and a structured error JSON `{"ok":false,"error":{"code":"...","message":"..."}}` on `stderr` on failure. Exact success schemas:
  - `send`: `{"ok":true,"drop_id":"...","url":"...","bytes":N,"ciphertext_bytes":M,"chunks":K}`
  - `receive`: `{"ok":true,"drop_id":"...","output":"...","bytes":N,"chunks":K,"sha256":"..."}`
  - `cancel`: `{"ok":true,"drop_id":"...","deleted":true}`

#### 2. Host resolution
- Precedence for `send` and bare-ID `cancel`: `--host` > `NULLDROP_HOST` > default `http://127.0.0.1:8080`.
- For `receive <URL>` and `cancel <URL>`: use the URL's scheme+authority unless `--host` is explicitly passed.
- Normalize trailing `/`; only `http://` and `https://` are allowed.
- Cleartext `http://` to non-loopback hosts prints a clear `stderr` warning; loopback (`127.0.0.1`, `localhost`, `::1`, `[::1]`) is exempt.
- No Tor/SOCKS proxy in Phase 04; do NOT read `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` environment variables.

#### 3. Key handling
- Strict unpadded base64url fragment decoding to exactly 32 bytes; reject `=`, whitespace, wrong length, or missing fragment.
- Wrap DEK, fragment strings, and plaintext chunk buffers in `zeroize::Zeroizing`.
- URL builder takes `(base_host, drop_id)` and strips/rejects any `#` fragment or DEK; a unit test MUST assert this.
- No `--verbose` flag. Errors and logs MUST never echo the fragment or full URL with fragment (only the sender's intentional share URL output and QR).
- `--help` MUST document the argv shell-history/`ps` caveat and include a concise A3 reminder (global passive traffic correlation is acknowledged; Tor raises the cost, it does not solve it).

#### 4. Resume support
- State directory: `$XDG_STATE_HOME/nulldrop/` (fallback `~/.local/state/nulldrop/` on Unix, `%LOCALAPPDATA%\nulldrop\state\` on Windows); override via `NULLDROP_STATE_DIR` for tests.
- Directory permissions `0700`, state files `0600` JSON keyed by `SHA-256(direction, host, canonical_input_path_or_drop_id)`. Atomic write (temp file + rename) after each acknowledged chunk. Per-key exclusive lock file (`create_new`) -> fail fast if held.
- **Upload state:** `host`, `drop_id`, `dek`, `salt`, `nonce_prefix`, `file_size`, `file_sha256`, `next_chunk_index`, `total_chunks`, `created_at`.
  - If file size or SHA-256 changed -> refuse resume with a clear message unless `--fresh` is passed.
  - Write initial state immediately after `POST /v1/drops` `200 OK` and before `PUT` chunk `0`.
  - Delete state immediately on final `PUT` `200 OK`, `cancel`, expiry, or unrecoverable error.
  - Crash-window handling: if the first resumed `PUT` at `next_chunk_index` returns `409 CHUNK_OUT_OF_ORDER`, try `next_chunk_index + 1` at most once; if that also fails -> abort and remove stale state. If a resumed `PUT` at the final chunk index returns `409 DROP_FINALIZED`, treat upload as complete (final was already acknowledged), print share URL from state, delete state, and exit `0`. On any non-final chunk index, `409 DROP_FINALIZED` is an error (exit `5`).
- **Download state:** `host`, `drop_id_hash`, `expires_at`, `chunk_count`, `total_ciphertext_bytes`, `next_chunk_index`, `preamble_hex`, `declared_len`, `emitted_file_bytes`, `total_decrypted_bytes`, `part_path`, `target_path`.
  - NEVER store the DEK (supplied via `<URL>` on re-run).
  - Write initial receive state immediately after `POST /claim` `200 OK` and before the first `GET`. Update atomically after each chunk.
  - On re-run with URL: if state exists and `now < expires_at`, skip `POST /claim` and continue `GET /chunks/:index`; if `404` or `expires_at` passed -> delete state and `.part`, exit `5`.
  - Documented limitation: if local receive state is lost after claim, `POST /claim` returns `410 DROP_GONE` and no metadata endpoint exists, so resume is impossible.
- **SIGINT:** cleanly stop after the current in-flight operation, preserve resume state and `.part`, do NOT call `DELETE /v1/drops/:id`, and exit `130`. Configure explicit HTTP timeouts (connect ~10s, read/write ~60s) so SIGINT does not hang indefinitely.

#### 5. Transfer & retry
- Sequential 1-in-flight `PUT`/`GET`. Chunk 0 = `preamble || frame_0`; `?final=true` on last chunk; empty file = one final chunk. Use `StreamSealer`/`StreamOpener` (do not duplicate framing).
- PoW via `sha2` (same algorithm as relay); human mode prints a brief `stderr` notice when solving (include difficulty if `> 16`); auto-retry once with a fresh `POST /v1/pow/challenge` on `400 POW_EXPIRED` or `400 POW_INVALID`.
- `429 RATE_LIMITED`: respect `Retry-After` (cap `60s`), max 3 retries.
- Transient network/`5xx` errors on chunk `PUT`/`GET`: up to 3 retries with short exponential backoff (`0.5s`, `1s`, `2s`).
- Terminal errors (`413`, `404`, `410`, `409 DROP_NOT_READY`, non-resume-final `409 DROP_FINALIZED`): no retry.

#### 6. Progress & QR
- Progress bar on `stderr` via `std::io::IsTerminal`, `\r` updates (`bytes / total`, `%`, throughput); suppressed when `stderr` is not a TTY or `--json` is set.
- Terminal QR on `stderr` using Unicode half-blocks (`▀`, `▄`, `█`, ` `) via `qrcodegen`; shown in human mode when `stderr` is a TTY and `--no-qr` is not set; suppressed in `--json` mode or non-TTY.

#### 7. Output & atomic promotion
- Stream decrypt into an owner-only (`0600`) `<target>.nulldrop.part` file in the target directory (`O(64 KiB)` RAM).
- On `StreamOpener` success: `sync_all` + atomic rename to `<target>`. On `--force` with an existing target: replace (atomic rename on Unix; remove-then-rename on Windows, documented).
- On any `FormatError`: unlink `.part` and delete receive state immediately.

#### 8. Exit codes
- `0`: success
- `1`: general / local I/O / unexpected internal error (`500`)
- `2`: usage / args / invalid URL / missing or invalid fragment key, `400 BAD_REQUEST`, and `POW_INVALID`/`POW_EXPIRED` after retry
- `3`: network / connection / HTTP transport error
- `4`: crypto / integrity / format error (`FormatError::*`); single non-oracle message for `ChunkAuth` and `LengthPrefixInvalid`: `"decryption failed: invalid key or corrupted stream"`
- `5`: `404 DROP_NOT_FOUND` / `CHUNK_NOT_FOUND`, `410 DROP_GONE`, `409 DROP_NOT_READY` / `DROP_FINALIZED` (non-resume-final)
- `6`: `429 RATE_LIMITED`, `413 CHUNK_TOO_LARGE` / `DROP_TOO_LARGE`
- `130`: `SIGINT`

#### 9. Crypto crate resume helpers (permitted in Phase 04)
- Add to `crates/crypto/src/incremental.rs` only: `StreamSealer::salt()`, `StreamSealer::nonce_prefix()`, `StreamSealer::resume(...)`, and `StreamOpener::resume(...)` (or equivalent snapshot/restore API).
- `crates/crypto/src/format.rs` MUST remain untouched. `seal_stream`/`open_stream` behavior MUST remain byte-identical (cross-check tests for interrupted-then-resumed streams at boundary lengths required). `wasm-pack` build MUST remain green.

### Constraints
- Single static binary (`rustls` + `webpki-roots`; no OpenSSL).
- No config file required. Host override via `--host` or `NULLDROP_HOST` (plus `NULLDROP_STATE_DIR` for test isolation).
- No telemetry or analytics.
- Dependencies: strictly `docs/FORMAT.md §9.4` only (`ureq` 2.x rustls, `qrcodegen` 1.8, `ctrlc` 3, listed workspace crates; dev: `tempfile` 3, `nulldrop-relay` path). No `tokio`, no `reqwest`, no `hyper`, no `tracing`, no `--verbose` flag. Fault-injecting test TCP proxy uses `std::net` only.

### Out of scope
- Tor/SOCKS proxy and `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` env vars (Phase 05)
- Post-quantum crypto (Phase 05)
- Mobile apps, group transfers, payments / Pro licenses (Phase 05/06)
- Config file
- Parallel chunk upload/download
- Stdin send (`-`)
- `--verbose` flag
- Download resume after grace expiry or when local receive state is lost (documented limitation)
- Windows ACL hardening beyond best-effort file permissions

### Done means
- [ ] Unit tests: URL builder never emits fragment/key; strict fragment parsing (valid, invalid, missing, wrong length, `=` padding); state file path/key derivation.
- [ ] Crypto incremental resume cross-check tests (interrupted-then-resumed `StreamSealer`/`StreamOpener` match `seal_stream`/`open_stream` byte-for-byte at boundary lengths); `wasm-pack` build remains green.
- [ ] Integration tests in `crates/cli/tests/` spawn the real `nulldrop` binary (`env!("CARGO_BIN_EXE_nulldrop")`) with `tempfile::TempDir` for data/state/output and an in-process `nulldrop-relay` using a real SQLite temp DB (no mocked storage).
- [ ] Round-trip of 100 MB (100,000,000 bytes) between two CLI invocations against default `NULLDROP_MAX_DROP_BYTES` (note: 100 MiB would exceed default `NULLDROP_MAX_DROP_BYTES` after framing/PURB padding); SHA-256 match.
- [ ] Deterministic 50% interrupt and resume (both upload and download) using a tiny local `std::net` TCP fault-injecting proxy forwarding to the real in-process relay and dropping the connection after `total_chunks / 2` chunks; re-run resumes from last acknowledged chunk; final SHA-256 match; zero sleeps, zero production test hooks.
- [ ] Resume state lifecycle tests: state deleted on final `200 OK`, `cancel`, expiry, and unrecoverable error; download state never contains the DEK.
- [ ] `409` crash-window upload resume tests: simulated lost ack on non-final chunk (`409 CHUNK_OUT_OF_ORDER` -> `+1` retry succeeds) and on final chunk (`409 DROP_FINALIZED` -> treated as complete, share URL printed, state deleted, exit `0`).
- [ ] `SIGINT` test: interrupt preserves resume state and `.part`, does NOT call `DELETE`, exits `130`.
- [ ] Exit code mapping tests for representative API and crypto errors.
