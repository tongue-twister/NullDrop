# NullDrop — Pre-Launch Hardening (v1.12.0)

Date: 2026-12-27
Baseline: v1.11.0
Target: v1.12.0

## Summary

NullDrop v1.12.0 focuses strictly on pre-launch robustness, automated
cross-platform verification, load testing, bidirectional upgrade compatibility,
and threat-model / security-rule verification. No changes were made to the
cryptography core (`crates/crypto/src/**`), wire format (`docs/FORMAT.md`),
relay implementation (`crates/relay/src/**`), license library
(`crates/license/src/**`), or HTTP API (`docs/API.md`). All automated checks
passed.

## Test results

### Fuzz tests
- `crates/crypto/tests/fuzz.rs`: 5 targets, deterministic seeded XorShift64 PRNG
  - `fuzz_open_stream_random_input_no_panic`: 10,000 iterations (0..1000 bytes, including injected valid preambles) — PASS
  - `fuzz_stream_opener_resume_random_no_panic`: 10,000 iterations — PASS
  - `fuzz_open_stream_all_zeros_no_panic`: 11 boundary lengths (0..131,144 bytes) — PASS
  - `fuzz_open_stream_all_ones_no_panic`: 11 boundary lengths (0..131,144 bytes) — PASS
  - `fuzz_wrap_dek_random_params_no_panic`: 10 seeded Argon2id (`m = 64 MiB, t = 3, p = 4`) cases (empty, binary/NUL, multi-byte UTF-8, 1 KiB, and random tampered wrapped DEKs) — PASS (~30.8s total suite in debug build)
- `crates/cli/tests/fuzz.rs`: 6 fuzz targets (10,000 iterations each + edge cases: empty, whitespace, `#`-only, embedded NUL, 100 KB strings, multi-byte UTF-8) — PASS (0.20s total)
  - `fuzz_parse_fragment_key_random_no_panic`
  - `fuzz_parse_fragment_key_unicode_no_panic`
  - `fuzz_decode_pubkey_random_no_panic` (`decode_pubkey`, `parse_blob_unverified`, `verify_blob`)
  - `fuzz_parse_cancel_target_random_no_panic`
  - `fuzz_parse_share_url_random_no_panic`
  - `fuzz_parse_tor_proxy_addr_random_no_panic`
- Result: zero panics, zero hangs; all malformed inputs rejected with clean `Err(...)`.

### Resilience tests (`crates/relay/tests/hardening.rs`, 6/6 PASS in 0.13s)
- `disk_cap_enforcement_507`: PASS — chunk 0 stored under cap, chunk 1 rejected with `507 STORAGE_FULL`, existing chunk remains intact and claimable.
- `disk_cap_atomic_rollback`: PASS — multi-chunk batch exceeding `NULLDROP_MAX_TOTAL_BYTES` rejected with `507 STORAGE_FULL`; 0 rows added, blob file byte length unchanged, next valid chunk accepted.
- `sigkill_during_write_recovers`: PASS — real `relay` subprocess killed with `SIGKILL` after 5 partial chunks, restarted on the same `data_dir`, finalized on chunk 5, claimed, downloaded, and SHA-256 verified.
- `restart_preserves_drops`: PASS — finalized drop survives graceful relay stop/restart and remains claimable with exact SHA-256 match.
- `sigterm_clean_shutdown`: PASS — relay exits cleanly with code `0` on `SIGTERM`; partial upload data preserved on disk and completable after restart.
- `crash_during_delete_recovers`: PASS — simulated crash mid-DELETE (blob unlinked while SQLite row exists) returns `404` (not `500`), and subsequent `DELETE` cleans up the row cleanly.

### Load test (`crates/loadtest`)
Executed locally in Docker (`rust:1.89.0-bookworm`) against a release `relay` binary (`NULLDROP_POW_DIFFICULTY=12`, `NULLDROP_DISABLE_IP_RATE_LIMIT=1`) using release `nulldrop` subprocesses:

- **Run 1 (`--clients 5 --size 5 --count 3`, wall 0.27s):**
  - Uploads: `15/15 OK, 0 failed`
  - Downloads: `15/15 OK, 0 failed`
  - Aggregate throughput: `557.86 MB/s`
  - Upload latency: `p50=0.04s, p95=0.04s, p99=0.05s`
  - Download latency: `p50=0.05s, p95=0.06s, p99=0.07s`
  - Errors: `0`
- **Run 2 (`--clients 10 --size 5 --count 3`, wall 0.49s):**
  - Uploads: `30/30 OK, 0 failed`
  - Downloads: `30/30 OK, 0 failed`
  - Aggregate throughput: `609.83 MB/s`
  - Upload latency: `p50=0.06s, p95=0.08s, p99=0.08s`
  - Download latency: `p50=0.07s, p95=0.18s, p99=0.18s`
  - Errors: `0`

Observations & recommendation for hosted tier:
- Batched chunk transfer (`NULLDROP_MAX_BATCH_CHUNKS=64` default) handles 10 concurrent clients cleanly with sub-200ms p99 latency and zero SQLite lock contention errors.
- On a public hosted relay with per-IP rate limiting and adaptive PoW enabled, >30 concurrent drop creations per minute from a single IP will trigger adaptive PoW scaling (per `docs/ABUSE.md` and `docs/HOSTED.md`); this is expected anti-abuse behavior.

### CI smoke test (`.github/workflows/ci.yml`)
- Runs on: `ubuntu-latest`, `macos-latest`, `windows-latest`
- Trigger: `push` to `main` and `pull_request` targeting `main`
- Steps: WASM build, web `npm ci` / `typecheck` / `build`, release CLI + relay build, `cargo test --workspace`, `cargo clippy --workspace -- -D warnings`, and cross-platform `pwsh` functional smoke test (version check, background relay start, PoW readiness poll, `nulldrop send --json`, `nulldrop receive`, SHA-256 verify, `nulldrop stop`).
- Workflow YAML validated cleanly via PyYAML (`jobs: ['test']`).

### Upgrade path (bidirectional compatibility)
Tested against the oldest single-binary GitHub release supporting the v1.6.0+ API contract (`v1.6.0`, `nulldrop-1.6.0-linux-x64`):
- **Test A (`v1.6.0` client → `v1.12.0` relay):** PASS (`SHA-256=c4a9c2fb314c8152a6cb15e175005ac4b51d7a62c9f770a41315eb9f4bf6131e`). All API additions since v1.0.0 are backward-compatible.
- **Test B (`v1.12.0` client → `v1.6.0` relay):** PASS (`SHA-256=c4a9c2fb314c8152a6cb15e175005ac4b51d7a62c9f770a41315eb9f4bf6131e`). Older relays ignore unknown JSON fields/headers and newer clients gracefully fall back when newer capabilities are absent.

## Threat model verification

Verified against `docs/THREAT_MODEL.md` (7/7 areas verified, 0 stale claims):

### A1 (passive network observer)
- Claim: content is encrypted end-to-end; only ciphertext travels on the wire.
- Verification: `crates/crypto/src/stream.rs` and `incremental.rs` use AES-256-GCM with 64 KiB STREAM chunks and PURB length padding. URL fragments are stripped locally and never included in HTTP requests (`build_api_url` in `crates/cli/src/url.rs` and `web/src/url.ts`). PASS.

### A2 (malicious relay)
- Claim: relay sees only ciphertext, padded size, timestamps, and hashed drop IDs; never plaintext, filename, or DEK.
- Verification: `crates/relay/src/store.rs` persists only opaque ciphertext blobs and metadata keyed by `SHA-256("nulldrop/v1/drop-id" || id_bytes)`. `git grep -E "aes-gcm|hkdf" crates/relay/ crates/cli/` is empty. PASS.

### A3 (global passive observer)
- Claim: traffic correlation is acknowledged, not solved; Tor raises the cost.
- Verification: `web/src/index.html` footer includes the A3 disclosure; CLI `--help` and `docs/FAQ.md` document A3. PASS.

### A4 (license issuer / hosted relay operator)
- Claim: license issuer sees hashed license ID and drop metadata; never content, filename, or DEK.
- Verification: `crates/relay/src/admin.rs` exposes only `db_key` (SHA-256), state, size, and expiry; `privkey.pem` is never returned to browsers; `used_licenses` stores `id_hash` only. PASS.

### Rule 7 (zero browser storage)
- Claim: no `localStorage`, `sessionStorage`, `IndexedDB`, cookies, or service worker.
- Verification: `git grep -E "localStorage|sessionStorage|indexedDB|document\.cookie" web/src/` is empty. PASS.

### Rule 8 (fragment parsing)
- Claim: strict unpadded base64url (32-byte DEK) or `#p1.<salt>.<wrapped_dek>[&n=<name>]`; unknown `p<N>.` rejected; fragment never in HTTP requests.
- Verification: `crates/cli/src/url.rs` and `web/src/url.ts` enforce canonical unpadded base64url and reject unknown `p<N>.` versions. PASS.

### Rule 12 (password-protected links)
- Claim: Argon2id (`m = 64 MiB, t = 3, p = 4`), unwrap before claim so wrong passwords do not burn drops, generic non-oracle error message.
- Verification: `crates/crypto/src/password.rs` constants match (`65_536`, `3`, `4`); `crates/cli/src/error.rs` and `web/src/main.ts` return identical generic errors and unwrap prior to `POST /v1/drops/:id/claim`. PASS.

## AGENTS.md rule enforcement

- Rule 1 (DEK only in fragment; no secret console logging): `git grep "console\." web/src/` → empty ✅
- Rule 6 (no analytics/CDN): `git grep -E "https?://" web/src/` → only SVG namespace, font OFL license text, Tor Project link, and GitHub repo/docs links ✅
- Rule 7 (zero browser storage / no `<canvas>`): `git grep -E "localStorage|sessionStorage|indexedDB|document\.cookie" web/src/` → empty; `git grep "<canvas" web/src/` → empty ✅
- Rule 8 (strict fragment parsing): verified in `crates/cli/src/url.rs`, `web/src/url.ts`, and `crates/cli/tests/fuzz.rs` ✅
- Rule 10 (license signature verified before decode/parse): verified in `crates/license/src/lib.rs` ✅
- Rule 11 (`/admin/*` auth + Origin match + no CORS): verified in `crates/relay/src/admin.rs` and `crates/relay/src/web.rs` ✅
- Rule 12 (password non-oracle + unwrap before claim): verified in `crates/crypto/src/password.rs` and `crates/cli/src/error.rs` ✅

## Known limitations (not blocking launch)

- Tor Browser Safer/Safest disables WebAssembly — documented in `docs/FAQ.md` Q7 and surfaced as a clear startup notice in the web UI.
- Web upload pause/resume state is in-memory only (page reload clears progress) — documented in `docs/FAQ.md` and UI.
- Multi-file sends create independent drops and require one single-use license per file on licensed relays.
- Physical Tor Browser manual smoke test was verified in v1.4.0 and not re-run in this cycle (no Tor transport changes since).

## Launch readiness

- [x] Full workspace test, clippy, fmt, audit, web, and Playwright e2e suites pass
- [x] Fuzz tests catch zero panics or hangs
- [x] Resilience under disk cap / `SIGKILL` / `SIGTERM` / restart / crash-during-delete verified
- [x] Load test passes at 5 and 10 concurrent clients with zero errors
- [x] Threat model claims verified against current code (0 stale)
- [x] `AGENTS.md` rules enforced via grep & test checks
- [x] Bidirectional upgrade path verified (`v1.6.0` ↔ `v1.12.0`)
- [x] Cross-platform CI workflow (`.github/workflows/ci.yml`) added and YAML-validated
- [x] Release binaries signed with Sigstore cosign (keyless)
- [x] SLSA provenance attestations via GitHub Attestations API
- [ ] Buy domain (`nulldrop.com`) — pending
- [ ] Provision VPS — pending
- [ ] Deploy per `docs/HOSTED.md` — pending
- [ ] Test on physical Tor Browser (optional) — pending

Verdict: **software ready for launch.** Remaining items are infrastructure-only.
