# NullDrop — Security Hardening & Verification (`v2.3.1`)

Date: 2026-12-30
Baseline: `v2.3.0` (`5b7af9e`)
Target: `v2.3.1` (Phase 21)

## Summary

NullDrop `v2.3.1` completes a full-codebase defensive security hardening pass
spanning wire format v2 encrypted metadata (`v2.0.0`), multi-file bundles
(`v2.1.0`), hybrid WebCrypto AES-256-GCM acceleration (`v2.2.0`), pipelined CLI
batching (`v2.3.0`), CI/supply-chain pinning, container/systemd hardening, and
public repository hygiene — with **zero new third-party Rust crates or npm
packages**.

## Test results

### Fuzz tests
- `crates/crypto/tests/fuzz.rs` (8 deterministic seeded XorShift64 targets, 10,000 iterations each unless noted):
  - `fuzz_open_stream_random_input_no_panic` — PASS
  - `fuzz_stream_opener_resume_random_no_panic` — PASS
  - `fuzz_open_stream_all_zeros_no_panic` (11 boundary lengths) — PASS
  - `fuzz_open_stream_all_ones_no_panic` (11 boundary lengths) — PASS
  - `fuzz_wrap_dek_random_params_no_panic` (seeded Argon2id `m=64 MiB, t=3, p=4`) — PASS
  - `fuzz_open_stream_auto_v2_preambles_no_panic` (v1/v2 auto-detection) — PASS
  - `fuzz_stream_opener_and_sealer_resume_v2_no_panic` (`StreamOpener::resume_v2` + `StreamSealer::resume_v2`) — PASS
  - `fuzz_split_step_prepare_open_batch_finish_and_poison_no_panic` (hybrid WebCrypto split-step opener + fail-closed `poison()`) — PASS
- `crates/cli/tests/fuzz.rs` (10 deterministic seeded XorShift64 targets, 10,000 iterations each):
  - `fuzz_parse_fragment_key_random_no_panic` — PASS
  - `fuzz_parse_fragment_key_unicode_no_panic` — PASS
  - `fuzz_decode_pubkey_random_no_panic` (`decode_pubkey`, `parse_blob_unverified`, `verify_blob`) — PASS
  - `fuzz_parse_cancel_target_random_no_panic` — PASS
  - `fuzz_parse_share_url_random_no_panic` — PASS
  - `fuzz_parse_tor_proxy_addr_random_no_panic` — PASS
  - `fuzz_sanitize_filename_invariants_no_panic` (C0/C1/bidi/traversal/Windows reserved invariants) — PASS
  - `fuzz_normalize_base_host_and_onion_policy_no_panic` (trailing `:`, `@` userinfo, `.onion` fail-closed policy) — PASS
  - `fuzz_parse_v2_metadata_random_and_structured_no_panic` (single-file & bundle metadata JSON) — PASS
  - `fuzz_structured_share_url_mutations_no_panic` (v1, `#p1.`, and `&n=` mutations) — PASS
- Result: zero panics, zero hangs; all malformed inputs rejected cleanly.

### Relay resilience & hardening tests (`crates/relay/tests/hardening.rs`, 15/15 PASS)
- **Resilience (6/6):**
  - `disk_cap_enforcement_507` — PASS
  - `disk_cap_atomic_rollback` — PASS
  - `sigkill_during_write_recovers` — PASS
  - `restart_preserves_drops` — PASS
  - `sigterm_clean_shutdown` — PASS
  - `crash_during_delete_recovers` — PASS
- **Phase 21 security hardening (9/9):**
  - `h1_precheck_rejects_unknown_drop_before_buffering_oversized_body` — PASS (DB pre-check before `to_bytes`)
  - `h1_batch_max_body_bytes_bounded_by_requested_count` — PASS (batch body limit derived from request `count`, 60s read timeout)
  - `m2_admin_auth_rate_limited_on_repeated_failures` — PASS (`429 RATE_LIMITED` on brute-force)
  - `m4_sweep_expired_does_not_unlink_concurrently_renewed_drop` — PASS (conditional `DELETE ... AND expires_at <= ?2` before unlink)
  - `m5_pow_challenges_capped_at_max_active` — PASS (`MAX_ACTIVE_POW_CHALLENGES = 10_000` cap)
  - `l1_expanded_proxy_headers_block_loopback_admin_without_token` — PASS (`Via`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `CF-Connecting-IP`, `True-Client-IP`)
  - `l2_security_headers_present_on_v1_and_admin_responses` — PASS (`nosniff`, `no-referrer`, `X-Frame-Options: DENY`, `no-store`)
  - `l4_admin_rejects_duplicate_origin_host_cross_site_and_non_json_post` — PASS
  - `l5_store_open_cleans_orphan_blobs` — PASS (startup orphan blob sweep)

### Web unit & E2E verification
- `cd web && npm run typecheck && npm run build && npm run test`: **62/62 unit tests PASS** (including hybrid WebCrypto KAT parity, opener poisoning, C1/bidi/`CON .txt` filename sanitization parity, PoW difficulty bounds `0..=28`, and inline password admin auth checks).
- `cd web && npm run test:e2e` (Playwright Chromium): **24/24 E2E tests PASS** (including 10 MB / 100 MB batched round-trips, v2 encrypted metadata, v2.1 multi-file bundles, `#p1.` password protection, text mode + Diceware, and inline admin token auth + lock/tab-leave clearing).

### Load test (`crates/loadtest`)
Historical baseline against release `relay` + `nulldrop` (`NULLDROP_POW_DIFFICULTY=12`, `NULLDROP_DISABLE_IP_RATE_LIMIT=1`):
- **5 clients × 5 MiB × 3 drops:** `15/15 OK, 0 failed`, `557.86 MB/s`, `p99 <= 0.07s`
- **10 clients × 5 MiB × 3 drops:** `30/30 OK, 0 failed`, `609.83 MB/s`, `p99 <= 0.18s`

### CI & supply-chain hardening (`.github/workflows/`)
- **`.github/workflows/ci.yml`** (`push`/`pull_request` on `ubuntu-latest` and `windows-latest`): `permissions: { contents: read }`, every action pinned to a 40-char commit SHA, runs `cargo fmt --check`, `cargo audit --deny warnings`, `wasm-pack build`, `cd web && npm ci && npm run typecheck && npm run build && npm run test`, release CLI + relay build, `cargo test --workspace`, `cargo test -p nulldrop-crypto --features wasm`, `cargo clippy --workspace -- -D warnings`, Linux Chromium Playwright `npm run test:e2e`, and cross-platform `pwsh` functional smoke test.
- **`.github/workflows/ci-macos.yml`** (`workflow_dispatch` on `macos-latest`): separated from PR/push CI due to GitHub-hosted macOS runner capacity stalls; SHA-pinned with identical formatting, audit, WASM, web, Rust, and smoke gates.
- **`.github/workflows/audit.yml`** (weekly Monday 06:00 UTC + `workflow_dispatch`): SHA-pinned scheduled `cargo audit --deny warnings`.
- **`.github/workflows/release.yml`** (`v*` tags + `workflow_dispatch`): top-level `permissions: {}` with per-job minimal permissions, zero `target/` build cache on signed release builds, full Rust + web tests before signing, keyless Sigstore Cosign self-contained bundles (`--bundle "${f}.sigstore.json"`), and GitHub SLSA build provenance (`actions/attest-build-provenance`).
- **`.github/dependabot.yml`**: grouped updates for `github-actions`, `cargo`, `npm` (`/web`), and `docker`.

### Upgrade path (bidirectional compatibility)
Verified `v1.6.0` ↔ `v1.12.0` bidirectional compatibility; all v2.x relay API additions remain additive and v1 wire streams (`0x01`) remain fully readable by v2 clients via `open_stream_auto`.

## Threat model & AGENTS.md Rules 1–12 verification

- **Rule 1 (DEK fragment-only / zeroization):** Verified across `crates/crypto` (`Zeroizing` `prefix_bytes`, `metadata_bytes`, owned WASM secret inputs), `crates/cli` (`UploadState` unlinked on `cancel` 404/410 and early I/O errors), and `web/src/main.ts` (`plaintextParts`, `bundleChunks`, `previewChunks`, and merged preview buffers zeroized after use and in `finally`). PASS.
- **Rule 2 (Blind relay logging):** No raw drop IDs, keys, tokens, or file content logged. PASS.
- **Rule 3 (One-time claim & deletion):** `sweep_expired` deletes conditionally (`AND expires_at <= ?2`) in an `Immediate` transaction before unlinking blobs; `claim_drop` clamps grace by `max_claim_secs`. PASS.
- **Rule 4 & 5 (STREAM nonce/framing & PURB padding):** Nonce/AAD unchanged; PURB 16-byte inter-chunk dead zone advances to `next_purb_bucket(bucket + 1)` (`docs/FORMAT.md §7`). PASS.
- **Rule 6 (No analytics / CDN):** No third-party runtime SDKs or CDN URLs. PASS.
- **Rule 7 (Zero browser storage / no `console.*` / no `innerHTML` / no `window.prompt`):** Verified 0 matches in `web/src/**`; admin token uses inline `<input type="password" autocomplete="off">` cleared on Lock or tab leave. PASS.
- **Rule 8 (CLI fragment & file hygiene):** C0/C1 + Unicode bidi stripping + `.trim_end()` reserved-name check (Rust + JS parity); Unix `O_NOFOLLOW` via `nix` `fs` feature; `chunk_count <= u32::MAX` validated; `max_batch_chunks <= 256` clamped. PASS.
- **Rule 9 (Fail-closed Tor `socks5h://`):** `normalize_base_host` rejects `@` userinfo and empty/invalid ports (`http://example.onion:` cannot bypass Tor policy). PASS.
- **Rule 10 (Verify-before-decode licenses):** `MAX_LICENSE_BLOB_LEN = 4096` enforced at entry; strict PKCS#8 v2 parsing with v1 self-check; `Zeroizing` PEM helpers. PASS.
- **Rule 11 (Fail-closed `/admin/*`):** Rate-limited failed/non-loopback auth, expanded proxy header detection, duplicate `Origin`/`Host` + `Sec-Fetch-Site: cross-site` rejected, `Content-Type: application/json` required on `POST /admin/*`, atomic `privkey.pem` writes + config lock. PASS.
- **Rule 12 (`#p1.` password unwrap-before-claim & non-oracle error):** Argon2id (`m=64 MiB, t=3, p=4`) unwraps locally before `POST /claim` with identical non-oracle error. PASS.

## Launch readiness

- [x] Full workspace fmt, clippy, test, WASM feature test, `wasm-pack`, `cargo audit`, web unit, and Playwright E2E suites pass
- [x] Expanded v2 crypto + CLI fuzz tests (18 targets) catch zero panics or hangs
- [x] Relay resilience & hardening suite passes (15/15)
- [x] All GitHub Actions workflows SHA-pinned with least-privilege permissions & weekly audit
- [x] Signed releases use self-contained Cosign `--bundle` + SLSA provenance with zero build cache
- [x] `Dockerfile` pins base images by multi-arch `@sha256:` digest and verifies `wasm-pack` SHA-256
- [x] `docker-compose.yml` binds `127.0.0.1:8080:8080`, drops `ALL` capabilities, sets `no-new-privileges`, and hardens `tor` with `read_only: true` + `tmpfs: [/tmp]`
- [x] `docs/HOSTED.md` documents hardened non-root systemd unit + `127.0.0.1` + nginx `$remote_addr`
- [x] Fresh-session security review against `harness/review-security.md` — completed with all findings remediated before tagging `v2.3.1`
- [ ] Provision hosted VPS & deploy per `docs/HOSTED.md` — pending
