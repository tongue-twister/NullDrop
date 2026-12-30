# Phase 21 — Security Hardening, CI/Supply-Chain & Repo Polish (`v2.3.1`)

Authoritative spec: `docs/vault/03-Specs/v2-3-1-security-hardening.md`.

## Wave 21A — Application Code Hardening & Expanded Fuzzing

### Relay (`crates/relay`)
- [x] **H-1:** `Store::check_uploading` pre-check before `axum::body::to_bytes` on `put_chunk` and `put_chunk_batch`; `put_chunk_batch` body cap derived from request `count`; 60s `tokio::time::timeout` around body reads.
- [x] **M-2:** `BucketKind::Control` rate-limiting in `admin_auth_middleware` on non-loopback / failed auth attempts.
- [x] **M-3:** `TransactionBehavior::Immediate` on `get_chunk` and `get_chunk_batch`.
- [x] **M-4:** `sweep_expired` executes conditional `DELETE FROM drops WHERE db_key = ?1 AND expires_at <= ?2` in `Immediate` tx first; unlinks blob only when `deleted_rows == 1`.
- [x] **M-5:** Cap active `pow_challenges` at `MAX_ACTIVE_POW_CHALLENGES = 10_000` (429 when full).
- [x] **L-1:** Expanded `has_proxy_headers` (`via`, `x-forwarded-proto`, `x-forwarded-host`, `cf-connecting-ip`, `true-client-ip`).
- [x] **L-2:** `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY` on `/v1/*` and `/admin/*`, plus `X-Frame-Options: DENY` in `apply_web_security_headers`.
- [x] **L-3:** Atomic `privkey.pem` writes (`create_new` + `0600` + `sync_all` + `rename`) and `AppState::admin_config_lock` serializing `admin_keygen` / `admin_config`.
- [x] **L-4:** Reject duplicate `Origin` / `Host`, `Sec-Fetch-Site: cross-site`, and non-`application/json` `POST /admin/*`.
- [x] **L-5:** Startup orphan blob cleanup in `Store::open`; clamp `grace` by `max_claim_secs` in `claim_drop`.
- [x] Regression tests in `crates/relay/tests/hardening.rs` (15/15 passing).

### Crypto & License (`crates/crypto`, `crates/license`, `docs/FORMAT.md §7`)
- [x] **M-1:** Advance past PURB 16-byte inter-chunk dead zone via `next_purb_bucket(bucket + 1)` in `compute_pad_len` and `compute_pad_len_v2`; documented in `docs/FORMAT.md §7` only; ~764–768 MiB regression tests added.
- [x] **L-6:** Move `self.done = true` after final length/metadata validation in `finish_open_chunk_inner`; expose `WasmStreamOpener::isPoisoned()`.
- [x] **L-7:** `Zeroizing` on internal `prefix_bytes`, `metadata_bytes`, and owned secret WASM inputs (`key`, `dek`, `password`, `metadata_json`); `# Security` warnings on `wrap_dek_with_password_and_salt` and `StreamSealer::resume*`.
- [x] **L-8:** `MAX_LICENSE_BLOB_LEN = 4096` cap on `verify_blob` and `parse_blob_unverified`; prefer `from_pkcs8` with sign+verify self-check on v1 fallback; `Zeroizing` return types for `pem_to_der` and `der_to_pem`.
- [x] **L-11:** Expanded seeded fuzz targets in `crates/crypto/tests/fuzz.rs` (v2 preambles, `open_stream_auto`, `resume_v2`, split-step `prepare_open_batch` + `finish_open_chunk` + `poison()`).

### CLI (`crates/cli`)
- [x] **H-2:** Strict host/port validation in `normalize_base_host` (reject `@`, empty/zero/non-numeric port) + defense-in-depth `extract_host_from_authority` (`http://example.onion:` cannot bypass Rule 9).
- [x] **H-3:** Clamp `relay_max_batch` to `MAX_CLIENT_BATCH_CHUNKS = 256` in `compute_batch_size`.
- [x] **M-6:** Reject `chunk_count == 0 || chunk_count > u32::MAX` after `post_claim` and on `DownloadState` load.
- [x] **M-7:** Strip C0/C1 controls + Unicode bidi controls and `.trim_end()` stem before Windows reserved-name check in `sanitize_filename`.
- [x] **M-8 & L-9:** Enable `"fs"` on existing Unix `nix = "0.32"` dep (0 new crates); `O_NOFOLLOW` on Unix owner-only/`.part`/state/PID/privkey/`relay.log`; `create_new(true)` on atomic temp files; `fs::symlink_metadata().is_ok()` instead of `.exists()`.
- [x] **M-9:** Unlink `UploadState` on `cancel` `404`/`410` and on early `File::open` / `seek_to` / 409-resume errors.
- [x] **L-11:** Expanded seeded fuzz targets in `crates/cli/tests/fuzz.rs`.

### Web Client (`web/`)
- [x] **M-7:** Mirror Rust C1/bidi stripping and stem `.trimEnd()` reserved-name check in `web/src/url.ts`.
- [x] **M-10:** Validate PoW difficulty integer `0..=28` and enforce 120s worker timeout.
- [x] **M-11:** Zeroize `plaintextParts`, `bundleChunks`, `previewChunks`, and merged preview buffers after Blob/preview creation and in `receiveFile()` `finally`.
- [x] **M-12:** Replace `window.prompt` with inline `<input type="password" autocomplete="off">` form inside `#admin-view` + **Lock / Clear token** button + clear token on tab leave (Rule 7 compliant; 100% EN/HU parity).
- [x] **L-10:** Remove duplicate `onLangChangeCallbacks` event-listener block in `web/src/main.ts`.
- [x] **L-13:** Update stale v1 filename labels in `index.html`, `en.ts`, `hu.ts`.

## Wave 21B — CI/Supply-Chain, Container & Hosted Ops, Repo Hygiene

- [x] **H-4:** Every external GitHub Action in `.github/workflows/{ci,ci-macos,release,audit}.yml` pinned to a real 40-char commit SHA; least-privilege `permissions:` enforced.
- [x] **H-5:** Added `cargo fmt --check`, `cargo audit --deny warnings`, `cargo test -p nulldrop-crypto --features wasm`, `npm run test`, and Linux Chromium Playwright `npm run test:e2e` to `ci.yml`; created weekly `.github/workflows/audit.yml`; added test gate and removed mutable `target/` cache in `release.yml`.
- [x] **H-6:** Switched release Cosign signing to self-contained `--bundle "${f}.sigstore.json"` and updated verification docs in `README.md`, `docs/INSTALL.md`, and `SECURITY.md`.
- [x] **M-13:** Verified `wasm-pack` SHA-256 checksum over TLS 1.2+ and pinned `Dockerfile` base images by multi-arch `@sha256:` digests.
- [x] **M-14:** Bound `docker-compose.yml` to `127.0.0.1:8080:8080`, dropped `ALL` capabilities + `no-new-privileges:true` on `relay` and `tor`, and added `read_only: true` + `tmpfs: [/tmp]` to `tor`.
- [x] **H-7:** Hardened `docs/HOSTED.md` systemd unit (`User=nulldrop`, `127.0.0.1:8080`, `EnvironmentFile=/etc/nulldrop/env` `0600`, sandboxing directives) and added hardened nginx reverse-proxy snippet.
- [x] **L-12 & L-13:** Added `.github/dependabot.yml`, `SECURITY.md`, `CONTRIBUTING.md`, issue/PR templates, moved `RELEASE_NOTES_v1.0.0.md` to `docs/archive/`, and refreshed `README.md`, `docs/FAQ.md`, `docs/ABUSE.md`, `docs/INSTALL.md`, `docs/HARDENING.md`, and `CHANGELOG.md`.

## Verification Gates

- [x] `cargo fmt --check`
- [x] `cargo clippy --workspace -- -D warnings`
- [x] `cargo test --workspace`
- [x] `cargo test -p nulldrop-crypto --features wasm`
- [x] `cargo audit --deny warnings`
- [x] `wasm-pack build crates/crypto --target web --features wasm`
- [x] `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
- [x] All YAML files & `docker compose config` valid; 0 unpinned GitHub Actions; `Cargo.lock` & `web/package-lock.json` untouched
- [x] Fresh-session security review against `harness/review-security.md`
