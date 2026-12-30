---
title: Phase 21 (v2.3.1) — Security Hardening, CI/Supply-Chain & Repo Polish
status: done
baseline: 5b7af9e (v2.3.0)
target: v2.3.1
approved: 2026-12-30
---

# Phase 21 (`v2.3.1`) — Security Hardening, CI/Supply-Chain & Repo Polish

## Goal

Remediate all **7 High**, **14 Medium**, and **15 Low/Info** findings from the `v2.3.0` full-codebase defensive security audit across Relay, Crypto/License, CLI, Web, CI/CD, Docker/Hosted ops, and public repository documentation — with **zero new third-party crates or npm packages**.

Executed in two clean waves before tagging `v2.3.1`:
- **Wave 21A:** Application code hardening & expanded v2/CLI fuzzing (`crates/relay`, `crates/crypto`, `crates/license`, `crates/cli`, `web/src`, `docs/FORMAT.md §7`).
- **Wave 21B:** CI/supply-chain SHA-pinning & gates, Cosign `--bundle`, container & hosted systemd hardening, `SECURITY.md`, `CONTRIBUTING.md`, issue/PR templates, and `README.md`/`docs/HARDENING.md` refresh.

## Non-Goals

- No new user-facing features (Web UI polish, dark mode, drag-and-drop overlay, and copy-CLI button are deferred to Phase 22 / `v2.4.0`).
- No new third-party Rust crates or npm packages (`docs/FORMAT.md §9` and `web/package-lock.json` remain untouched).
- No changes to `crates/crypto/src/format.rs` or `docs/THREAT_MODEL.md`.
- No hosted VPS provisioning yet.

## Locked Decisions (Human-Approved 2026-12-30)

| Decision | Choice | Rejected Alternative | Reason |
| :--- | :--- | :--- | :--- |
| Protected boundary `crates/license/src/lib.rs` (L-8) | **Approved:** cap `blob.len() <= 4096`, PKCS#8 v2 consistency check, `Zeroizing` PEM helpers | Leave license crate untouched | Closes avoidable memory/CPU amplification and key-mismatch risks with zero new deps. |
| Normative `docs/FORMAT.md §7` PURB dead-zone (M-1) | **Approved:** advance to `next_purb_bucket(bucket + 1)` when a bucket hits the 16-byte chunk dead zone | Keep `Ok(0)` fallback | Closes Rule 5 exact-length leak on ~764–768 MiB drops; existing KAT `v01`–`v08` unchanged. |
| Unix symlink TOCTOU fix in CLI (M-8) | Enable `fs` feature on existing `nix = "0.32"` Unix dep for `O_NOFOLLOW` + `create_new(true)` on atomic temp files | Add `libc` crate or keep `symlink_metadata` race | Zero new crates, preserves `#![forbid(unsafe_code)]`, eliminates TOCTOU race. |
| Release version & cadence | Ship as `v2.3.1` in two waves (`Wave 21A` → `Wave 21B` → fresh-session security review → tag `v2.3.1`) | Bundle with `v2.4.0` UI features | Keeps security remediation auditable and isolated from UI changes. |

## Exact Files to Touch

### Wave 21A — Code Hardening & Fuzzing
- **Relay:** `crates/relay/src/{handlers.rs,store.rs,admin.rs,web.rs}`, `crates/relay/tests/hardening.rs`
- **Crypto & License:** `crates/crypto/src/{stream.rs,metadata.rs,incremental.rs,wasm.rs,password.rs}`, `crates/crypto/tests/fuzz.rs`, `crates/license/src/lib.rs`, `docs/FORMAT.md` (§7 only)
- **CLI:** `crates/cli/Cargo.toml` (`nix` `fs` feature only), `crates/cli/src/{url.rs,commands.rs,state.rs,status.rs,license_cmd.rs,start.rs}`, `crates/cli/tests/fuzz.rs`
- **Web:** `web/src/{url.ts,sha256.ts,pow-worker.ts,main.ts,index.html}`, `web/src/i18n/{en.ts,hu.ts}`, `web/tests/unit/web.test.mjs`

### Wave 21B — CI/Supply-Chain, Container & Repo Polish
- **CI & Community:** `.github/workflows/{ci.yml,ci-macos.yml,release.yml,audit.yml}`, `.github/dependabot.yml`, `.github/ISSUE_TEMPLATE/{bug_report.yml,feature_request.yml}`, `.github/PULL_REQUEST_TEMPLATE.md`
- **Container & Ops:** `Dockerfile`, `docker-compose.yml`, `docs/HOSTED.md`
- **Public Docs & Archive:** `SECURITY.md`, `CONTRIBUTING.md`, `README.md`, `docs/{FAQ.md,ABUSE.md,INSTALL.md,HARDENING.md}`, move `RELEASE_NOTES_v1.0.0.md` → `docs/archive/RELEASE_NOTES_v1.0.0.md`, `CHANGELOG.md`, `harness/phase-21-hardening.md`

## Protocol / Security Invariants Check

- **Rule 1:** `UploadState` (DEK) unlinked on `cancel` `404`/`410`, early `File::open`/`seek_to`/409-recovery failures; v2 metadata & WASM secret inputs zeroized.
- **Rule 2:** Relay never logs raw drop IDs, tokens, or file content.
- **Rule 3:** `sweep_expired` conditional delete (`AND expires_at <= ?2`) prevents cross-process race with sliding grace renewal.
- **Rule 4 & 5:** Nonce/AAD unchanged; PURB dead-zone advances to next bucket instead of `pad_len = 0`.
- **Rule 7:** Zero browser storage, zero console logging, zero third-party/CDN, inline `<input type="password">` admin token (in-memory only, cleared on lock/tab leave), full plaintext zeroization in `receiveFile()` `finally`.
- **Rule 8:** `sanitize_filename` strips C0/C1 controls + Unicode bidi overrides + trims stem before Windows reserved-name check (Rust + JS parity); `O_NOFOLLOW` on Unix `.part`/state/PID/key files; `chunk_count <= u32::MAX` validated; `max_batch_chunks <= 256` clamped.
- **Rule 9:** `normalize_base_host` rejects `@` userinfo and empty/invalid ports (`http://example.onion:` cannot bypass Tor policy).
- **Rule 10:** `verify_blob` / `parse_blob_unverified` enforce `blob.len() <= 4096` before signing-input allocation; verify-before-decode preserved.
- **Rule 11:** `/admin/*` rate-limited, expanded `has_proxy_headers`, duplicate `Origin`/`Host` + `Sec-Fetch-Site: cross-site` rejected, `Content-Type: application/json` required on `POST /admin/*`, atomic `privkey.pem` + config mutex.
- **Rule 12:** `#p1.` unwrap-before-claim and generic non-oracle errors untouched.

## Test / Harness Verification

- `cargo fmt --check`
- `cargo clippy --workspace -- -D warnings`
- `cargo test --workspace`
- `cargo test -p nulldrop-crypto --features wasm`
- `cargo audit --deny warnings`
- `wasm-pack build crates/crypto --target web --features wasm`
- `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
- Fresh-session security review against `harness/review-security.md` before tagging `v2.3.1`.
