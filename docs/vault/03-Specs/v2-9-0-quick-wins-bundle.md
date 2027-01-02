---
title: "v2.9.0 — Sender Burn/Revoke, Mobile Share, CLI Folder Send & --copy, and Public Epoch Transparency"
status: done
target_version: 2.9.0
---

# v2.9.0 — Quick Wins Bundle (Revoke, Mobile Share, CLI Folder/--copy, Public Status)

## Goal
Deliver four high-impact, zero-dependency product improvements across Relay, CLI, and Web UI:
1. **Sender Burn / Revoke Now (Web UI + CLI `nulldrop revoke`):** Let senders permanently wipe an unclaimed (or active) drop with one 2-step click on the receipt screen or `nulldrop revoke <url-or-id>`.
2. **Mobile Native Share (`navigator.share`):** Add a 1-tap Share button on the Web UI receipt screen when the browser supports the Web Share API.
3. **CLI Folder Send (`nulldrop send ./folder`) & `--copy`:** Recursively bundle directory inputs (strictly rejecting symlinks, honoring ADR-005 flat sanitized filenames & `MAX_BUNDLE_FILES`) and copy the share URL to the OS clipboard via `stdin` with zero new crates.
4. **Public Epoch Transparency & Live Status (`GET /v1/status` + Footer Modal):** Expose zero-PII relay status (version, uptime, active monthly epoch `kid`, expiry, and canonical `SHA-256` SPKI fingerprint) so users and auditors can independently verify anti-key-tagging.

## Non-Goals
- No new Rust crates (`Cargo.lock` untouched except internal workspace bump on release) or npm packages (`web/package-lock.json` untouched).
- No changes to wire format v1/v2 (`crates/crypto/src/format.rs`), `crates/license/**`, `docs/FORMAT.md §9`, or `docs/THREAT_MODEL.md`.
- No leaking of operational stats (active drop counts, stored bytes, IPs, DB paths) on `/v1/status` — those remain strictly behind authenticated `/admin/stats`.
- No passing secret `#fragment` URLs on command-line `argv` when copying to clipboard (MUST use `stdin` only).

## Locked Decisions
| Decision | Choice | Rejected Alternative | Reason |
| :--- | :--- | :--- | :--- |
| Burn / Revoke transport | Reuse existing `DELETE /v1/drops/:id` (`docs/API.md §3.6`) with 2-click Web UI confirm + `nulldrop revoke` | Adding a separate `delete_token` DB column & breaking receiver `DELETE` | Zero DB migration, zero breaking changes, works in `uploading`, `ready`, and `claimed` states |
| Web UI Burn UX | `#revoke-drop-btn` with 2-step confirmation (5s auto-reset); wipes `#share-url`, `#share-url-split`, and QR DOM immediately on success | Single-click immediate delete | Prevents accidental self-burn while keeping revoke 1 second away |
| Mobile Share | `#share-url-btn` shown only when `typeof navigator.share === "function"`; ignores `AbortError` | Third-party share widgets / always-visible broken button | Zero external deps, clean desktop UI, native iOS/Android share sheet |
| CLI folder send | Recursively walk directories via `fs::read_dir` + `symlink_metadata`, skip/reject symlinks, flatten & sanitize filenames per ADR-005, enforce `MAX_BUNDLE_FILES` & max depth (32) | Following symlinks or adding `walkdir` crate | Zero new crates; prevents symlink-escape exfiltration of arbitrary host files |
| CLI `--copy` clipboard | Pipe share URL via `stdin` to OS native tool (`clip.exe` / `pbcopy` / `wl-copy` / `xclip -selection clipboard` / `xsel --clipboard --input`); non-fatal warning if unavailable | Adding `arboard` crate or passing URL in `argv` | Zero new crates; `#fragment` DEK never exposed in OS process table (`ps`/`wmic`) |
| Public transparency | `GET /v1/status` (`Control` rate limit) returning `version`, `uptime_secs`, `credits_enabled`, `active_epochs: [{ kid, expires_at, spki_sha256 }]` + Web UI footer modal | Exposing `/admin/stats` publicly | Zero PII / zero traffic-analysis oracle; lets anyone verify epoch key fingerprints |

## Exact Files to Touch
1. **Relay (`crates/relay`):**
   - `crates/relay/src/handlers.rs`: add `GET /v1/status` (rate-limited under `Control` bucket) returning `{ version, uptime_secs, credits_enabled, active_epochs: [{ kid, expires_at, spki_sha256 }] }`.
   - `crates/relay/tests/`: add integration tests verifying `GET /v1/status` returns `200`, valid `version`/`uptime_secs`, exact `SHA-256` hex fingerprint of active epoch SPKI DER, and zero private admin fields (`active_drops`, `total_bytes`, etc.).
2. **CLI (`crates/cli`):**
   - `crates/cli/src/main.rs`: add `Revoke` subcommand (`nulldrop revoke <TARGET> [--host <HOST>] [--yes]`) and `--copy` flag on `Send`.
   - `crates/cli/src/commands.rs`:
     - Implement `run_revoke`: strictly parse URL or bare `drop_id` (immediately strip `#fragment`, NEVER send or echo `#fragment` in requests/errors/logs — Rule 8), call `DELETE /v1/drops/:id`, clean local resume state via `remove_states_for_drop`.
     - Implement `expand_send_inputs`: if any input path is a directory, recursively collect regular files (bounded depth 32, bounded count `MAX_BUNDLE_FILES`, reject symlinks with a clear error, reject empty directories, sort deterministically by relative path, flatten filenames safely with collision suffixing per ADR-005).
     - Implement `copy_to_clipboard(text: &str)`: pipe via `stdin` to `clip.exe` (Windows), `pbcopy` (macOS), or `wl-copy` / `xclip` / `xsel` (Linux); non-fatal stderr warning on failure.
   - `crates/cli/tests/`: add integration tests for `nulldrop revoke` (URL with `#fragment` stripped + bare `drop_id` + 404 handling + no fragment echo in errors) and `nulldrop send <dir>` (nested files roundtrip, symlink rejection, empty dir rejection).
3. **Web UI (`web/`):**
   - `web/src/api.ts`: add `RelayStatusData` & `getStatus()` calling `GET /v1/status`.
   - `web/src/index.html` & `web/src/styles.css`:
     - Add `#share-url-btn` (`hidden` by default) in `.upload-result__actions`.
     - Add `#revoke-drop-btn` in `.upload-result__footer` and `#receipt-revoked-notice` (`role="status"`).
     - Add subtle footer button `#status-transparency-btn` (`Status & Transparency`) and Paper Manifest modal `#status-modal` showing version, uptime, and active epoch `kid` + `spki_sha256` fingerprints.
     - Preserve exact CSP `<meta>` tag untouched.
   - `web/src/main.ts`:
     - Wire `#revoke-drop-btn` 2-step confirmation (5s timer, cleared on reset/tab switch) -> `client.deleteDrop(lastDropId)` -> immediately wipe `lastShareUrl`, `#share-url`, `#share-url-split`, `#qr-container`, disable Copy/Share/QR/Revoke buttons, show `#receipt-revoked-notice`.
     - Wire `#share-url-btn` (unhidden only if `typeof navigator.share === "function"`) -> `navigator.share({ title: "NullDrop", url })`, ignoring `AbortError`.
     - Wire `#status-transparency-btn` -> fetch `GET /v1/status` and render safe `textContent` rows in `#status-modal` (zero `innerHTML`).
   - `web/src/i18n/{en,zh,hi,es,fr,de,hu}.ts`: add all new keys across all 7 languages with 100% key parity.
   - `web/tests/unit/web.test.mjs` & `web/tests/e2e/nulldrop.spec.ts`: add E2E tests for 2-step Revoke/Burn (verifying `DELETE /v1/drops/:id`, wiped DOM, and `404` on subsequent claim) and `#status-modal` transparency view.
4. **Docs, Harness & Changelog:**
   - `docs/API.md`: document `GET /v1/status`.
   - `harness/phase-27-quick-wins.md` & `CHANGELOG.md` (`[Unreleased]` until release).

## Security Invariants Check
- **Rule 1 & Rule 8:** `nulldrop revoke <url>` MUST strip `#fragment` before any HTTP call and MUST NEVER echo the fragment in stdout/stderr/errors. `--copy` MUST pipe via `stdin`, NEVER `argv`.
- **Symlink safety:** CLI folder send MUST check `fs::symlink_metadata` on every directory and file and refuse symlinks (no symlink-escape exfiltration).
- **Rule 7 & CSP:** Zero `localStorage` changes, zero `sessionStorage`/`IndexedDB`/cookies/service workers, zero `innerHTML`, exact CSP `<meta>` tag untouched.
- **Zero-PII `/v1/status`:** Only public non-identifying metadata (`version`, `uptime_secs`, `credits_enabled`, `active_epochs` public key fingerprints).

## Test / Harness Verification
- `cargo fmt --check`
- `cargo clippy --workspace -- -D warnings`
- `cargo test -p nulldrop-crypto --features wasm`
- `cargo test --workspace`
- `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
- Static Rule 7 / CSP grep across `web/src/**` (0 violations).
- Fresh-session security review against `harness/review-security.md` before tagging `v2.9.0`.
