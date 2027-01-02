# Phase 27 (`v2.9.0`) — Quick Wins Bundle

## Acceptance Checklist

### 1. Relay — Public Epoch Transparency & Live Status (`GET /v1/status`)
- [ ] `GET /v1/status` (rate-limited under `Control` bucket) returns `200 OK` JSON envelope with `version`, `uptime_secs`, `credits_enabled`, and `active_epochs: [{ kid, expires_at, spki_sha256 }]`.
- [ ] Never exposes private operational/admin fields (`active_drops`, `total_bytes`, `db_path`, `data_dir`, `admin_token`, `license_pubkey`).
- [ ] Documented in `docs/API.md` and covered by relay integration test.

### 2. CLI — `nulldrop revoke`, Folder Send & `--copy`
- [ ] `nulldrop revoke <TARGET> [--host <HOST>] [--yes]` accepts a full share URL (strips `#fragment` locally; never sends, logs, or echoes `#fragment` in errors — Rule 8) or a bare `drop_id`, calls `DELETE /v1/drops/:id`, cleans local resume state, and supports `--json` (`{ ok: true, drop_id, revoked: true }`).
- [ ] `nulldrop send ./folder` recursively walks directories via `fs::read_dir` + `fs::symlink_metadata`, refuses symlinks, enforces max depth `32` & `MAX_BUNDLE_FILES`, rejects empty directories, sorts deterministically, and flattens/disambiguates filenames per ADR-005.
- [ ] `nulldrop send --copy` pipes the share URL via `stdin` (never `argv`) to OS clipboard (`clip.exe` / `pbcopy` / `wl-copy` / `xclip` / `xsel`) and emits a non-fatal stderr warning if unavailable.
- [ ] Covered by `crates/cli/tests/quick_wins.rs`.

### 3. Web UI — Burn/Revoke, Mobile Share & Transparency Modal
- [ ] `#revoke-drop-btn` uses 2-click confirmation (5s auto-reset), calls `DELETE /v1/drops/:id`, immediately wipes `lastShareUrl`, `#share-url`, `#share-url-split`, and `#qr-container`, disables action buttons, and displays `#receipt-revoked-notice`.
- [ ] `#share-url-btn` is shown only when `typeof navigator.share === "function"` and silently ignores `AbortError`.
- [ ] `#status-transparency-btn` opens `#status-modal` rendering `GET /v1/status` safely via `textContent` (zero `innerHTML`) with copyable epoch `spki_sha256` fingerprints and zero `320×568` overflow.
- [ ] All 7 i18n locales (`en`, `zh`, `hi`, `es`, `fr`, `de`, `hu`) have 100% key parity.

### 4. Security & Verification Gates
- [ ] `cargo fmt --check`
- [ ] `cargo clippy --workspace -- -D warnings`
- [ ] `cargo test -p nulldrop-crypto --features wasm`
- [ ] `cargo test --workspace`
- [ ] `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
- [ ] Static Rule 7 / CSP grep across `web/src/**`: 0 violations; protected boundaries untouched.
- [ ] Fresh-session security review against `harness/review-security.md` before tagging `v2.9.0`.
