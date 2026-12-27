# Phase 13 — Multi-File Upload + Web Pause/Resume (v1.11.0)

## Goal
Add multi-file upload support to both the CLI (`nulldrop send f1 f2 f3`) and
the web UI (up to 20 files per batch, sequential upload with per-file result
rows), plus in-memory pause/resume on transient network failure for single-file
web uploads (with single-attempt `online` auto-resume and zero browser storage).

Pure client polish: no crypto changes, no wire format changes, no relay API or
behavior changes, and zero new runtime dependencies.

## Read first
- `AGENTS.md` (all rules, especially Rules 7, 8, 12)
- `docs/FORMAT.md`, `docs/API.md`, `docs/THREAT_MODEL.md`
- `crates/cli/src/main.rs`, `crates/cli/src/commands.rs`, `crates/cli/src/error.rs`
- `web/src/index.html`, `web/src/main.ts`, `web/src/api.ts`, `web/src/styles.css`, `web/src/i18n/en.ts`, `web/src/i18n/hu.ts`

## Deliverables
1. **Documentation (`phase-13.0`):**
   - `docs/FAQ.md`: add Q11 (multi-file upload) and note in-memory web pause/resume in Q10.
   - `README.md`: mention multi-file usage in CLI and web UI.
   - `CHANGELOG.md`: full `v1.11.0` section.
   - `harness/phase-13-multi-file.md`: this specification.
2. **CLI multi-file (`phase-13.1`):**
   - Variadic `FILE...` positional args on `nulldrop send` (`num_args = 1..`).
   - Sequential upload loop; each file gets a fresh DEK, fresh `StreamSealer`,
     and independent drop.
   - Resolve `--password` / `--password-file` / `--password-stdin` once before
     the loop (stdin read once, zeroized after loop).
   - Reject `--license` when `files.len() > 1` with `EXIT_USAGE` before any
     network call.
   - Suppress terminal QR when `files.len() > 1`.
   - Human mode: one share URL per line on stdout; per-file progress and
     summary on stderr.
   - `--json` mode: 1 file keeps existing flat `SendJsonOut`; 2+ files emit
     `{"ok": bool, "drops": [...]}` with per-file success/error objects.
   - Independent per-file failure handling (continue on error, stop immediately
     on `Interrupted`, exit with worst error code).
   - Integration tests in `crates/cli/tests/multi_file.rs`.
3. **Web multi-file + pause/resume (`release: v1.11.0`):**
   - `#file-input` supports `multiple`; cap at 20 files per batch with inline notice.
   - Disallow multi-file when `capabilities.require_license` is `true` or
     `#license-input` is non-empty (keep first file + show inline notice).
   - Preserve exact single-file DOM IDs (`#file-chip`, `#upload-result`,
     `#share-url`, `#qr-container`) when 1 file is selected.
   - Multi-file result container (`#upload-result-list`, `#upload-result-rows`,
     `#copy-all-links-btn`) with per-file URL, Copy button, and per-row QR.
   - Single-file in-memory pause/resume on network failure (`#upload-pause-banner`,
     `#upload-resume-btn`, `#upload-pause-cancel-btn`), retaining `StreamSealer`,
     DEK, and pending batch in JS memory only; single-attempt `online` event
     auto-resume; lost-ack recovery via `409 CHUNK_OUT_OF_ORDER` (`expected_index`)
     and `409 DROP_FINALIZED`.
   - Refactor `sendFile` to return `expiresAt` per file (remove module-global
     `currentDropExpiresAt`).
   - Full EN + HU i18n strings in `web/src/i18n/en.ts` and `web/src/i18n/hu.ts`.
   - Unit tests in `web/tests/unit/web.test.mjs` and Playwright E2E tests in
     `web/tests/e2e/nulldrop.spec.ts`.
   - Bump `Cargo.toml` and `web/package.json` to `1.11.0` and tag `v1.11.0`.

## Constraints
- Do NOT touch `crates/crypto/**`, `crates/relay/**`, `crates/license/**`,
  `docs/FORMAT.md`, `docs/API.md`, `docs/ABUSE.md`, `docs/THREAT_MODEL.md`,
  `web/package-lock.json`, or `.github/**`.
- Zero browser storage (`localStorage`, `sessionStorage`, `IndexedDB`, cookies)
  and zero `console.*` in `web/src/`.
- No shared crypto state between files in a multi-file batch.

## Out of scope
- Pause/resume for multi-file batches (single-file only).
- New relay `/v1/drops/:id/status` endpoint.
- Web download resume.
- Cross-reload web upload resume (use CLI for resume across restarts).

## Done means
- All Rust workspace tests, `clippy`, `fmt --check`, and `cargo audit --deny warnings` pass.
- Web `typecheck`, `build`, unit tests, and Playwright E2E tests pass.
- All grep and `git diff v1.10.0` boundary checks pass.
