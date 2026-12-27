# Phase 12 — Message Polish + Localization (v1.10.0)

## Goal
Improve user-facing error messages with actionable human hints (CLI + web),
add practical `--help` examples to CLI subcommands, localize the web UI to
Hungarian (preserving English as the default with `navigator.language`
auto-detect and an `EN | HU` header toggle), and publish FAQ/troubleshooting
documentation while cleaning up stale docs.

Pure UX polish: no crypto changes, no wire format changes, no relay API or
behavior changes, and zero new runtime dependencies.

## Read first
- `AGENTS.md` (all rules, especially Rules 7, 8, 12)
- `docs/API.md` (§1.3 error codes)
- `crates/cli/src/error.rs`, `crates/cli/src/main.rs`, `crates/cli/src/license_cmd.rs`
- `web/src/main.ts`, `web/src/api.ts`, `web/src/url.ts`, `web/src/index.html`, `web/src/styles.css`

## Deliverables
1. **Documentation (`phase-12.0`):**
   - `docs/FAQ.md`: top 10 user questions + Troubleshooting section.
   - `docs/INSTALL.md`: update `1.3.0` → `1.10.0`, add missing CLI flags and
     relay env vars, replace stale sequential-chunk note, add Common setup
     failures subsection.
   - `README.md`: resolve contradictory license/tier prose, update version
     refs and TTL default (`48 h`), link `docs/FAQ.md`.
   - `CHANGELOG.md`: full `v1.10.0` section.
2. **CLI polish (`phase-12.1`):**
   - `CliError::hint(&self) -> Option<String>` in `crates/cli/src/error.rs`
     covering user-facing relay and local errors (non-oracle for crypto/password
     errors; `None` for `INTERNAL_ERROR`).
   - Optional `hint` field in `JsonErrorDetail` (`skip_serializing_if = "Option::is_none"`).
   - Human-mode `hint: ...` printed on a separate stderr line in `main.rs`.
   - `after_help` `EXAMPLES:` sections on `send`, `receive`, `start`, `cancel`,
     and `license`.
   - Unify `crates/cli/src/license_cmd.rs` error reporting via `CliError`.
   - `crates/cli/tests/polish.rs` covering hints, JSON `hint`, `INTERNAL_ERROR`
     omission, and `--help` examples.
3. **Web i18n + release (`v1.10.0`):**
   - Zero-dep TypeScript i18n modules: `web/src/i18n/en.ts` (`as const`),
     `web/src/i18n/hu.ts` (`Record<MessageKey, string>`), `web/src/i18n/index.ts`
     (`t`, `setLang`, `getLang`, `detectLang`, `hydrate`).
   - `EN | HU` header toggle updating `<html lang>`, zero browser storage.
   - Localized Send / Receive / Unsupported / Banner / Footer + error hints
     (Admin tab stays English-only).
   - Fix dead `/docs/INSTALL.md` link in `web/src/index.html`; bump footer
     version to `v1.10.0`.
   - `web/playwright.config.ts` sets `locale: "en-US"`; add unit + e2e i18n
     tests (`hu-HU` auto-detect + `EN | HU` toggle).
   - Bump `Cargo.toml` and `web/package.json` to `1.10.0` and tag `v1.10.0`.

## Constraints
- Do NOT touch `crates/crypto/**`, `crates/relay/**`, `crates/license/**`,
  `docs/FORMAT.md`, `docs/API.md`, `docs/ABUSE.md`, `docs/THREAT_MODEL.md`,
  `web/package-lock.json`, or `.github/**`.
- Zero browser storage (`localStorage`, `sessionStorage`, `IndexedDB`, cookies)
  and zero `console.*` in `web/src/`.
- Password/crypto error hints remain generic non-oracle.
- Frozen English API error codes (`RATE_LIMITED`, `LICENSE_REQUIRED`, etc.).

## Out of scope
- CLI localization (CLI stays English).
- Translating the operator-only Admin tab.
- Separate web hint DOM element (hints render in existing `#send-error-detail`
  / `#result-error-detail`).

## Done means
- All Rust workspace tests, `clippy`, `fmt --check`, and `cargo audit --deny warnings` pass.
- Web `typecheck`, `build`, unit tests, and Playwright e2e tests pass.
- All grep and `git diff v1.9.0` boundary checks pass.
