---
title: Phase 22 (v2.4.0) — Web UI & UX Polish
status: done
baseline: 833b035 (v2.3.1)
target: v2.4.0
approved: 2026-12-30
---

# Phase 22 (`v2.4.0`) — Web UI & UX Polish

## Goal

Elevate NullDrop's embedded Web UI into a fast, zero-friction, unmistakably trustworthy privacy tool while preserving its signature **Paper Manifest** editorial aesthetic, strict CSP, zero-dependency single-binary footprint, and **100% Rule 7 compliance** (zero browser storage, zero cookies, zero console logging, zero `innerHTML`, zero external assets).

## Non-Goals

- Zero changes to wire format (`docs/FORMAT.md`), relay HTTP API (`docs/API.md`), or Rust crates (`crates/**`).
- Zero new npm packages or Rust crates (`web/package-lock.json` and `Cargo.lock` untouched).
- No theme persistence in `localStorage` / `sessionStorage` / cookies (Rule 7).
- No hiding `#send-password` / `#diceware-generate-btn` / `#omit-filename-checkbox` behind a closed `<details>` (preserves existing Playwright E2E selectors and one-click discoverability).

## Locked Decisions (Human-Approved 2026-12-30)

| Decision | Choice | Rejected Alternative | Reason |
| :--- | :--- | :--- | :--- |
| Theme toggle storage | Strictly in-memory `html[data-theme="light"\|"dark"]` (defaults to `prefers-color-scheme`) | `localStorage` / cookie persistence | Preserves Rule 7 zero-browser-storage invariant (verified by Playwright E2E). |
| Receive tab entry point | Local-only same-origin link input (`#receive-link-form`) parsing fragment in-browser | Keep dead-end 2-line info card / allow cross-origin relay fetches | Turns Receive tab into a real entry point while preventing accidental cross-origin URL confusion and preserving click-gated `/claim`. |
| Copy CLI command | POSIX single-quote escaped `nulldrop receive '<url>'` (`'` → `'\''`), never embedding password | Raw unquoted URL or embedding `--password` | Prevents shell injection (`#`, `&`, `$()`, backticks, `'`) and never leaks passwords into shell history. |
| Crypto engine badge & ETA | Pause-aware `createThroughputTracker` ETA + `AsyncStreamSealer`/`AsyncStreamOpener.usingWebCrypto()` badge | Static speed string only | Surfaces v2.2 hardware acceleration transparently and prevents post-pause throughput spikes. |

## Exact Files to Touch

- `web/src/styles.css` — `--ok-tint`/`--warn-tint` tokens, `html[data-theme]` overrides, `.theme-toggle`, `.drop-overlay`, upgraded `#drop-zone`, `.btn--copied`, `--warn` accent on `#send-password-warning`, `.progress-telemetry` & `.engine-badge`, `.kdf-progress` animation (respecting `prefers-reduced-motion`), receipt action separation, `#text-preview` top toolbar, `:focus-visible` input fix, mobile touch targets (`320x568` zero overflow).
- `web/src/index.html` — exact CSP meta tag untouched; `#theme-toggle`, nav `aria-current="page"`, `#window-drop-overlay`, `#file-input` `tabindex="-1"`, static inline SVG dropzone icon & paste hint, `#file-add-more-btn` / `#file-clear-all-btn`, `#text-counter`, progress `role="progressbar"` + `#upload-engine-badge` / `#download-engine-badge`, `.kdf-progress`, `#copy-cli-btn`, `#receive-link-form` (`#receive-link-input`, `#receive-link-open-btn`, `#receive-link-error`), `#receive-send-another-btn`, `#text-preview` top toolbar.
- `web/src/main.ts` — in-memory theme toggle, full-window D&D (`dragDepth` + `Files` guard), `Ctrl+V` paste-to-send (focus-guarded outside inputs) + `Ctrl/Cmd+Enter` submit, live text counter, add-more/clear-all file actions, pause-aware `createThroughputTracker` + `formatEta` + `aria-valuenow` + engine badge, `.kdf-progress` toggle, `.btn--copied` feedback, `buildCliReceiveCommand` + `#copy-cli-btn`, 30s live `#receipt-expires` countdown, local same-origin `#receive-link-form` opener (immediate input clear, zero auto-claim), bundle per-row `"Saved"` badge, `#receive-send-another-btn`.
- `web/src/i18n/en.ts` & `web/src/i18n/hu.ts` — 100% compile-time key parity for all new strings.
- `web/tests/unit/web.test.mjs` — unit tests for `buildCliReceiveCommand` shell escaping, `formatEta`, and pause-aware throughput delta.
- `web/tests/e2e/nulldrop.spec.ts` — E2E tests for theme toggle (zero storage + `320x568` zero overflow), `#copy-cli-btn`, `#receive-link-input` (same-origin open + immediate clear + click-gated claim + cross-origin rejection), and crypto engine badge.
- `harness/phase-22-web-ux.md` & `CHANGELOG.md` — Phase 22 acceptance checklist and `## [2.4.0]` entry.

## Protocol / Security Invariants Check

- **Rule 1 & 7:** Zero `localStorage`, `sessionStorage`, `indexedDB`, `document.cookie`, `console.*`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, inline `<script>`, or inline `style=` attributes. Exact CSP meta tag preserved.
- **Fragment & Receive-tab safety:** `#receive-link-input` clears `.value = ""` immediately upon parse, enforces `parsed.origin === window.location.origin`, strips fragment from URL bar via `history.replaceState`, and NEVER calls `POST /v1/drops/:id/claim` until explicit `#claim-btn` click.
- **Clipboard & Shell safety:** `buildCliReceiveCommand` uses strict POSIX single-quote escaping (`'` → `'\''`) and never embeds passwords. Pasted clipboard files stay transient in `selectedFiles` and clear on reset.

## Test / Harness Verification

- `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
- `cargo fmt --check && cargo clippy --workspace -- -D warnings && cargo test --workspace && cargo audit --deny warnings`
- Static Rule 7 / CSP grep across `web/src/**` (0 violations).
- Fresh-session security review against `harness/review-security.md` before bumping versions and tagging `v2.4.0`.
