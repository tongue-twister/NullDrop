---
title: Phase 23 (v2.5.0) — Brand Identity, 7-Language i18n, UI Polish & README Overhaul
status: done
baseline: 90c755a (v2.4.0)
target: v2.5.0
approved: 2026-12-30
---

# Phase 23 (`v2.5.0`) — Brand Identity, 7-Language i18n, UI Polish & README Overhaul

## Goal

Give NullDrop a unified, flagship commercial-grade brand identity (**3A Faceted Sealed Drop** pure-vector SVG + Windows `.exe` icon), expand localization to **7 languages** (the top 5 world languages + German + Hungarian), fix the receipt button/QR layout glitch, simplify the Diceware password generator to a single crisp 5-word button, and overhaul `README.md` into a high-trust, scannable landing page with refreshed screenshots.

Executed in **two focused waves** before tagging `v2.5.0`:
- **Wave 23A:** Unified 3A logo (SVG + favicon + Windows `.exe` icon), 7-language i18n (`EN`/`ZH`/`HI`/`ES`/`FR`/`DE`/`HU`), simplified 5-word Diceware generator, and fixed receipt button & QR card layout.
- **Wave 23B (Dedicated GitHub Page Upgrade):** Dedicated copywriting, visual hierarchy, adaptive Light/Dark hero lockups, and refreshed Playwright screenshots for `README.md` (reviewed and refined separately before final release).

## Non-Goals

- Zero changes to wire format (`docs/FORMAT.md`), relay HTTP API (`docs/API.md`), crypto core (`crates/crypto`), relay (`crates/relay`), or license crate (`crates/license`).
- Zero new third-party Rust crates or npm packages (`Cargo.lock` and `web/package-lock.json` untouched except final workspace version bump).
- Zero browser storage (`localStorage`, `sessionStorage`, `IndexedDB`, cookies) for language or theme selection (Rule 7).
- No bundling multi-MB CJK/Devanagari font files into the binary (rely on clean system sans-serif fallback after `IBM Plex Sans`).

## Locked Decisions (Human-Approved 2026-12-30)

| Decision | Choice | Rejected Alternative | Reason |
| :--- | :--- | :--- | :--- |
| Brand logo mark | **3A — Faceted Sealed Drop** pure-vector polygonal SVG (obsidian `#111110`, charcoal `#262624`/`#2E2E2B`, platinum-silver `#E5E4DE`/`#C4C3BD`, zero red dot) + **NullDrop** typeset in clean geometric sans-serif (`IBM Plex Sans` SemiBold) underneath for lockups | Literal waterdrop + `Ø` pun / raster JPEG logo | Pure vector scales cleanly from `16×16` `.ico`/favicon to `512px` GitHub hero with zero blur. |
| Windows `.exe` icon | Embed `crates/cli/assets/nulldrop.ico` (`16, 32, 48, 64, 128, 256px`) via `crates/cli/build.rs` calling MSVC `rc.exe` (graceful no-op if unavailable) | Add `winres`/`embed-resource` build crate | Zero new crates, zero `Cargo.lock` / `FORMAT.md §9` impact, works on GitHub Actions `windows-latest`. |
| Languages (7 total) | **EN** (`en`), **ZH** (`zh`, 中文), **HI** (`hi`, हिन्दी), **ES** (`es`, Español), **FR** (`fr`, Français), **DE** (`de`, Deutsch), **HU** (`hu`, Magyar) via compact header `<select id="lang-select">` | 7 separate header buttons (overflows `320px` mobile) | Covers top 5 world languages + German + Hungarian, 100% compile-time key parity (`Record<MessageKey, string>`), zero mobile overflow, in-memory only (Rule 7). |
| Diceware generator | Remove `#diceware-words-select` (`4/5/6` dropdown); lock to **5 EFF Diceware words** (~64.6 bits entropy) with one clean **Generate passphrase** button | Keep 3-option word-count selector | Eliminates clutter; 5 words + Argon2id (`64 MiB, t=3, p=4`) is the optimal simplicity/security default. |
| Receipt buttons & QR layout | Export actions (`Copy link`, `Copy CLI`, `Hide/Show QR`, `Download QR`) in one clean row; QR framed in a horizontal Paper Manifest sub-card (`Scan on mobile` caption + `Download QR` paired beside QR); `Send another file` (`#send-another-btn`) in its own left-aligned bottom footer bar | Floating `#send-another-btn` on right + unframed QR in empty space | Fixes visual glitch on dark/light themes and narrow viewports. |
| `README.md` overhaul | Executive ~150-line landing page: centered adaptive Light/Dark 3A logo hero + badges + refreshed Light/Dark screenshots + scannable 6-row feature grid + 3-block Quick Start + `<details>` drawers for verbose verification/Docker/Tor/Admin blocks | 310-line dense text wall | High-trust, modern open-source presentation without losing technical depth. |

## Exact Files to Touch

- **Logo & `.exe` Icon:**
  - `web/src/assets/logo.svg`, `web/src/assets/favicon.svg` (pure-vector 3A Faceted Sealed Drop emblem)
  - `docs/assets/logo-light.svg`, `docs/assets/logo-dark.svg` (vertical lockup: 3A emblem + `NullDrop` wordmark underneath in clean geometric sans-serif, adaptive for GitHub light/dark)
  - `crates/cli/assets/nulldrop.ico` (multi-size `16, 32, 48, 64, 128, 256px` rendered from `logo.svg`) + `crates/cli/assets/nulldrop.rc` + `crates/cli/build.rs` (Windows MSVC `rc.exe` embed, zero new crates)
- **Web UI, 7-Language i18n & Polish:**
  - `web/src/i18n/{en.ts,zh.ts,hi.ts,es.ts,fr.ts,de.ts,hu.ts,index.ts}` (all 7 locales implementing `Record<MessageKey, string>`, `detectLang()` supporting all 7 prefixes)
  - `web/src/index.html` (inline 3A SVG brand mark in header, compact `<select id="lang-select">` replacing `#lang-en`/`#lang-hu`, remove `#diceware-words-select`, framed `#qr-wrap` card + dedicated bottom `.upload-result__footer` for `#send-another-btn`, exact CSP `<meta>` untouched)
  - `web/src/styles.css` (brand logo sizing, `.lang-select` styling, clean `.qr-card` horizontal layout, `.upload-result__footer` hairline bar, font stack `"IBM Plex Sans", system-ui, sans-serif` for clean CJK/Devanagari fallback, `320x568` zero overflow)
  - `web/src/main.ts` (`#lang-select` wiring, 5-word fixed Diceware generation, keep all Rule 7 invariants intact)
  - `web/tests/e2e/nulldrop.spec.ts` & `web/tests/unit/web.test.mjs` (update `#lang-en`/`#lang-hu` clicks to `#lang-select`, add E2E/unit coverage for all 7 locales + `320x568` overflow + 5-word Diceware + framed receipt layout)
- **README & Screenshots:**
  - Re-capture `docs/screenshots/{send-light,send-dark,receipt-light,receipt-dark}.png` via Playwright showing the new 3A logo, language picker, simplified password generator, and fixed QR/receipt layout.
  - Overhaul `README.md` into the clean ~150-line landing page with adaptive Light/Dark 3A logo hero, badges, refreshed screenshots, feature grid, Quick Start, and `<details>` drawers.
  - Create `harness/phase-23-brand-i18n.md` and add `## [2.5.0] - 2026-12-30` to `CHANGELOG.md`.

## Protocol / Security Invariants Check

- **Rule 7 & CSP:** Zero `localStorage`, `sessionStorage`, `indexedDB`, `document.cookie`, `console.*`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, inline `<script>`, or inline `style=` attributes. Exact CSP `<meta>` tag preserved.
- **Supply Chain:** Zero new Rust crates or npm packages (`Cargo.lock` and `web/package-lock.json` untouched; `docs/FORMAT.md §9` untouched).

## Test / Harness Verification

- `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
- `cargo fmt --check && cargo clippy --workspace -- -D warnings && cargo test --workspace && cargo audit --deny warnings`
- Static Rule 7 / CSP grep across `web/src/**` (0 violations).
- Fresh-session security review against `harness/review-security.md` before bumping versions and tagging `v2.5.0`.
