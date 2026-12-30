# Phase 23 — Brand Identity, 7-Language i18n & UI Polish (`v2.5.0`)

Spec: `docs/vault/03-Specs/v2-5-0-brand-i18n-polish.md`
Baseline: `90c755a` (`v2.4.0`)

## Wave 23A Acceptance Checklist

### Unified 3A Faceted Sealed Drop Brand Identity & Windows `.exe` Icon
- [ ] Pure-vector polygonal 3A Faceted Sealed Drop SVG (`viewBox="0 0 100 100"`, obsidian `#111110`, charcoal `#262624`/`#2E2E2B`, platinum-silver `#E5E4DE`/`#D4D3CD`/`#C8C7C1`/`#B8B7B1`, zero gradients, zero red dots, exact bilateral symmetry) saved to `web/src/assets/logo.svg` and `web/src/assets/favicon.svg`.
- [ ] Inline `<svg class="brand-mark">` (`22×22`) embedded in `.app-header__brand` in `web/src/index.html`.
- [ ] Multi-resolution `crates/cli/assets/nulldrop.ico` (`16, 32, 48, 64, 128, 256px` RGBA PNG-in-ICO rendered directly from `web/src/assets/logo.svg`) and `crates/cli/assets/nulldrop.rc` (`1 ICON "nulldrop.ico"`) committed with zero temporary scripts left in repo.
- [ ] `crates/cli/build.rs` embeds `nulldrop.res` via MSVC `rc.exe` on `windows` + `msvc` targets with graceful `cargo:warning` fallback and zero new crates (`Cargo.lock` untouched).

### 7-Language i18n (`EN`, `ZH`, `HI`, `ES`, `FR`, `DE`, `HU`)
- [ ] `web/src/i18n/{en,zh,hi,es,fr,de,hu}.ts` all implement `Record<MessageKey, string>` with 100% compile-time and unit-test key parity.
- [ ] `web/src/i18n/index.ts` registers all 7 locales and auto-detects via `navigator.language` prefix in memory only (Rule 7).
- [ ] Compact `<select id="lang-select" class="lang-select">` replaces `#lang-en`/`#lang-hu`, causing zero horizontal overflow at `320×568` across all 7 languages.
- [ ] `--font-ui` falls back cleanly to `system-ui, -apple-system, sans-serif` after `IBM Plex Sans` for CJK and Devanagari rendering without bundling multi-MB fonts.

### Simplified 5-Word Diceware & Fixed Receipt/QR Layout
- [ ] `#diceware-words-select` and its label removed; `#diceware-generate-btn` generates 5 EFF Diceware words (~65 bits entropy).
- [ ] `.upload-result__actions` contains `#copy-url-btn`, `#copy-cli-btn`, `#toggle-qr-btn`, and `#download-qr-btn`.
- [ ] `#send-another-btn` moved to dedicated left-aligned `.upload-result__footer` hairline footer bar.
- [ ] `#qr-wrap` styled as a framed horizontal `.qr-card` with `#qr-container` on the left and `"Scan to open on mobile"` + conditional `#qr-pw-caption` on the right.

### Verification Gates (Wave 23A)
- [ ] `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
- [ ] `cargo fmt --check && cargo clippy --workspace -- -D warnings && cargo test --workspace && cargo audit --deny warnings`
- [ ] Static Rule 7 / CSP grep across `web/src/**`: 0 violations; exact CSP `<meta>` tag intact.
- [ ] `git diff Cargo.lock` and `git diff web/package-lock.json` are empty; `README.md` and `docs/screenshots/**` untouched (reserved for Wave 23B).

## Wave 23B (Follow-Up)
- [ ] Adaptive Light/Dark `docs/assets/logo-{light,dark}.svg` lockups, refreshed Playwright screenshots, and executive `README.md` overhaul.
- [ ] Fresh-session security review against `harness/review-security.md` returns `SHIP` before bumping to `v2.5.0`.
