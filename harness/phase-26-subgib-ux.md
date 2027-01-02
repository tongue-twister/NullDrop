# Phase 26 (`v2.8.0`) — 256 MiB Blind Quota Credits, Simplified Send UX & Opt-In Passbook Auto-Load

## Acceptance Checklist

### 1. Sub-GiB (`256 MiB`) Credit Granularity
- [ ] `CREDIT_UNIT_BYTES = 268_435_456` (`256 MiB` = `0.25 GiB`) across relay, CLI, and web client.
- [ ] `MAX_CREDITS_PER_REQUEST = 64` and `MAX_CREDITS_BODY_BYTES = 48 * 1024` on relay.
- [ ] `MAX_TIER_CREDITS = 1_600` and `MAX_MINT_BODY_BYTES = 640 * 1024` on vending (`verify_claim_auth` runs before body read).
- [ ] Default tiers mint `20` (Plus 5 GiB €1), `100` (Pro 25 GiB €3), `400` (Vault 100 GiB €10), `1_200` (Enterprise 300 GiB €30) credits.
- [ ] `500 MB` upload consumes `2` credits (`0.5 GiB`), leaving `18` credits (`4.5 GiB`) on a `5.0 GiB` pack.
- [ ] `GET /v1/capabilities` advertises `credit_unit_bytes: 268435456` and `max_credits_per_drop: 800` for `100 GiB` licensed cap.

### 2. CLI & Vending Polish
- [ ] `nulldrop credits buy` resolves relative `checkout_url` (leading `/`) against `--vending-url` origin before printing to stderr.
- [ ] `nulldrop credits balance` displays both GiB and credit count (e.g. `5.00 GiB (20 credits)`).
- [ ] Unused `tracing-subscriber` removed from `crates/vending/Cargo.toml`.

### 3. Simplified Web Send UX & Opt-In Passbook Auto-Load
- [ ] Single compact Quota bar (`#credits-section`) showing GiB balance badge, single `Buy quota` CTA, compact `Load` button, and contextual `Download`/`Save`/`Clear` buttons (hidden when balance is 0).
- [ ] `#buy-license-btn` removed; paste `<textarea>` and legacy `ndl1.` input collapsed inside `<details id="quota-advanced-details">` with smart `ndl1.` / `ndc1.` auto-detection.
- [ ] `#diceware-generate-btn` placed inline inside `.password-input-row` next to `#send-password-toggle`.
- [ ] Dragging and dropping a `.ndcredits` file onto `#drop-zone` or `window` loads it into the passbook and NEVER stages it for upload.
- [ ] Opt-in `#credits-remember-checkbox` is unchecked by default (default visit leaves `localStorage.length === 0`); checking stores ONLY validated `ndc1.` passbook text under `"nulldrop_passbook_v1"`, auto-loads on reload, and deletes immediately on uncheck, Clear, or 0 balance.
- [ ] All 7 languages (`en`, `zh`, `hi`, `es`, `fr`, `de`, `hu`) maintain 100% key parity.
- [ ] Zero horizontal overflow at `320×568` viewport; exact CSP `<meta>` tag untouched.

### 4. Security & Verification Gates
- [ ] `cargo fmt --check`
- [ ] `cargo clippy --workspace -- -D warnings`
- [ ] `cargo test -p nulldrop-crypto --features wasm`
- [ ] `cargo test --workspace`
- [ ] `cargo audit --deny warnings`
- [ ] `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
- [ ] Static grep: 0 hits for `sessionStorage`, `indexedDB`, `document.cookie`, `serviceWorker`, `console.`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `style=`; `localStorage` confined solely to the `"nulldrop_passbook_v1"` helper.
- [ ] Fresh-session security review against `harness/review-security.md` before tagging `v2.8.0`.
