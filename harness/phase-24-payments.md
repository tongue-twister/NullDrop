# Phase 24 (`v2.6.0`) — Integrated Automated Payments & License Vending

## Scope
- Isolated `crates/vending` crate compiled into the single binary as `nulldrop vending serve` (zero new third-party crates).
- Relay `/v1/capabilities` payment advertisement (`NULLDROP_PAYMENT_URL`, `payment_enabled`, `payment_url`).
- Paper Manifest Web UI payment modal, smart oversized-file upgrade prompt, `#buy-claim=` fragment handling, and one-click license auto-fill across all 7 languages (`EN`/`ZH`/`HI`/`ES`/`FR`/`DE`/`HU`).
- Docker Compose `--profile payments` service and operator docs (`docs/PAYMENTS.md`, `docs/HOSTED.md`, `docs/API.md`).

## Acceptance Checklist

### Track 1 — Vending Crate & CLI
- [ ] `crates/vending` enforces `#![forbid(unsafe_code)]` and adds zero new third-party crates to `Cargo.lock`.
- [ ] `nulldrop vending serve` supports `--bind`, `--data-dir`, `--privkey`, `--provider`, `--public-url`, and `--tiers-file` (plus `NULLDROP_VENDING_*` / `NULLDROP_BTCPAY_*` env vars).
- [ ] `POST /buy/webhooks/btcpay` caps raw body at 64 KiB and verifies `BTCPay-Sig` (`sha256=<hex>`) using constant-time `ring::hmac::verify` BEFORE parsing JSON.
- [ ] `InvoiceSettled` mints a valid `ndl1.` Ed25519 license via `nulldrop_license::sign_blob`; duplicate webhooks are strictly idempotent (`WHERE invoice_id = ?3 AND license_blob IS NULL` inside `TransactionBehavior::Immediate`).
- [ ] `GET /buy/orders/:invoice_id` requires `Authorization: Bearer <claim_secret>`, hashes and compares with `subtle::ConstantTimeEq`, and returns `404` on missing/wrong/expired orders.
- [ ] Background sweeper deletes expired orders every 60s; `vending.db` uses WAL mode and `0600` permissions on Unix.
- [ ] `demo` provider hard-refuses startup on any non-loopback bind address.
- [ ] `BtcPayProvider` disables HTTP redirects (`.redirects(0)`) and env proxies (`.try_proxy_from_env(false)`), and validates `checkoutLink` origin.

### Track 2 — Relay Capabilities Advertisement
- [ ] `NULLDROP_PAYMENT_URL` accepts single-slash relative paths (`/buy`), `https://`, and loopback `http://`; rejects `//`, `..`, `?`, `#`, `\`, `javascript:`, `data:`, and non-loopback `http://`.
- [ ] `GET /v1/capabilities` returns `payment_enabled: true` and `payment_url` ONLY when both `license_pubkey` and `payment_url` are set.
- [ ] Zero `privkey.pem`, payment credentials, or billing DB in `crates/relay`.

### Track 3 — Web UI & 7-Language i18n
- [ ] Exact CSP `<meta>` tag in `web/src/index.html` is untouched; zero Rule 7 violations (`localStorage`, `sessionStorage`, `indexedDB`, `document.cookie`, `console.*`, `innerHTML`, inline `<script>`, inline `style=`).
- [ ] All payment UI elements remain hidden when `payment_enabled: false`.
- [ ] Oversized staged files show `#send-upgrade-banner` recommending the smallest fitting tier; clicking opens `#payment-modal` with that tier pre-selected.
- [ ] `#buy-claim=<id>.<secret>` fragment is stripped immediately via `history.replaceState` on load and never written to browser storage.
- [ ] All 7 languages (`en`, `zh`, `hi`, `es`, `fr`, `de`, `hu`) have 100% key parity and zero horizontal overflow at `320×568`.
- [ ] Playwright E2E verifies full checkout -> poll -> auto-fill -> encrypted upload flow.

### Track 4 — Docker & Docs
- [ ] `docker compose --profile payments config` validates cleanly with hardened `vending` service (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `127.0.0.1:8090`).
- [ ] `docs/PAYMENTS.md`, `docs/HOSTED.md`, `docs/API.md`, and `CHANGELOG.md` updated.
- [ ] Fresh-session security review against `harness/review-security.md` passes before version bump & tag.
