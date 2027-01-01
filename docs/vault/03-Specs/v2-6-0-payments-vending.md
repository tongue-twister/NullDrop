---
title: Phase 24 (v2.6.0) — Integrated Automated Payments & License Vending
status: done
baseline: 5be4366 (v2.5.0)
target: v2.6.0
approved: 2027-01-01
---

# Phase 24 (`v2.6.0`) — Integrated Automated Payments & License Vending

## Goal

Build end-to-end automated single-use license purchasing into NullDrop (`crates/vending` + `nulldrop vending serve`, relay `/v1/capabilities` payment advertisement, Paper Manifest Web UI payment modal with smart limit-upgrade prompts & one-click license auto-fill across all 7 languages, Docker `--profile payments`, and `docs/PAYMENTS.md`) with **zero new third-party Rust crates or npm packages**.

## Non-Goals

- No `privkey.pem`, payment credentials, or billing DB inside `crates/relay`.
- No new external Rust crates or npm packages (`docs/FORMAT.md §9`, `crates/crypto/src/format.rs`, `crates/license/**`, `docs/THREAT_MODEL.md`, and `web/package-lock.json` untouched).
- No relaxing the exact CSP `<meta>` tag in `web/src/index.html`.
- No `localStorage`, `sessionStorage`, `IndexedDB`, or cookies for checkout state (Rule 7).
- No buyer accounts, emails, or subscriptions.

## Locked Decisions (Human-Approved 2027-01-01)

| Decision | Choice | Rejected Alternative | Reason |
| :--- | :--- | :--- | :--- |
| Vending architecture | Isolated `crates/vending` crate compiled into single binary as `nulldrop vending serve` (zero new crates) | Embed `privkey.pem` & webhooks inside `crates/relay` | Enforces strict key/DB isolation (relay holds `pubkey.txt` only) while preserving single-binary distribution. |
| Payment providers | Production **BTCPay Server** Greenfield API + constant-time `BTCPay-Sig` HMAC webhooks, plus loopback-only opt-in `demo` provider | Hardcoded Stripe or untested BTCPay-only | Non-custodial, zero-PII production path + instant 30-second local E2E testing on loopback. |
| Default tiers | Configurable `--tiers-file` defaulting to Plus €1 (5 GiB/7d), Pro €3 (25 GiB/30d), Vault €10 (50 GiB/90d), Enterprise €30 (100 GiB/90d) | Hardcoded non-editable prices | Operators can adjust currencies, prices, and limits without recompiling. |
| Same-origin CSP & redirect hygiene | Reverse-proxy `/buy/*` -> `127.0.0.1:8090` (`connect-src 'self'`), return `claim_secret` via `#buy-claim=<id>.<secret>` fragment stripped immediately via `history.replaceState` | Query-string tokens or relaxed CSP `connect-src` | Keeps `claim_secret` out of proxy logs/Referer and leaves CSP untouched. |

## Exact Files to Touch

- **Workspace & Vending Engine:** `Cargo.toml` (add `"crates/vending"` member), `crates/vending/Cargo.toml`, `crates/vending/src/{lib.rs,config.rs,store.rs,provider.rs,handlers.rs,ratelimit.rs}`, `crates/vending/tests/vending_e2e.rs`
- **CLI Subcommand:** `crates/cli/Cargo.toml` (internal `nulldrop-vending` path dep), `crates/cli/src/main.rs` (`nulldrop vending serve`)
- **Relay Advertisement:** `crates/relay/src/{config.rs,handlers.rs}` (`NULLDROP_PAYMENT_URL` validated strictly; `payment_enabled` & `payment_url` in `/v1/capabilities`)
- **Web UI (7 languages, Rule 7 compliant):** `web/src/{api.ts,index.html,styles.css,main.ts}`, `web/src/i18n/{en,zh,hi,es,fr,de,hu}.ts`, `web/tests/unit/web.test.mjs`, `web/tests/e2e/nulldrop.spec.ts`
- **Containers & Docs:** `docker-compose.yml` (`--profile payments`), `docs/PAYMENTS.md`, `docs/HOSTED.md`, `docs/API.md`, `harness/phase-24-payments.md`, `CHANGELOG.md`

## Protocol / Security Invariants Check

- **Webhook HMAC verify-before-parse:** `POST /buy/webhooks/btcpay` caps raw body at 64 KiB and verifies `BTCPay-Sig` with `ring::hmac::verify` BEFORE JSON parsing.
- **Idempotency & 24h auto-purge:** `UPDATE orders SET status = 'paid', license_blob = ?1, expires_at = ?2 WHERE invoice_id = ?3 AND license_blob IS NULL` inside `TransactionBehavior::Immediate`; background sweeper deletes expired orders every 60s.
- **Constant-time claim auth & fragment stripping:** `claim_secret` (32-byte CSPRNG) stored only as domain-separated `SHA-256`, compared via `subtle::ConstantTimeEq`, returned on redirect only in `#buy-claim=` fragment (stripped via `history.replaceState`), never in `localStorage`/cookies/logs.
- **Open-redirect & XSS prevention:** `NULLDROP_PAYMENT_URL` rejects `javascript:`/`data:`/`//`; `checkout_url` validated against configured provider origin (`https://` or loopback `http://` for demo); all DOM updates strictly via `createElement` + `textContent`; exact CSP meta tag preserved.
- **`demo` provider safety:** Hard-refuses startup unless `bind` resolves strictly to loopback (`127.0.0.1` / `[::1]`).

## Test / Harness Verification

- `cargo fmt --check && cargo clippy --workspace -- -D warnings && cargo test --workspace && cargo test -p nulldrop-vending && cargo test -p nulldrop-crypto --features wasm && cargo audit --deny warnings`
- `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
- `docker compose --profile payments config`
- Static Rule 7 / CSP grep across `web/src/**` (0 violations).
- Fresh-session security review against `harness/review-security.md` before bumping versions and tagging `v2.6.0`.
