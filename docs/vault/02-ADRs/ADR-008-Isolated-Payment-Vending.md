---
title: ADR-008 — Isolated Payment & License Vending Daemon
status: accepted
date: 2027-01-01
---

# ADR-008: Isolated Payment & License Vending Daemon

## Context
Hosted NullDrop operators need automated payment settlement and single-use `ndl1.` license delivery without compromising the blind-relay threat model (A2/A4), adding third-party supply-chain dependencies, relaxing browser CSP (`connect-src 'self'`), or forcing payment UI onto self-hosted relays.

## Decision
1. **Separate workspace crate (`crates/vending`), single binary (`nulldrop vending serve`):** Build the payment vending engine strictly from existing workspace crates (`axum`, `tokio`, `rusqlite`, `ring`, `ureq`, `nulldrop-license`, `zeroize`, `subtle`, `time`, `serde`, `tracing` — zero new external crates) and run it as an isolated OS process/container on `127.0.0.1:8090`, routed behind Caddy/nginx under `/buy/*`.
2. **Strict cryptographic & DB separation:** The public blind relay (`nulldrop relay serve`) holds ONLY `pubkey.txt` and optional `NULLDROP_PAYMENT_URL` (e.g., `"/buy"`), never `privkey.pem` or payment secrets. The vending daemon holds ONLY `privkey.pem`, payment provider credentials, and its own ephemeral SQLite `vending.db` (auto-purged after 24h; zero buyer PII, zero `drop_id` correlation).
3. **Verify-before-parse & idempotent settlement:** Webhooks verify `BTCPay-Sig` via `ring::hmac::verify` BEFORE JSON parsing, mint `ndl1.` licenses atomically ONCE per `invoice_id` (`WHERE invoice_id = ? AND license_blob IS NULL`), and deliver them only to callers presenting the 32-byte CSPRNG `claim_secret` (stored only as `SHA-256("nulldrop/v1/vending-claim" || secret)` and compared in constant time; passed via `#buy-claim=` URL fragment on redirects so it never hits server logs).
4. **Providers (`btcpay` + loopback-only `demo`):** Ship production BTCPay Server Greenfield API integration plus an explicitly opt-in `demo` provider that hard-refuses non-loopback bind addresses for zero-setup local end-to-end testing.

## Consequences
- Zero new third-party dependencies (`docs/FORMAT.md §9` and `web/package-lock.json` untouched).
- Zero CSP relaxation (same-origin `/buy/*` respects `connect-src 'self'`; external `https://` `payment_url` falls back to a validated external link).
- Self-hosted relays without `NULLDROP_PAYMENT_URL` show zero payment UI.
