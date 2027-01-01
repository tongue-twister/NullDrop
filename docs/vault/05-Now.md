---
title: NullDrop — Current State (Now)
updated: 2027-01-01
baseline: v2.6.3
---

# Now

## Shipped
- **`v2.6.3` (Step 0 — PURB Wire-Size Boundary Hotfix):** Added `exact_purb_wire_v2()` headroom for default paid tiers (`crates/vending/src/config.rs`), `estimateV2WireBytes()` for `#send-upgrade-banner` & `recommendTierForSize()` (`web/src/main.ts`), aligned `PaymentOrderData` (`web/src/api.ts`), and removed redundant `#relay-status` header label (`b31a57d`).
- **`v2.6.2` (`14a7fcc`):** Styled standalone `/buy` pages via static `GET /buy/styles.css` (`style-src 'self'`, Light/Dark Paper Manifest); updated `tokio 1.55.1` and `Dockerfile` `rust:1.101.0-bookworm`.
- **`v2.6.1` (`1abfdff` + packaging `6f072a2`):** Fixed `NULLDROP_PAYMENT_URL` + `--payment-url` in single binary; added zero-JS `/buy` + `/buy/checkout-form` + copyable `ndl1.` demo settlement page.
- **`v2.6.0` (`a95ed66`, Phase 24):** Isolated `crates/vending` (`nulldrop vending serve`), BTCPay Greenfield + loopback demo, relay `/v1/capabilities` payment advertisement, Paper Manifest `#payment-modal` across 7 languages, Docker `--profile payments`, `docs/PAYMENTS.md`.

## Open Tech Debt / Deferred
- None.

## Next 3 Priorities
1. **Phase 25A (`v2.7.0` Core Protocol):** Implement RFC 9474 blind-signed quota credits (`ndc1.`) in `crates/vending` & `crates/relay` per [[03-Specs/v2-7-0-blind-quota-credits|v2.7.0 spec]].
2. **Phase 25B (`v2.7.0` Web & CLI UX):** Pure-TS `web/src/blind_rsa.ts`, `.ndcredits` passbook, CLI `nulldrop credits`, and fresh-session security review.
3. **`nulldrop.com` Hosted Launch & Upstream Packaging:** Submit Winget/AUR manifests and deploy hosted relay + BTCPay vending (see [[private/hosted-nulldrop-com|private notes]]).

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
