---
title: NullDrop — Current State (Now)
updated: 2027-01-01
baseline: v2.6.2
---

# Now

## Shipped
- **`v2.6.2` (Standalone `/buy` Paper Manifest styling + deps):** Styled `GET /buy`, `GET /buy/demo-checkout/:id`, and `POST /buy/demo-settle/:id` via static `GET /buy/styles.css` (`style-src 'self'`, `script-src 'none'`, Light/Dark Paper Manifest tokens); updated `tokio` to `1.55.1` and `Dockerfile` to `rust:1.101.0-bookworm`.
- **`v2.6.1` (`1abfdff` + packaging `6f072a2`):** Fixed `NULLDROP_PAYMENT_URL` loading + `--payment-url` flag in `load_config_with_file()` / `nulldrop relay serve` / `nulldrop start`; added zero-JS standalone `GET /buy`, `POST /buy/checkout-form`, and copyable `ndl1.` demo settlement page; bumped Scoop/Winget/AUR manifests and install docs to `v2.6.1`.
- **`v2.6.0` (`a95ed66`, Phase 24 — Integrated Automated Payments & License Vending):** Isolated `crates/vending` (`nulldrop vending serve`), BTCPay Greenfield + loopback demo, relay `/v1/capabilities` payment advertisement, Paper Manifest `#payment-modal` + smart upgrade banner across 7 languages, Docker `--profile payments`, `docs/PAYMENTS.md`.
- **`v2.5.0` (`e6a8fc1`, Phase 23):** 3A Faceted Sealed Drop SVG + Windows `.exe` icon, 7-language i18n, 5-word Diceware, framed `.qr-card`, flagship `README.md`.

## Open Tech Debt / Deferred
- None.

## Next 3 Priorities
1. **Bump `packaging/` & Docs to `v2.6.2`:** Update Scoop, Winget, AUR manifests and `README.md`/`docs/INSTALL.md` with verified `v2.6.2` `SHA256SUMS.txt` hashes once GitHub Release publishes.
2. **Upstream Package Manager Submissions:** Submit Winget PR (`microsoft/winget-pkgs`) and AUR `nulldrop-bin` package from `packaging/`.
3. **`nulldrop.com` Hosted Launch & BTCPay Live Deployment:** Provision VPS + BTCPay Server + `nulldrop vending serve` (see [[private/hosted-nulldrop-com|private notes]]).

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
