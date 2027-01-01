---
title: NullDrop — Current State (Now)
updated: 2027-01-01
baseline: v2.6.1 (1abfdff + packaging bump)
---

# Now

## Shipped
- **`v2.6.1` packaging bump:** Updated Scoop, Winget 1.9.0, AUR manifests (`packaging/`), `README.md`, and `docs/INSTALL.md` to `v2.6.1` with verified `SHA256SUMS.txt` hashes.
- **`v2.6.1` (`1abfdff`, Live-testing hotfix):** Fixed `NULLDROP_PAYMENT_URL` loading + `--payment-url` flag in `load_config_with_file()` / `nulldrop relay serve` / `nulldrop start` (`crates/relay`, `crates/cli`); added zero-JS strict-CSP standalone `GET /buy`, `POST /buy/checkout-form`, and copyable `ndl1.` demo settlement page (`crates/vending`).
- **`v2.6.0` (`a95ed66`, Phase 24 — Integrated Automated Payments & License Vending):**
  - Isolated `crates/vending` (`nulldrop vending serve`) with BTCPay Server Greenfield API + verify-before-parse HMAC webhooks, loopback-only `demo` provider, `vending.db` (`0600`, 50k order cap, 24h auto-purge), fail-closed rate limiter, and zero new third-party crates.
  - Relay `NULLDROP_PAYMENT_URL` + `/v1/capabilities` (`payment_enabled`, `payment_url`); Windows NTFS retry in `save_relay_file`.
  - Paper Manifest `#payment-modal`, smart oversized-file upgrade prompt, `#buy-claim=` fragment strip, and one-click license auto-fill across all 7 languages (`web/src/`).
  - Hardened `vending` service in `docker-compose.yml` (`--profile payments`) and operator guide in `docs/PAYMENTS.md`.
- **`v2.5.0` (`e6a8fc1`, Phase 23):** Pure-vector 3A Faceted Sealed Drop SVG + Windows `.exe` icon, 7-language i18n (`EN`/`ZH`/`HI`/`ES`/`FR`/`DE`/`HU`), 5-word Diceware, framed `.qr-card`, flagship `README.md`.

## Open Tech Debt / Deferred
- None.

## Next 3 Priorities
1. **Upstream Package Manager Submissions:** Submit `v2.6.1` Winget PR (`microsoft/winget-pkgs`) and AUR `nulldrop-bin` package from `packaging/`.
2. **`nulldrop.com` Hosted Launch & BTCPay Live Deployment:** Provision VPS + BTCPay Server + `nulldrop vending serve` (see [[private/hosted-nulldrop-com|private notes]]).
3. **Plan Next Feature Roadmap (`v2.7.0+`):** Scope next milestone with `nulldrop-advisor`.

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
