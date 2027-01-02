---
title: NullDrop — Current State (Now)
updated: 2027-01-02
baseline: v2.8.0 (Phase 26)
---

# Now

## Shipped
- **`v2.8.0` (Phase 26 — 256 MiB Blind Quota Credits, Simplified Send UX & Opt-In Passbook Auto-Load):**
  - **256 MiB (`0.25 GiB`) credit granularity** (`crates/relay`, `crates/vending`, `crates/cli`, `web/src/blind_rsa.ts`): `CREDIT_UNIT_BYTES = 268_435_456`, `MAX_CREDITS_PER_REQUEST = 64`, `MAX_CREDITS_BODY_BYTES = 48 KiB`, `MAX_TIER_CREDITS = 1_600`, `MAX_MINT_BODY_BYTES = 640 KiB`; monotonic default packs (`20 / 100 / 400 / 1,200` credits for `5 / 25 / 100 / 300 GiB`); exact non-overshooting PURB unit math.
  - **Simplified Web Send UX & Opt-In Passbook Auto-Load** (`web/src/{index.html,styles.css,main.ts}`, all 7 i18n locales): single compact GiB Quota bar, removed `#buy-license-btn`, collapsed `<details>` smart paste (`ndc1.`/`ndl1.` with mutual-exclusion guard), inline Diceware generator, unified `.ndcredits` isolation across all file entry points, and opt-in `"nulldrop_passbook_v1"` `localStorage` auto-load (default OFF, zero storage on default visit).
  - **CLI & Vending polish:** validated absolute `checkout_url` + sanitized `invoice_id` on stderr (`nulldrop credits buy`), GiB + credit balance display, removed unused `tracing-subscriber` from `crates/vending/Cargo.toml`.
- **`v2.7.0` (`a297669`, Phase 25):** RFC 9474 blind-signed quota credits (`ndc1.`), monthly RSA-2048 epoch keys, pure-TS Web & CLI wallets, Windows clippy fix & `v2.7.0` packaging manifests.

## Open Tech Debt / Deferred
- None.

## Next 3 Priorities
1. **Bump `packaging/` & Install Docs to `v2.8.0`:** After `v2.8.0` GitHub Release finishes, update Scoop, Winget, AUR manifests (`packaging/`), `README.md`, and `docs/INSTALL.md` with verified `SHA256SUMS.txt` hashes.
2. **Upstream Package Manager Submissions:** Submit `v2.8.0` Winget PR (`microsoft/winget-pkgs`) and AUR `nulldrop-bin` package.
3. **`nulldrop.com` Hosted Launch & BTCPay Live Deployment:** Provision VPS + BTCPay Server + `nulldrop vending serve` (see [[private/hosted-nulldrop-com|private notes]]).

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
