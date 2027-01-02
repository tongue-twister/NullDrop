---
title: NullDrop — Current State (Now)
updated: 2027-01-02
baseline: v2.8.1 (Phase 26 + post-mint UX polish)
---

# Now

## Shipped
- **`v2.8.1` (Zero-Friction Credit UX Polish & Local Preview):**
  - Post-mint Web UI success screen (`#payment-step-mint-done` in `web/src/{index.html,styles.css,main.ts}`, all 7 locales): shows loaded GiB quota, Downloads backup filename + drag-to-restore hint, 1-click opt-in `"Remember quota in this browser"` sync, re-download button, and `"Start uploading →"`.
  - CLI (`crates/cli/src/credits_cmd.rs`): post-mint auto-load & Web UI drag-and-drop tip.
  - Vending demo (`crates/vending/src/handlers.rs`): dedicated blind-credit confirmation copy on `POST /buy/demo-settle/:id` (no misleading `Return to NullDrop` link).
  - Dev helper (`scripts/dev-payments.ps1`): one-command loopback-only same-origin reverse proxy (`127.0.0.1:8085`).
- **`v2.8.0` (`9c4a181` + packaging `390ac96`, Phase 26):** `256 MiB` (`0.25 GiB`) blind quota credits, simplified Paper Manifest Send UX, `.ndcredits` drag-and-drop, opt-in `"nulldrop_passbook_v1"` auto-load, and `v2.8.0` Scoop/Winget/AUR manifests.
- **`v2.7.0` (`a297669`, Phase 25):** RFC 9474 blind-signed quota credits (`ndc1.`), monthly RSA-2048 epoch keys, pure-TS Web & CLI wallets.

## Open Tech Debt / Deferred
- None.

## Next 3 Priorities
1. **Bump `packaging/` & Install Docs to `v2.8.1`:** After `v2.8.1` GitHub Release finishes, update Scoop, Winget, AUR manifests (`packaging/`), `README.md`, and `docs/INSTALL.md` with verified `SHA256SUMS.txt` hashes.
2. **Upstream Package Manager Submissions:** Submit `v2.8.1` Winget PR (`microsoft/winget-pkgs`) and AUR `nulldrop-bin` package.
3. **`nulldrop.com` Hosted Launch & BTCPay Live Deployment:** Provision VPS + BTCPay Server + `nulldrop vending serve` (see [[private/hosted-nulldrop-com|private notes]]).

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
