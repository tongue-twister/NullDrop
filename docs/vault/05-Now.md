---
title: NullDrop — Current State (Now)
updated: 2027-01-02
baseline: v2.9.0 (Phase 27 — Quick Wins Bundle)
---

# Now

## Shipped
- **`v2.9.0` (Phase 27 — Quick Wins Bundle):**
  - **Sender Burn / Revoke Now:** 2-step `#revoke-drop-btn` on Web UI receipt (`web/src/main.ts`, 5s confirm auto-reset, wipes link/QR/password/countdown DOM) + `nulldrop revoke <url-or-id> [--yes]` (`crates/cli/src/{main.rs,commands.rs}`, strips `#fragment` locally).
  - **Mobile Native Share:** `#share-url-btn` (`navigator.share`) on supported browsers across all 7 locales.
  - **CLI Folder Send & `--copy`:** recursive directory bundling (`expand_send_inputs`, strict symlink & trailing-slash symlink rejection, max depth 32, `MAX_BUNDLE_FILES` cap) and `stdin`-only OS clipboard copy.
  - **Public Epoch Transparency (`GET /v1/status`):** zero-PII status & active epoch `spki_sha256` fingerprints (`crates/relay/src/handlers.rs`, `docs/API.md §3.1.4`) + footer modal wired for both Send and direct `/d/:id` Receive loads.
- **`v2.8.1` (`eb72802`):** post-mint Web UI success screen (`#payment-step-mint-done`), CLI wallet tip, vending demo blind-credit copy, and `scripts/dev-payments.ps1`.
- **`v2.8.0` (`9c4a181`, Phase 26):** `256 MiB` (`0.25 GiB`) blind quota credits, simplified Paper Manifest Send UX, `.ndcredits` drag-and-drop, opt-in `"nulldrop_passbook_v1"` auto-load.

## Open Tech Debt / Deferred
- None.

## Next 3 Priorities
1. **Bump `packaging/` & Install Docs to `v2.9.0`:** After `v2.9.0` GitHub Release finishes, update Scoop, Winget, AUR manifests (`packaging/`), `README.md`, and `docs/INSTALL.md` with verified `SHA256SUMS.txt` hashes.
2. **Upstream Package Manager Submissions:** Submit `v2.9.0` Winget PR (`microsoft/winget-pkgs`) and AUR `nulldrop-bin` package.
3. **`nulldrop.com` Hosted Launch & BTCPay Live Deployment:** Provision VPS + BTCPay Server + `nulldrop vending serve` (see [[private/hosted-nulldrop-com|private notes]]).

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
