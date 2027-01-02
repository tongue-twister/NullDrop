---
title: NullDrop — Current State (Now)
updated: 2027-01-02
baseline: v2.7.0 (Phase 25)
---

# Now

## Shipped
- **`v2.7.0` (Phase 25 — RFC 9474 Blind-Signed Quota Credits `ndc1.`):**
  - Core protocol (`crates/vending`, `crates/relay`): monthly RSA-2048 epoch keys (`{data_dir}/epochs/YYYY-MM.pem`, 90d validity, 7d pre-gen), canonical 294 B SPKI `EpochKeyCert` (`ndec1.`), `RSABSSA-SHA384-PSS-Randomized` (`blind-rsa-signatures 0.19` in `vending`, `ring 0.17` in `relay` — 0 new relay crates), monotonic packs (`Plus 5/€1`, `Pro 25/€3`, `Vault 100/€10`, `Enterprise 300/€30`), mutually exclusive `fulfillment_mode`, ephemeral `drop_credit_acks` purged on `?final=true`/`DELETE`, idempotent `POST /v1/drops/:id/credits`, and authenticated `DELETE /admin/epochs/:kid`.
  - Pure-TS Web UI (`web/src/blind_rsa.ts`, zero new npm deps, zero browser storage): explicit-click minting, `choosePreferredEpoch()`, `.ndcredits` passbook, upfront balance check, pay-as-you-stream credits, `beforeunload` warning, non-probing `403 CREDIT_USED` halt across all 7 languages.
  - CLI (`crates/cli`): `nulldrop credits buy|claim|balance` + `send --credits`/`--credits-file` with `0600` atomic wallet & crash-safe `UploadState` resume.
- **`v2.6.3` (`4a19d8d`, Step 0):** PURB wire-size headroom on exact tier boundaries + `#relay-status` header cleanup.
- **`v2.6.0`–`v2.6.2` (`a95ed66`..`14a7fcc`, Phase 24):** Isolated `crates/vending`, BTCPay Greenfield + loopback demo, Paper Manifest standalone `/buy/styles.css`.

## Open Tech Debt / Deferred
- None.

## Next 3 Priorities
1. **Bump `packaging/` & Docs to `v2.7.0`:** Update Scoop, Winget, AUR manifests and `README.md`/`docs/INSTALL.md` with verified `v2.7.0` `SHA256SUMS.txt` hashes once GitHub Release publishes.
2. **Upstream Package Manager Submissions:** Submit `v2.7.0` Winget PR (`microsoft/winget-pkgs`) and AUR `nulldrop-bin` package from `packaging/`.
3. **`nulldrop.com` Hosted Launch & BTCPay Live Deployment:** Provision VPS + BTCPay Server + `nulldrop vending serve` (see [[private/hosted-nulldrop-com|private notes]]).

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
