---
title: NullDrop — Current State (Now)
updated: 2027-01-02
baseline: v2.7.0 (a297669 + Windows clippy fix + packaging bump)
---

# Now

## Shipped
- **`v2.7.0` Windows clippy fix & packaging bump (`8af26d5` + packaging bump):** Gated `is_nulldrop_owned_dir` under `#[cfg(unix)]` (`crates/cli/src/state.rs`); updated Scoop, Winget 1.9.0, AUR manifests (`packaging/`), `README.md`, and `docs/INSTALL.md` to `v2.7.0` with verified `SHA256SUMS.txt` hashes.
- **`v2.7.0` (`a297669`, Phase 25 — RFC 9474 Blind-Signed Quota Credits `ndc1.`):**
  - Core protocol (`crates/vending`, `crates/relay`): monthly RSA-2048 epoch keys (`{data_dir}/epochs/YYYY-MM.pem`, 90d validity, 7d pre-gen), canonical 294 B SPKI `EpochKeyCert` (`ndec1.`), `RSABSSA-SHA384-PSS-Randomized` (`blind-rsa-signatures 0.19` in `vending`, `ring 0.17` in `relay` — 0 new relay crates), monotonic packs (`Plus 5/€1`, `Pro 25/€3`, `Vault 100/€10`, `Enterprise 300/€30`), mutually exclusive `fulfillment_mode`, ephemeral `drop_credit_acks` purged on `?final=true`/`DELETE`, idempotent `POST /v1/drops/:id/credits`, and authenticated `DELETE /admin/epochs/:kid`.
  - Pure-TS Web UI (`web/src/blind_rsa.ts`, zero new npm deps, zero browser storage): explicit-click minting, `choosePreferredEpoch()`, `.ndcredits` passbook, upfront balance check, pay-as-you-stream credits, `beforeunload` warning, non-probing `403 CREDIT_USED` halt across all 7 languages.
  - CLI (`crates/cli`): `nulldrop credits buy|claim|balance` + `send --credits`/`--credits-file` with `0600` atomic wallet & crash-safe `UploadState` resume.
- **`v2.6.3` (`4a19d8d`, Step 0):** PURB wire-size headroom on exact tier boundaries + `#relay-status` header cleanup.

## Open Tech Debt / Deferred
- None.

## Next 3 Priorities
1. **Upstream Package Manager Submissions:** Submit `v2.7.0` Winget PR (`microsoft/winget-pkgs`) and AUR `nulldrop-bin` package from `packaging/`.
2. **`nulldrop.com` Hosted Launch & BTCPay Live Deployment:** Provision VPS + BTCPay Server + `nulldrop vending serve` (see [[private/hosted-nulldrop-com|private notes]]).
3. **Plan Next Feature Roadmap (`v2.8.0+`):** Scope next milestone with `nulldrop-advisor`.

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
