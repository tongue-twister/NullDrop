---
title: ADR-009 — RFC 9474 Blind-Signed Fungible Quota Credits (ndc1.)
status: accepted
date: 2027-01-01
---

# ADR-009: RFC 9474 Blind-Signed Fungible Quota Credits (`ndc1.`)

## Context
Single-use `ndl1.` Ed25519 licenses (`max_uses = 1`, ADR-004) prevent cross-drop linking, but uploading a 10 GiB file with a 25 GiB Pro license permanently forfeits the remaining 15 GiB. Tracking a server-side byte balance per license ID would turn licenses into linkable accounts (breaking Threat Model A2/A4). Buyers need to upload across multiple drops until reaching their purchased GB limit without sacrificing cryptographic unlinkability.

## Decision
1. **Primitive (`RSABSSA-SHA384-PSS-Randomized`, RFC 9474):** Adopt 1-round randomized blind RSA-2048 (`e = 65537`, `PSS` `sLen = 48` — required for `ring 0.17` compatibility) for fungible 1 GiB quota credits (`ndc1.<YYYY-MM>.<b64url(64B prepared_msg)>.<b64url(256B sig)>`, 442 chars).
   - `crates/vending` signs via `blind-rsa-signatures = { version = "0.19", default-features = false }` (human-approved `docs/FORMAT.md §9` addition; 0 RustSec advisories; workspace MSRV `1.88`).
   - `crates/relay` verifies natively with existing `ring 0.17` (**0 new relay crates**).
   - `web/` blinds/unblinds in pure TypeScript `BigInt` + WebCrypto `RSA-PSS-SHA384` (**0 new npm packages**, zero browser storage).
2. **Coarse Monthly Epoch Keys (`YYYY-MM`, 90d validity):** Pool all credit packs under 1 monthly RSA-2048 keypair persisted in `{vending_data_dir}/epochs/YYYY-MM.pem` (`0600`, backed up alongside `privkey.pem`). `EpochKeyCert` signs ONLY canonical 294 B `rsa_spki_b64` with `privkey.pem`; `relay` enforces strict DER SPKI→PKCS#1 extraction (**exact 2048-bit odd modulus, `e == 65537`**) and pins in `epoch_keys(kid PRIMARY KEY)` with explicit `/admin` emergency reset only. Both `vending` (`GET /buy/epochs`) and `relay` (`GET /v1/credits/epochs`) publish active keys to mitigate key-tagging (RFC 9576 §5.1).
3. **Idempotent Pay-As-You-Stream Attachment & Ephemeral ACKs:** `POST /v1/drops` (`auth_mode = 'credits'`) attaches `>= ttl_multiplier` credits; `POST /v1/drops/:id/credits` attaches additional credits before crossing each GiB boundary. Nullifiers (`SHA-256("nulldrop/v1/credit-nullifier\0" || kid || "\0" || prepared_msg)`) are stored in `used_credits` with **no `drop_db_key`**. An ephemeral `drop_credit_acks(db_key, nullifier)` table makes lost-ACK retries idempotent on the same `uploading` drop and is purged immediately on `?final=true` or `DELETE`.
4. **Monotonic Volume-Priced Packs & Explicit-Click Minting:** Lock monotonic pack pricing (`Plus 5/€1`, `Pro 25/€3`, `Vault 100/€10`, `Enterprise 300/€30`; `<= 30d = 1 credit/GiB`, `31–90d = 2 credits/GiB`) to eliminate arbitrage. Never auto-mint in a poll loop (prevents dual-tab `409 ALREADY_MINTED` loss under Rule 7); require an explicit user click to mint and download the `.ndcredits` passbook.

## Consequences
- Full **A2 & A4** cryptographic unlinkability across drops and between payment invoices and redemptions.
- Transparently documents two residual caveats in `docs/THREAT_MODEL.md §1.5`: clearnet IP linkability under A2 (Tor fresh circuits recommended) and low-volume monthly epoch `k`-anonymity set size.
- Existing single-use `ndl1.` licenses (`crates/license/**`) remain 100% untouched and backwards-compatible.
