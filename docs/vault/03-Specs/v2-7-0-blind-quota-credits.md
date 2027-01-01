---
title: Phase 25 (v2.7.0) — RFC 9474 Blind-Signed Quota Credits & v2.6.3 PURB Hotfix
status: active
baseline: b31a57d (v2.6.2+)
target: v2.6.3 (Step 0) + v2.7.0 (Phase 25A & 25B)
approved: 2027-01-01
---

# Phase 25 (`v2.7.0`) — RFC 9474 Blind-Signed Quota Credits (`ndc1.`)

## Goal

Allow buyers to spend purchased upload capacity across multiple independent drops until their balance reaches zero, while preserving full **A2 & A4** cryptographic unlinkability, Rule 7 zero browser storage, ADR-008 key/DB separation, and zero new dependencies on `crates/relay` or `web/`.

Executed in 3 clean stages:
- **Step 0 (`v2.6.3` Hotfix):** Fix the pre-existing `v2.6.2` PURB wire-size mismatch across both free tier (`100 MiB`) and paid tiers (`5/25/50/100 GiB`), plus align `web/src/api.ts` `PaymentOrderData`.
- **Phase 25A (`v2.7.0` Core Protocol):** Normative docs (`FORMAT.md §9`, `THREAT_MODEL.md §1.5`, `API.md`), `crates/vending` monthly RSA-2048 epoch keys + `/buy/epochs` + `/buy/orders/:id/mint`, `crates/relay` `ring 0.17` verifier + `GET /v1/credits/epochs` + `POST /v1/drops` (`credits`) + idempotent `POST /v1/drops/:id/credits` + ephemeral `drop_credit_acks`.
- **Phase 25B (`v2.7.0` Web & CLI UX):** Pure-TS `web/src/blind_rsa.ts`, explicit-click minting, `.ndcredits` passbook + upfront balance check + `beforeunload` unsaved warning + non-probing `403 CREDIT_USED` halt across all 7 languages; CLI `nulldrop credits buy|claim|balance` + `send --credits` + `UploadState` credit resume; fresh-session security review (`harness/review-security.md`).

## Locked Decisions (Human-Approved 2027-01-01)

| Decision | Choice | Rejected Alternative | Reason |
| :--- | :--- | :--- | :--- |
| Cryptographic primitive | RFC 9474 `RSABSSA-SHA384-PSS-Randomized` (`blind-rsa-signatures 0.19` in `vending`, `ring 0.17` in `relay`, pure-TS `BigInt` + WebCrypto in `web/`) | Non-blind Ed25519 packs or server balance ledger | Full A2 + A4 unlinkability, 0 new relay crates, 0 new npm deps, 0 RustSec advisories, verified 30–146 ms in Chromium/Firefox. |
| MSRV & `FORMAT.md §9` | Approve `blind-rsa-signatures = { version = "0.19", default-features = false }` (39 lockfile entries) + workspace `rust-version = "1.88"` | Stay on MSRV 1.75 | Required by `sha2 0.11.3`; CI & Docker already run `1.100.1`/`1.101.0`. |
| Pack pricing & retention | `<= 30d = 1 credit/GiB`, `31–90d = 2 credits/GiB` (`initial_credits >= ttl_multiplier`); monotonic packs: `Plus 5/€1`, `Pro 25/€3`, `Vault 100/€10`, `Enterprise 300/€30` | Non-monotonic v2.6.2 pricing | Eliminates `4 × Pro (€12)` arbitrage vs Enterprise (€30) and preserves €1/€3/€10/€30 tiers. |
| Lost-ACK & dual-tab safety | Ephemeral `drop_credit_acks` purged on finalization/`DELETE`; explicit-click minting (never auto-mint in poll loop) | Bare `used_credits` or auto-minting in poll loop | Prevents mid-stream `403` upload loss and dual-tab `409 ALREADY_MINTED` loss of paid funds. |

## Protected Boundaries (Human-Approved Scope)

- **Approved to update:** `docs/FORMAT.md §9` (document `blind-rsa-signatures 0.19`), `docs/THREAT_MODEL.md §1.5` (blind credits A4 unlinkability + IP/epoch anonymity-set caveats), `Cargo.lock` (39 entries from `blind-rsa-signatures 0.19`, 0 RustSec advisories).
- **Still untouched:** `crates/crypto/src/format.rs`, `crates/license/**`, `web/package-lock.json`.

## Verification Plan

- `cargo fmt --check && cargo clippy --workspace -- -D warnings && cargo test --workspace && cargo test -p nulldrop-vending && cargo test -p nulldrop-crypto --features wasm && cargo audit --deny warnings`
- `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
- Static Rule 7 / CSP grep across `web/src/**` (0 violations; exact CSP `<meta>` untouched).
- Fresh-session `/boost` security review against `harness/review-security.md` before tagging `v2.7.0`.
