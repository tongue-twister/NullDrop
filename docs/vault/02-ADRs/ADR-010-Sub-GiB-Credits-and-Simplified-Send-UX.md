---
title: "ADR-010: 256 MiB Blind Credit Granularity, Simplified Send UX & Opt-In Passbook Persistence"
status: accepted
date: 2027-01-02
tags:
  - nulldrop
  - adr
  - credits
  - web-ux
  - privacy
---

# ADR-010: 256 MiB Blind Credit Granularity, Simplified Send UX & Opt-In Passbook Persistence

## Context
Live testing of NullDrop `v2.7.0` (`a297669`) surfaced four real-world usability friction points:
1. **1 GiB credit rounding waste:** `CREDIT_UNIT_BYTES = 1 GiB` rounds a `500 MB` upload up to `1 GiB` (turning a `5 GiB` pack into `4 GiB` instead of `4.5 GiB`).
2. **Send form button clutter:** Showing both `Quota credits (.ndcredits)` + `Buy credits` + a 2-row `<textarea>` AND a separate `License code` + `Buy a license` button AND a standalone `Generate strong passphrase` button made the Send card tall and confusing.
3. **Manual `.ndcredits` re-loading:** Under strict Rule 7 (zero browser storage), browser users had to reload their `.ndcredits` file on every new tab/visit, even though `ndc1.` tokens are blind-signed and unlinkable to payments or drops.
4. **Minor `v2.7.0` polish:** `nulldrop credits buy` printed a relative `checkout_url` (`/buy/demo-checkout/...`) instead of a clickable absolute URL, and `crates/vending/Cargo.toml:28` carried an unused `tracing-subscriber` dependency warning.

## Decision
1. **Sub-GiB credit unit (`256 MiB` = `0.25 GiB`):**
   - Change `CREDIT_UNIT_BYTES` from `1_073_741_824` (`1 GiB`) to **`268_435_456` (`256 MiB`)** across `crates/relay`, `crates/cli`, and `web/src`.
   - Scale default credit packs 4× in token count while keeping exact EUR prices and GiB capacities identical:
     - `Plus`: `20` credits (`5.0 GiB`, €1)
     - `Pro`: `100` credits (`25.0 GiB`, €3)
     - `Vault`: `400` credits (`100.0 GiB`, €10)
     - `Enterprise`: `1_200` credits (`300.0 GiB`, €30)
   - Raise `MAX_TIER_CREDITS` (`700 -> 1_600`) and `MAX_MINT_BODY_BYTES` (`256 KiB -> 640 KiB`) in `crates/vending` (still strictly authenticated-before-body-read).
   - Raise `MAX_CREDITS_PER_REQUEST` (`16 -> 64`, preserving `16 GiB` per attach call) and `MAX_CREDITS_BODY_BYTES` (`16 KiB -> 48 KiB`) in `crates/relay`, `crates/cli`, and `web/src`.
   - Display quota balances and upload costs in **GiB** (e.g., `5.0 GiB` → `4.5 GiB` after a `500 MB` file) across Web UI and CLI so users never do token math.
2. **Simplified Send UI & unified code input:**
   - Replace the two competing quota/license sections with a **single compact Quota bar** showing live GiB balance (e.g., `5.0 GiB available` / `Free tier (100 MiB)`), **one** `Buy quota` button (removing the redundant `#buy-license-btn`), and a compact `Load` button.
   - Support **drag-and-drop `.ndcredits`** anywhere onto the Send dropzone/window (auto-detects `.ndcredits` and loads it into the passbook instead of staging it as an encrypted payload).
   - Collapse manual pasting of `ndc1.` tokens and legacy `ndl1.` single-use licenses into a single `<details>` disclosure (`Paste code or legacy license`) with auto-detection (`ndl1.` → single-use license; `ndc1.` → passbook).
   - Move `Generate passphrase` inline inside the Password input row alongside `Show`.
3. **Narrow, opt-in Rule 7 exception for `.ndcredits` passbook persistence (human-approved 2027-01-02):**
   - Add an opt-in checkbox **"Remember quota in this browser"** (`#credits-remember-checkbox`, **unchecked by default** so default visits remain 100% zero-storage).
   - When checked, store **only** validated `ndc1.` credit token lines under the single literal `localStorage` key `"nulldrop_passbook_v1"`, auto-load them on page startup, auto-update on mint/spend, and `removeItem("nulldrop_passbook_v1")` immediately when unchecked, cleared, or when balance reaches `0`.
   - **Never** store decryption keys, URL fragments, drop IDs, passwords, filenames, or `ndl1.` licenses. `sessionStorage`, `IndexedDB`, cookies, and service workers remain strictly forbidden.

## Alternatives Considered
- **Keep `1 GiB` per credit:** Rejected — wastes up to `~1 GiB` on medium files (e.g. `500 MB` leaves `4.0 GiB` instead of `4.5 GiB`).
- **`100 MiB` (`0.1 GiB`) per credit:** Rejected — `Enterprise (300 GiB)` would require `3,000` RSA blind signatures (~3.5s browser mint + >1 MiB mint body). `256 MiB` (`0.25 GiB`) hits exact `4.5 GiB` on `500 MB` while keeping `Plus` at ~25 ms and `Pro` at ~120 ms.
- **Unconditional `localStorage` persistence:** Rejected — violates NullDrop's privacy-first default for Tor/ephemeral users. Opt-in (unchecked by default) gives repeat clearnet users automatic reload while keeping zero-trace default behavior.

## Consequences
- `v2.8.0` tokens represent `256 MiB` each (`GET /v1/capabilities` advertises `credit_unit_bytes: 268435456`). Because `v2.7.0` is pre-launch (no production credits issued yet), no dual-denomination migration is needed.
- `AGENTS.md` Rule 7 and `docs/THREAT_MODEL.md` must be updated in the Spec-fix step (with human approval already granted on 2027-01-02) to record the narrow opt-in `nulldrop_passbook_v1` exception.
