---
title: "v2.8.0 — 256 MiB Quota Credits, Simplified Send UX & Opt-In Passbook Auto-Load"
status: done
target_version: 2.8.0
adr: "[[02-ADRs/ADR-010-Sub-GiB-Credits-and-Simplified-Send-UX]]"
---

# v2.8.0 — 256 MiB Quota Credits, Simplified Send UX & Opt-In Passbook Auto-Load

## Goal
Make NullDrop's blind quota credits feel effortless and fair in real-world use:
1. Eliminate `1 GiB` rounding waste by switching to **`256 MiB` (`0.25 GiB`)** per blind credit and showing balances/costs in **GiB** (a `500 MB` upload on a `5.0 GiB` pack leaves **`4.5 GiB`**).
2. Declutter the Send card into a calm, single-CTA Paper Manifest layout (one Quota bar, one `Buy quota` button, collapsed smart paste/legacy-license disclosure, inline passphrase button, drag-and-drop `.ndcredits`).
3. Add **opt-in browser passbook persistence** (`localStorage` key `"nulldrop_passbook_v1"`, unchecked by default, `ndc1.` tokens only) so returning users' quota loads automatically.
4. Fold in two small `v2.7.0` polish fixes: absolute clickable `checkout_url` in `nulldrop credits buy`, and removing the unused `tracing-subscriber` dependency in `crates/vending/Cargo.toml`.

## Non-Goals
- No changes to wire format v1/v2 (`crates/crypto/src/format.rs`), AEAD/STREAM crypto, or `crates/license/**`.
- No new Rust crates or npm packages (`Cargo.lock` untouched except internal workspace version bump on release; `web/package-lock.json` untouched).
- No storing of decryption keys, URL fragments, drop IDs, filenames, passwords, or `ndl1.` single-use licenses in any browser storage.
- No change to RFC 9474 `RSABSSA-SHA384-PSS-Randomized` cryptography or monthly epoch key architecture.

## Locked Decisions
| Decision | Choice | Rejected Alternative | Reason |
| :--- | :--- | :--- | :--- |
| Credit denomination | `256 MiB` (`268_435_456 B` = `0.25 GiB`) | `1 GiB` (wastes 500 MB) / `100 MiB` (3,000 sigs for Enterprise) | `500 MB` on `5.0 GiB` leaves `4.5 GiB`; `Plus`=20 (~25 ms), `Pro`=100 (~120 ms) |
| Mint & attach batch caps | `MAX_TIER_CREDITS = 1_600`, `MAX_MINT_BODY_BYTES = 640 KiB`, `MAX_CREDITS_PER_REQUEST = 64`, `MAX_CREDITS_BODY_BYTES = 48 KiB` | Keeping `700` / `256 KiB` / `16` / `16 KiB` | Required so Enterprise (`1,200` tokens = ~414 KiB) mints in 1 request and attach keeps `16 GiB`/call |
| UI quota display | Format balances & costs in `GiB` (e.g. `5.0 GiB`, `4.5 GiB`, `0.25 GiB`) | Raw token counts (`20 credits`) | Users think in GB/GiB, not internal blind-token counts |
| Send UI layout | Single compact Quota bar + one `Buy quota` button + `<details>` smart paste (`ndc1.` + `ndl1.`) + inline `Generate` in Password row | Two separate Credit & License sections + two Buy buttons | Cuts Send card height ~40% and removes confusing duplicate CTAs |
| `.ndcredits` drag-and-drop | Dropping a `.ndcredits` file on the dropzone/window loads it into the passbook | Staging `.ndcredits` as an encrypted upload payload | Prevents accidental leak of user's passbook and gives 1-step loading |
| Opt-in passbook auto-load | `#credits-remember-checkbox` (OFF by default) → `localStorage` key `"nulldrop_passbook_v1"` (`ndc1.` only) | Always-on `localStorage` / zero persistence forever | Preserves zero-trace default for Tor/ephemeral users while giving repeat users auto-load |
| `nulldrop credits buy` URL | Resolve relative `checkout_url` (leading `/`) against `--vending-url` origin before printing | Printing raw `/buy/demo-checkout/...` | Makes printed checkout URL directly clickable in terminal |

## Exact Files to Touch
1. **Normative docs (human-approved 2027-01-02):**
   - `AGENTS.md`: Narrow Rule 7 exception for opt-in `localStorage` key `"nulldrop_passbook_v1"` (`ndc1.` tokens only, unchecked by default).
   - `docs/THREAT_MODEL.md`: Document opt-in `nulldrop_passbook_v1` storage trade-off and `256 MiB` credit unit.
   - `docs/API.md`: Update `credit_unit_bytes` (`268435456`), `MAX_CREDITS_PER_REQUEST` (`64`), `MAX_CREDITS_BODY_BYTES` (`48 KiB`), `MAX_MINT_BODY_BYTES` (`640 KiB`), and default tier credit counts (`20/100/400/1200`).
2. **Vending (`crates/vending`):**
   - `crates/vending/Cargo.toml`: Remove unused `tracing-subscriber = { workspace = true }` (line 28).
   - `crates/vending/src/config.rs`: `MAX_TIER_CREDITS = 1_600`; `default_tiers()` credits `20 / 100 / 400 / 1_200`.
   - `crates/vending/src/handlers.rs`: `MAX_MINT_BODY_BYTES = 640 * 1024`; update `/buy` HTML tier copy to display GiB cleanly.
   - `crates/vending/tests/blind_credits.rs` & `crates/vending/tests/vending_e2e.rs`: Update tier credit counts and add `256 MiB` / high-count mint test.
3. **Relay (`crates/relay`):**
   - `crates/relay/src/credits.rs`: `CREDIT_UNIT_BYTES = 268_435_456` (`256 MiB`), `MAX_CREDITS_PER_REQUEST = 64`; rename/alias `max_units_for_drop_cap`.
   - `crates/relay/src/handlers.rs`: `MAX_CREDITS_BODY_BYTES = 48 * 1024`.
   - `crates/relay/tests/credits.rs`: Update unit/integration expectations for `256 MiB` (`500 MB` → 2 credits; `100 GiB` → `400` / `800` max_credits_per_drop).
4. **CLI (`crates/cli`):**
   - `crates/cli/src/credits_cmd.rs`: `CREDIT_UNIT_BYTES = 268_435_456`, `MAX_CREDITS_PER_REQUEST = 64`; resolve relative `checkout_url` against `--vending-url` origin before printing; display balance in both GiB and credit count (e.g. `5.00 GiB (20 credits)`).
   - `crates/cli/src/http.rs` & `crates/cli/src/commands.rs`: Update default `credit_unit_bytes` (`268_435_456`) and GiB math (`max_units / 4` or `unit_bytes`).
   - `crates/cli/tests/credits.rs`: Update unit/integration tests for `256 MiB` & clickable `checkout_url`.
5. **Web UI (`web/`):**
   - `web/src/blind_rsa.ts`: `CREDIT_UNIT_BYTES = 268_435_456`, `MAX_CREDITS_PER_REQUEST = 64`, add `formatCreditsAsGib(count, unitBytes)` helper.
   - `web/src/api.ts`: Default `credit_unit_bytes: 268_435_456`.
   - `web/src/index.html` & `web/src/styles.css`:
     - Unified compact Quota bar (`#credits-section`) with GiB balance badge, single `Buy quota` button (`#buy-credits-btn`), compact `Load` button, `#credits-remember-checkbox` ("Remember quota in this browser", unchecked by default), and contextual `Save`/`Download`/`Clear` actions (hidden when balance is 0).
     - Remove `#buy-license-btn`. Move paste `<textarea>` + legacy `ndl1.` support into a single collapsed `<details id="quota-advanced-details">` with one smart input (or keep `#license-input` cleanly inside `<details>` for zero test breakage, auto-hiding when collapsed).
     - Move `#generate-passphrase-btn` inline inside `.password-input-row` next to `#send-password-toggle`.
     - Preserve exact CSP `<meta>` tag untouched.
   - `web/src/main.ts`:
     - Encapsulated `loadRememberedCredits()`, `saveRememberedCredits()`, `clearRememberedCredits()` using ONLY `localStorage` key `"nulldrop_passbook_v1"` (wrapped in `try/catch`, storing ONLY validated `ndc1.` lines, zero keys/fragments/URLs/filenames/`ndl1.`).
     - Auto-load on startup if `"nulldrop_passbook_v1"` is present; auto-sync on mint/load/spend; delete key on uncheck, Clear, or 0 balance.
     - Drag-and-drop `.ndcredits` file detection in both dropzone and full-window drop handlers: loads into passbook with confirmation status instead of staging for upload.
     - Smart paste detection: pasting `ndl1.` into the advanced paste box activates single-use license mode; pasting `ndc1.` loads credits.
     - Display all balances & cost estimates in GiB (`5.0 GiB`, `4.5 GiB`, `0.25 GiB`).
   - `web/src/i18n/{en,zh,hi,es,fr,de,hu}.ts`: Add/update all new UI strings across all 7 languages with 100% key parity.
   - `web/tests/unit/web.test.mjs` & `web/tests/e2e/nulldrop.spec.ts`: Update `256 MiB` math, add `500 MB` → `4.5 GiB` test, add `.ndcredits` drag-and-drop test, add opt-in `localStorage` remember/reload/forget test (and verify default visit writes `0` keys to `localStorage`).
6. **Harness & Changelog:**
   - `harness/phase-26-subgib-ux.md` & `CHANGELOG.md` (`[Unreleased]` until release commit).

## Protocol / API Contracts
- `GET /v1/capabilities`: `data.credit_unit_bytes = 268435456` (`256 MiB`); `data.max_credits_per_drop = max_units_for_drop_cap(licensed_max_drop_bytes) * 2` (for `100 GiB` cap: `400 * 2 = 800`).
- `POST /v1/drops` & `POST /v1/drops/:id/credits`: accept `1..=64` `ndc1.` tokens per request (`MAX_CREDITS_BODY_BYTES = 48 KiB`).
- `POST /buy/orders/:id/mint`: accept up to `1_600` blinded messages (`MAX_MINT_BODY_BYTES = 640 KiB`), authenticated via `X-Order-Claim-Secret` BEFORE reading body.
- `ndc1.` token format (442 chars) and `EpochKeyCert` (`ndec1.`) are unchanged.

## Security Invariants Check
- **Rule 1 & Rule 7:** Decryption keys, URL fragments, drop IDs, filenames, passwords, and `ndl1.` licenses MUST NEVER be written to `localStorage` or any storage. `localStorage` is permitted ONLY via the dedicated `"nulldrop_passbook_v1"` helper storing validated `ndc1.` tokens when `#credits-remember-checkbox` is explicitly checked (default: OFF). `sessionStorage`, `IndexedDB`, cookies, and service workers remain 0 hits.
- **No accidental passbook upload:** Dropping a `.ndcredits` file onto the Send dropzone MUST load it into the passbook and MUST NEVER stage it as a file to encrypt/upload.
- **DoS bounds:** `MAX_MINT_BODY_BYTES` (`640 KiB`) is read ONLY after constant-time `X-Order-Claim-Secret` verification; `MAX_CREDITS_BODY_BYTES` (`48 KiB`) remains strictly bounded.
- **Protected boundaries:** `crates/crypto/src/format.rs`, `crates/license/**`, `docs/FORMAT.md §9`, `Cargo.lock` (until release bump), and `web/package-lock.json` remain untouched.

## Test / Harness Verification
- `cargo fmt --check`
- `cargo clippy --workspace -- -D warnings` (zero warnings, including `crates/vending/Cargo.toml`)
- `cargo test --workspace` (including `500 MB` = 2 credits leaving `4.5 GiB` on a `5 GiB` pack)
- `cargo test -p nulldrop-crypto --features wasm`
- `cargo audit --deny warnings`
- `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
- Static grep verifying `sessionStorage`, `indexedDB`, `document.cookie`, `serviceWorker`, `console.`, `innerHTML` = `0` hits in `web/src/`, and `localStorage` appears ONLY inside the `"nulldrop_passbook_v1"` helper.
- Fresh-session security review against `harness/review-security.md` before tagging `v2.8.0`.
