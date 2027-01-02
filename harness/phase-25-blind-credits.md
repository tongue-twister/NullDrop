# Phase 25 (`v2.7.0`) — RFC 9474 Blind-Signed Fungible Quota Credits (`ndc1.`)

Spec: `docs/vault/03-Specs/v2-7-0-blind-quota-credits.md`
ADR: `docs/vault/02-ADRs/ADR-009-RFC9474-Blind-Quota-Credits.md`
Baseline: `4a19d8d` (`v2.6.3`, PURB wire-size headroom fix)

## Scope
- **Phase 25A (Core Protocol, Vending & Relay):** Monthly RSA-2048 epoch keys (`epochs/YYYY-MM.pem`, `0600`), RFC 9474 `RSABSSA-SHA384-PSS-Randomized` blind signing in `crates/vending` (`blind-rsa-signatures 0.19`), `ring 0.17` credit verification & strict SPKI→PKCS#1 extraction in `crates/relay` (zero new relay crates), pay-as-you-stream `POST /v1/drops` + `POST /v1/drops/:id/credits` with ephemeral `drop_credit_acks`, monotonic credit packs (`Plus 5/€1`, `Pro 25/€3`, `Vault 100/€10`, `Enterprise 300/€30`), `DELETE /admin/epochs/:kid`, and normative docs (`docs/FORMAT.md §9`, `docs/THREAT_MODEL.md §1.5`, `docs/API.md`, `docs/PAYMENTS.md`).
- **Phase 25B Track 1 (Web Client):** Pure-TS `web/src/blind_rsa.ts` (`BigInt` + WebCrypto `RSA-PSS-SHA384`, zero new npm deps), explicit-click minting (`#payment-step-mint`), in-memory `.ndcredits` passbook, pay-as-you-stream GiB attachment, `beforeunload` unsaved-credits guard, non-probing `403 CREDIT_USED` halt, and 7-language i18n parity (`en`, `zh`, `hi`, `es`, `fr`, `de`, `hu`).
- **Phase 25B Track 2 (CLI Client):** Pure-safe-Rust `ring`/`sha2` RFC 9474 blinding/unblinding (`#![forbid(unsafe_code)]`, zero new CLI crates), `nulldrop credits buy|claim|balance`, `nulldrop send --credits` / `--credits-file` with pay-as-you-stream boundary attachment, `0600` `.ndcredits` wallet + `PendingMintState` + `UploadState` crash-safe `in_flight_credits` resume, and strict Rule 8 / Rule 9 Tor enforcement.

---

## Acceptance Checklist

### Phase 25A — Vending Blind Signer & Relay Verifier
- [ ] `crates/vending` manages monthly RSA-2048 (`e = 65537`, 90d validity, 7d pre-generation) epoch keys in `{data_dir}/epochs/YYYY-MM.pem` (`0600`), signs `EpochKeyCert` (`ndec1.`) over canonical 294 B `rsa_spki_b64` with `privkey.pem`, and exposes `GET /buy/epochs` (`Cache-Control: no-store`).
- [ ] `POST /buy/orders/:invoice_id/mint` requires `Authorization: Bearer <claim_secret>` (constant-time `subtle::ConstantTimeEq`), checks `status == "paid"` (`409 ORDER_NOT_PAID`), enforces `blinded_messages.len() == order.units` (`400 INVALID_COUNT`) and `1 < m < n` with no intra-batch duplicates (`400 INVALID_BLINDED_MESSAGE`), signs via `RSABSSA-SHA384-PSS-Randomized`, and handles idempotent retries (`200` on identical `(kid, blinded_messages)` hash; `409 ALREADY_MINTED` on mismatch).
- [ ] `GET /v1/capabilities` advertises `credits_enabled`, `credit_unit_bytes` (`1_073_741_824`), `max_credits_per_drop`, and `credit_ttl_long_multiplier` (`2`).
- [ ] `GET /v1/credits/epochs` exposes active pinned relay epoch keys (`kid`, `spki_sha256`, `expires_at`) for RFC 9576 §5.1 key-tagging auditability.
- [ ] `crates/relay` enforces canonical 294 B RSA-2048 SPKI→270 B PKCS#1 extraction (exact 2048-bit odd modulus, `e == 65537`), pins `epoch_keys(kid PRIMARY KEY)` without silent overwrite (`DELETE /admin/epochs/:kid` only), and verifies `ndc1.` signatures via `ring::signature::RSA_PSS_2048_8192_SHA384`.
- [ ] `POST /v1/drops` (`credits` mutually exclusive with `license`) enforces `credits.len() >= ttl_multiplier` (`<= 30d` = 1×, `31–90d` = 2×), caps at `1..=16` per request, and sets `max_drop_bytes = exact_purb_wire_v2(effective_gib * 1_073_741_824)`.
- [ ] `POST /v1/drops/:id/credits` (120/min, 600/hr bucket; 16 KiB body cap; 10s read timeout) requires `state == "uploading"` (`409 DROP_FINALIZED`), makes same-drop lost-ACK retries idempotent via ephemeral `drop_credit_acks(db_key, nullifier)`, and rolls back mixed fresh+spent batches atomically (`403 CREDIT_USED`).
- [ ] `used_credits` stores only `SHA-256("nulldrop/v1/credit-nullifier\0" || kid || "\0" || prepared_msg)` with **no `drop_db_key` column**; `drop_credit_acks` is purged on `?final=true` and `DELETE`.

### Phase 25B Track 1 — Web Client (`web/src/**`)
- [ ] `web/src/blind_rsa.ts` implements `RSABSSA-SHA384-PSS-Randomized` in pure TypeScript (`BigInt` + `crypto.subtle` SHA-384 & `RSA-PSS` `saltLength: 48`; zero WebCrypto `Ed25519` calls, zero new npm packages).
- [ ] Canonical 294 B SPKI DER parser accepts valid RSA-2048 `e = 65537` keys and rejects 3072-bit, even-modulus, and non-65537 exponent keys; cross-checks `GET /buy/epochs` `spki_sha256` against `GET /v1/credits/epochs`.
- [ ] Payment modal never auto-mints inside a poll loop: when `credits_enabled` and `status == "paid"`, routes to explicit-click `#payment-mint-btn` (**"Payment Confirmed — Mint & Download Passbook"**), handles `#buy-claim=` redirect cleanly (including `409 ALREADY_MINTED` feedback), and preserves `(secrets, randomizers, rInvs, blindedMessages)` in JS memory for idempotent retries.
- [ ] In-memory `.ndcredits` passbook supports file input (`#credits-file-input`), optional Chromium File System Access handle save (`#save-credits-inplace-btn`), and paste (`#credits-paste-input`), mutually exclusive with `ndl1.` license.
- [ ] Upfront local balance check (`wallet.length >= creditsRequired(wireBytes, ttlSecs)`) runs before `POST /v1/pow/challenge` and `POST /v1/drops`; initial `>= ttl_multiplier` credits attach on `POST /v1/drops`; additional batches (`<= 16` credits, `<= 1` unpinned `kid` per request) attach via `POST /v1/drops/:id/credits` before crossing each `1 GiB` wire boundary and are removed from memory immediately on `200 OK`.
- [ ] Receipt and post-mint UI show prominent **"Download Remaining X GiB Passbook (.ndcredits)"** CTA (`#download-remaining-credits-btn`) and trigger `beforeunload` warning when `remainingCredits.length > 0 && hasUnsavedCredits`.
- [ ] `403 CREDIT_USED` halts immediately without auto-skipping, displays a privacy warning advising a fresh Tor circuit, and requires explicit user opt-in before removing/skipping the spent credit.
- [ ] All 7 languages (`en`, `zh`, `hi`, `es`, `fr`, `de`, `hu`) pass `Record<MessageKey, string>` compile-time & unit-test key parity; zero horizontal overflow at `320×568`.

### Phase 25B Track 2 — CLI Client (`crates/cli/src/**`)
- [ ] `crates/cli` implements RFC 9474 blinding/unblinding in pure safe Rust (`#![forbid(unsafe_code)]`, `ring` + `sha2`) with zero new entries in `Cargo.lock` or `crates/cli/Cargo.toml`.
- [ ] `nulldrop credits buy --vending-url <URL> --tier <plus|pro|vault|enterprise>` normalizes optional `/buy` suffix, persists `0600` `PendingMintState` (unlinked on completion), prints `invoice_id` and `checkout_url` before polling (never printing `claim_secret`), mints, unblinds, verifies `EpochKeyCert` (when `--pubkey`/`NULLDROP_LICENSE_PUBKEY` provided) and RSA-PSS signatures, and atomically appends to `0600` `.ndcredits` wallet (`O_NOFOLLOW` + `create_new` + `sync_all` + `rename`).
- [ ] `nulldrop credits claim --vending-url <URL> --invoice <ID> [--secret | --secret-stdin]` resumes or completes minting into the `0600` wallet; `nulldrop credits balance` prints unspent credit count, GiB capacity, and per-epoch counts offline with zero network requests.
- [ ] `nulldrop send --credits` / `--credits-file <PATH>` (mutually exclusive with `--license` and `--separate`; supports single-file, bundle, and `--stdin`) performs upfront local balance check, attaches initial `ttl_multiplier` credits on `POST /v1/drops`, and attaches subsequent `<= 16`-credit batches (`<= 1` unpinned `kid` per request) on the main upload thread before crossing each `1 GiB` wire boundary.
- [ ] `UploadState` persists `credits_mode`, `credits_attached`, `ttl_multiplier`, `current_max_drop_bytes`, `in_flight_credits`, and `credits_wallet_path` (`0600`); resume rejects mismatched credit/non-credit modes, subtracts `credits_attached` during balance check, replays `in_flight_credits` idempotently, atomically prunes spent tokens on ACK, and clears `in_flight_credits` on `4xx != 429` before halting.
- [ ] `403 CREDIT_USED` halts without probing other credits and advises a fresh Tor circuit; Tor mode (`--tor`, `--tor-proxy`, `NULLDROP_TOR_PROXY`) routes all relay and vending HTTP traffic strictly through `socks5h://` with zero fallback and rejects `.onion` outside Tor mode (Rule 9).

---

## Threat-Model & Security Invariants
1. **A2 & A4 Cryptographic Unlinkability:** Vending signs only blinded messages; relay stores only nullifiers (`SHA-256("nulldrop/v1/credit-nullifier\0" || kid || "\0" || prepared_msg)`) in `used_credits` with no `drop_db_key`, and purges `drop_credit_acks` on `?final=true` / `DELETE`.
2. **No Auto-Skip Probing on `403 CREDIT_USED`:** Both Web and CLI halt immediately on `403 CREDIT_USED` without trying subsequent tokens, preventing same-IP/same-drop probing linkability across drops.
3. **Explicit-Click Minting:** Web never calls `POST /buy/orders/:id/mint` inside a background poll timer, preventing dual-tab `409 ALREADY_MINTED` loss of paid credits under zero browser storage.
4. **Rule 7 (Web Zero Storage & Strict CSP):** Zero `localStorage`, `sessionStorage`, `IndexedDB`, `document.cookie`, service worker, `console.*` of secrets/keys/credits, `innerHTML`, `eval`, inline `<script>`, or inline `style=`. Exact CSP `<meta>` tag in `web/src/index.html` preserved.
5. **Rule 8 & Rule 9 (CLI Atomic `0600` State & Tor Fail-Closed):** All HTTP URLs strip/reject fragments; no `--verbose`; no secret/fragment echo in errors; `0600` files created atomically (`O_NOFOLLOW` + `create_new` + `sync_all` + `rename`); Tor mode routes vending + relay via `socks5h://` only.
6. **Multi-Epoch Batching (`<= 1` Unpinned `kid`):** Clients group credit batches so each `POST /v1/drops` or `POST /v1/drops/:id/credits` sends at most one unpinned epoch `kid` alongside one `epoch_cert`, and cross-check vending vs relay `spki_sha256` against key-tagging.
7. **Preservation Boundaries:** `crates/crypto/src/format.rs`, `crates/license/**`, `web/package-lock.json`, and existing single-use `ndl1.` license flows remain intact and backwards-compatible.

---

## Verification Gates & Commands

1. **Rust formatting, linting, tests, and supply-chain audit:**
   - `cargo fmt --check`
   - `cargo clippy --workspace -- -D warnings`
   - `cargo test --workspace`
   - `cargo test -p nulldrop-vending`
   - `cargo test -p nulldrop-crypto --features wasm`
   - `cargo audit --deny warnings`
2. **WASM & Web build, unit tests, and Playwright E2E:**
   - `wasm-pack build crates/crypto --target web --features wasm`
   - `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
3. **Static Rule 7 & CSP verification across `web/src/**`:**
   - Verify zero matches for `localStorage`, `sessionStorage`, `indexedDB`, `document.cookie`, `innerHTML`, `eval(`, `new Function`, inline `<script>`, inline `style=`, and WebCrypto `Ed25519`.
   - Verify exact CSP `<meta>` tag in `web/src/index.html` is untouched.
4. **Fresh-session security review:**
   - Run a fresh-session audit against `harness/review-security.md` covering `crates/vending/**`, `crates/relay/**`, `crates/cli/**`, and `web/src/**` before tagging `v2.7.0`.
