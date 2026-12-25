# Phase 09 — Paid-tier license infrastructure (v1.7.0)

## Task: Add Ed25519-signed single-use licenses, per-drop limits, and capabilities advertisement

### Read first
- `AGENTS.md` (rule 10)
- `docs/FORMAT.md` (§9.2, §9.4, §9.6; §§1–8 unchanged)
- `docs/API.md` (§1.3, §2.1, §3.1.5, §3.2, §4.1, §7)
- `docs/THREAT_MODEL.md` (§1.5 A4, §5, §6)
- `docs/HOSTED.md` (Licenses section)

### Instruction

#### A. License crate (`crates/license`)
- Library (`nulldrop_license`) providing `LicensePayload`, `LicenseError`, `verify_blob`, `parse_blob_unverified`, `sign_blob`, `generate_keypair`, `load_keypair_from_pkcs8_der` (`from_pkcs8_maybe_unchecked`), `pem_to_der`, `decode_pubkey`, and `id_hash`.
- Blob format: `ndl1.<payload_b64>.<sig_b64>` (unpadded base64url).
- Signing input: `b"nulldrop/v1/license\0" || b"ndl1." || payload_b64.as_bytes()`.
- `verify_blob` MUST verify the Ed25519 signature BEFORE base64url-decoding or JSON-parsing `payload_b64`.
- Binary (`nulldrop-license`): `keygen`, `issue` (`--max-ttl`, `--valid-days`), and `check`.

#### B. Relay license validation, per-drop limits, and capabilities
- Config env vars + CLI flags (`nulldrop start`, `nulldrop relay serve`, `relay serve`): `NULLDROP_LICENSE_PUBKEY`, `NULLDROP_REQUIRE_LICENSE`, `NULLDROP_LICENSED_MAX_TTL_SECS` (default `7776000`, range `1..=31536000`).
- Startup validation: reject `require_license=true` without pubkey, reject invalid/all-zero pubkey, reject out-of-range `licensed_max_ttl_secs`.
- SQLite migration in `Store::open`: idempotent `ALTER TABLE drops ADD COLUMN max_drop_bytes` / `unclaimed_ttl_secs` with backfill from current config; new `used_licenses(license_id_hash PRIMARY KEY, used_at, expires_at, drop_db_key)` without `ON DELETE CASCADE`.
- `POST /v1/drops` accepts optional `ttl_secs` and `license` in JSON body; verifies PoW, validates license, atomically burns PoW + inserts `used_licenses` + inserts `drops` in one `BEGIN IMMEDIATE` transaction; returns `licensed` and optional `tier`.
- `put_chunk` / `put_chunk_batch` enforce `row.max_drop_bytes` and finalize with `row.unclaimed_ttl_secs`, returning the actual `expires_at` for `X-Drop-Expires-At`.
- `GET /v1/capabilities` (no auth, no rate limit) returns `require_license`, `free_max_ttl_secs`, `licensed_max_ttl_secs`, `max_drop_bytes`, `max_total_bytes`, `max_batch_chunks`.
- `sweep_expired` prunes `used_licenses` rows where `expires_at <= now - 3600`.
- Error codes: `401 LICENSE_REQUIRED`; `403 LICENSE_INVALID`, `LICENSE_EXPIRED`, `LICENSE_NOT_YET_VALID`, `LICENSE_USED`.

#### C. CLI and Web integration
- CLI `send`: `--license <blob-or-@file>`, `--ttl <dur>`; local unverified parse before network (exit 2 on failure); bypass `challenge.max_drop_bytes` pre-check in favor of `license.max_drop_bytes`; reject `--license` when resuming an unlicensed upload; map `401`/`403` license errors to exit 2; multi-day expiry display (`Xd Yh`).
- CLI `nulldrop license check <blob-or-@file> --pubkey <b64-or-@file> [--json]`.
- Web client: call `GET /v1/capabilities` in `initSendView` (404 fallback for v1.6.5 relays); show `#license-section` and `#ttl-section` when supported; unverified client-side pre-check; map license error codes; multi-day expiry display (`Xd Yh`).

### Constraints
- Wire format (`docs/FORMAT.md §§1–8`) and `crates/crypto/` untouched.
- No new third-party crates in `Cargo.lock` (`ring 0.17.14` already present transitively) or `web/package-lock.json`.
- License transported in JSON body only (no custom HTTP header, no CORS change).
- Zero browser storage, zero console logging of secrets, zero analytics/CDN.

### Done means
- [ ] Spec commit (`phase-09.0`), license+relay commit (`phase-09.1`), CLI+web release commit (`release: v1.7.0`), and tag `v1.7.0`.
- [ ] Unit and integration tests in `crates/license/tests/`, `crates/relay/tests/license.rs`, `crates/cli/tests/license.rs`, `web/tests/unit/web.test.mjs`, and `web/tests/e2e/nulldrop.spec.ts` passing.
- [ ] `cargo fmt --check`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace`, `cargo audit --deny warnings`, and web typecheck/build/unit/e2e all green.

### Out of scope
- Payment processing and automated license sales (v1.8.0).
- Cross-relay license portability or multi-use licenses (`max_uses > 1`).
- Accounts or subscriptions.
