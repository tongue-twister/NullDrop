# Phase 10 — Operator Experience: Single Binary, Config File, Web Admin Panel (v1.8.0)

## Goal
Ship a single-binary operator experience (`nulldrop` includes
`nulldrop license keygen|issue|check`), persistent `{data_dir}/relay.json`
license configuration with live hot-reload, fail-closed `/admin/*` HTTP
endpoints, a built-in Web Admin panel, and day-to-day operations docs.

## Normative specs
- `docs/API.md` (§1.3, §3.1.5, §8)
- `docs/THREAT_MODEL.md` (§1.5 A4)
- `docs/HOSTED.md`
- `docs/OPERATIONS.md`
- `docs/FORMAT.md` (§9.6)
- `AGENTS.md` (Rule 11)

## Deliverables
1. **Binary merge:** Remove `[[bin]]` and `clap` from `crates/license`; move
   `keygen`/`issue`/`check` into `crates/cli/src/license_cmd.rs` under
   `nulldrop license`. Global `--json` applies to `nulldrop license check`.
2. **Config file & hot-reload:** `{data_dir}/relay.json` (`0600` atomic write)
   storing `license_pubkey`, `require_license`, `licensed_max_ttl_secs` with
   precedence `flag > env > file > default`. `AppState` holds
   `Arc<std::sync::RwLock<LicenseRuntimeConfig>>` and `started_at`.
3. **Admin HTTP API (`/admin/*`):**
   - `admin_auth_middleware`: Origin host[:port] vs Host check
     (`403 ADMIN_ORIGIN_MISMATCH`), Bearer token (`NULLDROP_ADMIN_TOKEN`,
     constant-time via `subtle::ConstantTimeEq`) OR localhost auto-allow ONLY
     when token unset AND `trust_proxy=false` AND loopback socket peer AND no
     `X-Forwarded-For`/`Forwarded`/`X-Real-IP` headers. Fail-closed if
     `ConnectInfo` is absent.
   - `Cache-Control: no-store` on `/admin/*`; never emit CORS allow headers.
   - Endpoints: `GET /admin/status`, `POST /admin/keygen`,
     `POST /admin/issue`, `POST /admin/config`, `GET /admin/drops`,
     `DELETE /admin/drops/:db_key`.
   - `GET /v1/capabilities` adds `admin_enabled` and `admin_auth_required`.
4. **Web Admin Panel:** Third tab (`Admin`, hidden unless `admin_enabled`),
   memory-only token prompt when `admin_auth_required`, status grid, keypair
   generate/regenerate (never shows private key), license issue form, live
   config editor, drops list + delete. Footer version updated to `1.8.0`.
5. **Release & Docs:** `.github/workflows/release.yml` builds only `nulldrop`
   per platform (2 assets instead of 4); `docs/OPERATIONS.md`, `docs/HOSTED.md`,
   `docs/INSTALL.md`, `README.md`, `CHANGELOG.md`.

## Out of scope
- Automated payment integration (Lightning/Monero webhooks).
- Multi-user admin accounts, OAuth, or RBAC beyond `NULLDROP_ADMIN_TOKEN`.
- Admin auth rate limiting (mitigated by >= 256-bit token requirement).
- Inspection of drop content, filenames, or DEKs by the admin panel.

## Done means
- All Rust workspace tests (`nulldrop-crypto`, `nulldrop-license`,
  `nulldrop-relay` including `tests/admin.rs`, `nulldrop-cli` including
  `tests/license_subcommand.rs`) pass.
- `cargo clippy --workspace -- -D warnings`, `cargo fmt --check`, and
  `cargo audit --deny warnings` pass with zero warnings.
- Web `typecheck`, `build`, unit tests, and Playwright e2e (including admin
  panel tests) pass.
- Zero browser storage, zero `console.*`, zero private key display in web UI.
- `Cargo.lock` diff shows only workspace version bump + removal of
  `nulldrop-license -> clap` edge.
