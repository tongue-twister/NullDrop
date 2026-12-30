---
title: NullDrop — Current State (Now)
updated: 2026-12-30
baseline: v2.3.1 (Phase 21)
---

# Now

## Shipped
- **`v2.3.1` (Phase 21 — Security Hardening, CI/Supply-Chain & Repo Polish):** Wave 21A code hardening & expanded fuzzing across `crates/{relay,crypto,license,cli}` and `web/src/` (`docs/FORMAT.md §7` PURB dead-zone fix, relay pre-checks/rate-limits/atomic keys, CLI strict ASCII/IPv6 host validation + `O_NOFOLLOW`, Web inline password admin auth + full plaintext zeroization); Wave 21B SHA-pinned Actions + `audit.yml` + Cosign `--bundle`, digest-pinned `Dockerfile`, hardened `docker-compose.yml` & `docs/HOSTED.md`, `SECURITY.md`, `CONTRIBUTING.md`, Dependabot, and docs refresh (zero new deps).
- **`dc4870a` (v2.3.0 packaging bump):** Updated Scoop, Winget 1.9.0, AUR manifests (`packaging/`), `README.md`, and `docs/INSTALL.md` to `v2.3.0`.
- **`v2.3.0` (`ffa6fa4`, Phase 20 — Pipelined CLI Batching & Toolchain Sync):** Bounded 1-deep `std::thread::scope` + `sync_channel(1)` upload/download pipelining in `crates/cli/src/commands.rs`; aligned `Dockerfile` to `rust:1.100.1-bookworm`.
- **`v2.2.0` (`a2fe0b6`, Phase 19):** Hybrid WebCrypto AES-GCM acceleration with automatic WASM fallback.
- **`v2.1.0` (`447d986`, Phase 18):** Multi-file bundles (1 link, 1 drop, 1 license) + `cargo-binstall` metadata.

## Open Tech Debt / Deferred
- `web/package-lock.json` root `"version"` is `"0.1.0"` — intentionally deferred until the next real `web/package.json` dependency update (avoids unnecessary protected-boundary lockfile review).

## Next 3 Priorities
1. **Bump `packaging/` & Install Docs to `v2.3.1`:** Refresh Scoop, Winget, AUR manifests and `README.md`/`docs/INSTALL.md` once the `v2.3.1` GitHub Release publishes.
2. **Phase 22 (`v2.4.0`) — Web UI & UX Polish:** Full-window drag-and-drop, paste-to-send, `prefers-color-scheme` dark mode + in-memory toggle, live MB/s + ETA + engine badge, and Copy CLI command.
3. **`nulldrop.com` Hosted Launch & BTCPay Readiness:** Deferred until pre-launch polish is complete (see [[private/hosted-nulldrop-com|private notes]]).

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
