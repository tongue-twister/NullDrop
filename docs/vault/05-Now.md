---
title: NullDrop — Current State (Now)
updated: 2026-12-29
baseline: v2.2.0 (7d137d7)
---

# Now

## Shipped
- **`7d137d7` (v2.2.0 packaging bump):** Updated `packaging/scoop/nulldrop.json`, `packaging/winget/*.yaml` (validated with `winget validate`), `packaging/aur/PKGBUILD`, `README.md`, and `docs/INSTALL.md` to `v2.2.0` verified release hashes.
- **`v2.2.0` (`a2fe0b6`, Phase 19 — Hybrid WebCrypto AES-GCM):** Native `crypto.subtle` AES-256-GCM (up to 64-chunk `Promise.all` batching, non-extractable `CryptoKey`, fail-closed opener poisoning, automatic WASM fallback on plain HTTP LAN) across `crates/crypto/src/{metadata,incremental,wasm}.rs`, `web/src/{crypto.ts,main.ts}`, and `web/tests/unit/web.test.mjs` (KAT `v01`–`v08` parity).
- **`v2.1.0` (`447d986`, Phase 18):** Multi-file bundles (1 link, 1 drop, 1 license via v2 `kind: "bundle"` metadata) + `cargo-binstall` metadata across `crates/crypto`, `crates/cli`, and `web/`.
- **`v2.0.0` (`5e42085`, Phase 17):** Wire format v2 encrypted metadata (HKDF `"nulldrop/v2/segment"`, KAT `v05`–`v08`).

## Open Tech Debt / Deferred
- `web/package-lock.json` root `"version"` is `"0.1.0"` — intentionally deferred until the next real `web/package.json` dependency update (avoids unnecessary protected-boundary lockfile review).
- `Dockerfile` still pins `rust:1.89.0-bookworm` (separate from CI `1.100.1`; bump when testing a full Docker build).

## Next 3 Priorities
1. **Upstream Package Registry Submissions (`v2.2.0`):** Submit `packaging/winget/*.yaml` PR to `microsoft/winget-pkgs` and push `packaging/aur/PKGBUILD` (`.SRCINFO`) to `aur.archlinux.org/nulldrop-bin.git`.
2. **`nulldrop.com` Hosted Launch & BTCPay Readiness:** Domain, Hetzner CX22 + Caddy/nginx, physical Tor Browser smoke test, and BTCPay single-use license flow (see [[private/hosted-nulldrop-com|private notes]]).
3. **Optional `v2.3` Polish:** Pipelined CLI batching (`std::thread` only) and `Dockerfile` Rust toolchain bump (`1.89.0` → `1.100.1`).

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
