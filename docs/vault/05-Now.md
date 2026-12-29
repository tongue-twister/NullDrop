---
title: NullDrop — Current State (Now)
updated: 2026-12-29
baseline: v2.3.0 (Phase 20)
---

# Now

## Shipped
- **`v2.3.0` (Phase 20 — Pipelined CLI Batching & Toolchain Sync):** Bounded 1-deep `std::thread::scope` + `sync_channel(1)` upload/download pipelining in `crates/cli/src/commands.rs` + 5 pipelining/fault-injection tests in `crates/cli/tests/batch_transfer.rs`; aligned `Dockerfile` and `docs/INSTALL.md` to `rust:1.100.1-bookworm`.
- **`7d137d7` (v2.2.0 packaging bump):** Updated Scoop, Winget 1.9.0, AUR manifests, `README.md`, and `docs/INSTALL.md` to `v2.2.0`.
- **`v2.2.0` (`a2fe0b6`, Phase 19 — Hybrid WebCrypto AES-GCM):** Native `crypto.subtle` AES-256-GCM (64-chunk `Promise.all` batching, non-extractable `CryptoKey`, fail-closed poisoning, WASM fallback) across `crates/crypto` and `web/src/{crypto.ts,main.ts}`.
- **`v2.1.0` (`447d986`, Phase 18):** Multi-file bundles (1 link, 1 drop, 1 license via v2 `kind: "bundle"` metadata) + `cargo-binstall` metadata.

## Open Tech Debt / Deferred
- `web/package-lock.json` root `"version"` is `"0.1.0"` — intentionally deferred until the next real `web/package.json` dependency update (avoids unnecessary protected-boundary lockfile review).

## Next 3 Priorities
1. **Bump `packaging/` & Install Docs to `v2.3.0`:** Refresh Scoop, Winget, AUR manifests and `README.md`/`docs/INSTALL.md` once `v2.3.0` GitHub Release assets + `SHA256SUMS.txt` publish, then submit upstream PRs to `microsoft/winget-pkgs` and AUR.
2. **`nulldrop.com` Hosted Launch & BTCPay Readiness:** Domain, Hetzner CX22 + Caddy/nginx, physical Tor Browser smoke test, and BTCPay single-use license flow (see [[private/hosted-nulldrop-com|private notes]]).
3. **Post-Launch Monitoring & Roadmap:** Monitor real-world usage and evaluate next roadmap items.

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
