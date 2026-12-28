---
title: NullDrop — Current State (Now)
updated: 2026-12-28
baseline: v2.0.0 (8208674)
---

# Now

## Shipped
- **`8208674` (Priority 1 polish):** Updated `docs/FAQ.md` (Q3, Q8, Q12) for v2 encrypted metadata & Blob vs v1 FSA streaming; pinned `dtolnay/rust-toolchain@1.100.1` across `.github/workflows/{ci,ci-macos,release}.yml`; ignored `docs/vault/.obsidian/`.
- **`b4f4f0e` (Workflow migration):** Unified Antigravity Desktop + Obsidian Second Brain (`docs/vault/`), archived legacy root docs to `docs/archive/`, added `nulldrop-advisor` and `sync-vault` skills.
- **`v2.0.0` (`5e42085`, Phase 17):** Wire format v2 encrypted metadata (filename + MIME inside AEAD, HKDF `"nulldrop/v2/segment"`, KAT `v05`–`v08`, CLI `--wire-format <v1|v2>`, v2-aware resume, Web Blob download).
- **`v1.14.1` (`d4aab77`, Phase 16):** Sigstore cosign keyless signing (`.sig`) + GitHub SLSA provenance.

## Open Tech Debt / Deferred
- `web/package-lock.json` root `"version"` is `"0.1.0"` — intentionally deferred until the next real `web/package.json` dependency update (avoids unnecessary protected-boundary lockfile review).
- `Dockerfile` still pins `rust:1.89.0-bookworm` (separate from CI `1.100.1`; bump when testing a full Docker build).

## Next 3 Priorities
1. **`v2.1` Multi-file Bundles & Package Managers:** Advisor preflight for 1-link/1-license multi-file bundles (via v2 encrypted metadata manifest) + `winget`, `scoop`, `AUR`, `cargo-binstall`.
2. **`v2.2` WebCrypto AES-GCM Acceleration:** Evaluate native WebCrypto hardware acceleration vs WASM AES-GCM without breaking STREAM invariants or KAT parity.
3. **`nulldrop.com` Hosted Launch & BTCPay Readiness:** Infra provisioning, Caddy/nginx setup, physical Tor Browser check, and BTCPay single-use license flow (see [[private/hosted-nulldrop-com|private notes]]).

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
