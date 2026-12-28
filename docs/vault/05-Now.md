---
title: NullDrop — Current State (Now)
updated: 2026-12-28
baseline: v2.0.0 (5e42085)
---

# Now

## Shipped
- **`v2.0.0` (`5e42085`, Phase 17):** Wire format v2 encrypted metadata (filename + MIME inside AEAD, HKDF `"nulldrop/v2/segment"`, KAT `v05`–`v08`, CLI `--wire-format <v1|v2>`, v2-aware resume, Web Blob download).
- **`v1.14.1` (`d4aab77`, Phase 16):** Sigstore cosign keyless signing (`.sig`) + GitHub SLSA provenance.
- **`v1.14.0` (Phase 15):** Web Text mode + EFF 7,776-word Diceware generator; CLI `--stdin` / `-o -`.
- **Workflow migration:** Unified Antigravity Desktop + Obsidian Second Brain (`docs/vault/`), archived legacy root docs to `docs/archive/`, added `nulldrop-advisor` and `sync-vault` skills.

## Open Tech Debt / Polish (Verified on `5e42085`)
- `docs/FAQ.md` (lines 43–46, 144–147) still describes v1 `&n=` filename exposure without noting v2 encrypted metadata & updated `--no-name-in-url` behavior.
- `.github/workflows/{ci,ci-macos,release}.yml` still use unpinned `dtolnay/rust-toolchain@stable`.
- `web/package-lock.json` root `"version"` is still `"0.1.0"` (boundary review trigger if synced to `"2.0.0"`).

## Next 3 Priorities
1. **`v2.0.0` Polish & Tech Debt:** Update `docs/FAQ.md` for v2 metadata/`--no-name-in-url`, evaluate pinning Rust toolchain in CI, and verify `v2.0.0` release assets.
2. **`v2.1` Multi-file Bundles & Package Managers:** Advisor preflight for 1-link/1-license multi-file bundles (via v2 encrypted metadata manifest) + `winget`, `scoop`, `AUR`, `cargo-binstall`.
3. **`v2.2` Performance & Hosted Readiness:** WebCrypto AES-GCM hardware acceleration evaluation + `nulldrop.com` deployment/BTCPay prep (see [[private/hosted-nulldrop-com|private notes]]).

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
