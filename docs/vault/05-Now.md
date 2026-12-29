---
title: NullDrop — Current State (Now)
updated: 2026-12-29
baseline: v2.1.0 (88abfdb)
---

# Now

## Shipped
- **`88abfdb` (Track B packaging):** Added Scoop (`packaging/scoop/nulldrop.json`), Winget 1.9.0 (`packaging/winget/*.yaml`), AUR (`packaging/aur/PKGBUILD`), and `packaging/README.md` targeting `v2.1.0` assets; refreshed `README.md` and `docs/INSTALL.md`.
- **`v2.1.0` (`447d986`, Phase 18):** Multi-file bundles (1 link, 1 drop, 1 license via v2 `kind: "bundle"` encrypted metadata + raw concatenated stream) across `crates/crypto/src/wasm.rs`, `crates/cli/src/{main,commands,state}.rs`, `crates/cli/Cargo.toml` (`[package.metadata.binstall]`), and `web/src/`.
- **`8208674` (Priority 1 polish):** Updated `docs/FAQ.md` (Q3, Q8, Q12) for v2 metadata & Blob vs v1 FSA streaming; pinned `dtolnay/rust-toolchain@1.100.1` across `.github/workflows/{ci,ci-macos,release}.yml`.
- **`v2.0.0` (`5e42085`, Phase 17):** Wire format v2 encrypted metadata (HKDF `"nulldrop/v2/segment"`, KAT `v05`–`v08`, CLI `--wire-format <v1|v2>`, Web Blob download).

## Open Tech Debt / Deferred
- `web/package-lock.json` root `"version"` is `"0.1.0"` — intentionally deferred until the next real `web/package.json` dependency update (avoids unnecessary protected-boundary lockfile review).
- `Dockerfile` still pins `rust:1.89.0-bookworm` (separate from CI `1.100.1`; bump when testing a full Docker build).

## Next 3 Priorities
1. **`v2.2` WebCrypto AES-GCM Acceleration:** Evaluate native WebCrypto hardware acceleration vs WASM AES-GCM without breaking STREAM invariants or KAT parity.
2. **`nulldrop.com` Hosted Launch & BTCPay Readiness:** Infra provisioning, Caddy/nginx setup, physical Tor Browser check, and BTCPay single-use license flow (see [[private/hosted-nulldrop-com|private notes]]).
3. **Upstream Package Registry Submissions:** Open PR to `microsoft/winget-pkgs` with `packaging/winget/*.yaml` and push `packaging/aur/PKGBUILD` (`.SRCINFO`) to `aur.archlinux.org/nulldrop-bin.git`.

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
