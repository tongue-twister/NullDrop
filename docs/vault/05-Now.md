---
title: NullDrop — Current State (Now)
updated: 2026-12-30
baseline: v2.5.0 (9a5e322)
---

# Now

## Shipped
- **`9a5e322` (`v2.5.0` packaging bump):** Updated Scoop, Winget 1.9.0, AUR manifests (`packaging/`), `README.md`, and `docs/INSTALL.md` to `v2.5.0`.
- **`v2.5.0` (`e6a8fc1`, Phase 23 — Brand Identity, 7-Language i18n, UI Polish & README Overhaul):** Pure-vector 3A Faceted Sealed Drop SVG (`web/src/assets/{logo,favicon}.svg`, `docs/assets/logo-{light,dark}.svg`), multi-res Windows `.exe` icon (`crates/cli/assets/nulldrop.{ico,rc}`, `crates/cli/build.rs`), 7-language i18n (`EN`/`ZH`/`HI`/`ES`/`FR`/`DE`/`HU`) via compact `<select id="lang-select">`, simplified 5-word EFF Diceware button, framed `.qr-card` + `.upload-result__footer`, refreshed Light/Dark screenshots, and flagship `README.md` overhaul (zero new deps).
- **`v2.4.0` (`d19a08c`, Phase 22):** Paper Manifest Web UI & UX polish (`#theme-toggle`, full-window D&D/paste, pause-aware ETA + WebCrypto/WASM engine badge, `#copy-cli-btn`, local same-origin `#receive-link-form`).
- **`v2.3.1` (`141689c`, Phase 21):** Whole-program security hardening, expanded fuzzing, SHA-pinned Actions, Cosign `--bundle`, digest-pinned `Dockerfile`.
- **`v2.3.0` (`ffa6fa4`, Phase 20):** Pipelined CLI batching (`std::thread::scope` + `sync_channel(1)`).

## Open Tech Debt / Deferred
- None.

## Next 3 Priorities
1. **Upstream Package Manager Submissions:** Submit `v2.5.0` Winget PR (`microsoft/winget-pkgs`) and AUR `nulldrop-bin` package from `packaging/`.
2. **Plan Next Feature Roadmap (`v2.6.0+`):** Scope next milestone with `nulldrop-advisor`.
3. **`nulldrop.com` Hosted Launch & BTCPay Readiness:** Ready when operator is ready to launch (see [[private/hosted-nulldrop-com|private notes]]).

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
