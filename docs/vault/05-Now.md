---
title: NullDrop — Current State (Now)
updated: 2026-12-30
baseline: v2.4.0 (1450b9f)
---

# Now

## Shipped
- **`1450b9f` (`README.md` showcase & Dependabot PRs `#4`/`#5`):** Merged Dependabot PRs `#4` (GitHub Actions SHA bumps) and `#5` (web dev-deps + `web/package-lock.json` synced to `2.4.0`); added adaptive light/dark Paper Manifest screenshots (`docs/screenshots/`) to `README.md`.
- **`c0a4f0d` (`v2.4.0` packaging & Dependabot tuning):** Bumped Scoop, Winget 1.9.0, AUR manifests (`packaging/`), `README.md`, and `docs/INSTALL.md` to `v2.4.0`; limited `.github/dependabot.yml` (`cargo`, `npm`, `docker`) to minor/patch updates.
- **`v2.4.0` (`d19a08c`, Phase 22 — Paper Manifest Web UI & UX Polish):** In-memory `#theme-toggle` (`html[data-theme]`, zero storage), full-window D&D overlay + focus-guarded `Ctrl+V` paste-to-send + `Ctrl/Cmd+Enter` submit, `#file-add-more-btn`/`#file-clear-all-btn`, live `#text-counter`, pause-aware throughput/ETA + WebCrypto/WASM engine badge + ARIA `progressbar` + CSS `.kdf-progress`, POSIX-escaped `#copy-cli-btn` + `.btn--copied` + live expiry countdown, local same-origin `#receive-link-form` with complete SPA teardown & zeroization (`web/src/`).
- **`v2.3.1` (`141689c`, Phase 21):** Whole-program security hardening, expanded fuzzing, SHA-pinned Actions, Cosign `--bundle`, digest-pinned `Dockerfile`, hardened `docker-compose.yml` & `docs/HOSTED.md`.
- **`v2.3.0` (`ffa6fa4`, Phase 20):** Pipelined CLI batching (`std::thread::scope` + `sync_channel(1)`).

## Open Tech Debt / Deferred
- None.

## Next 3 Priorities
1. **Plan Next Feature Roadmap (`v2.5.0+`):** Scope next milestone with `nulldrop-advisor`.
2. **Upstream Package Manager Submissions:** Submit `v2.4.0` Winget PR (`microsoft/winget-pkgs`) and AUR `nulldrop-bin` package from `packaging/`.
3. **`nulldrop.com` Hosted Launch & BTCPay Readiness:** Ready when operator is ready to launch (see [[private/hosted-nulldrop-com|private notes]]).

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
