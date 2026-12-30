---
title: NullDrop — Current State (Now)
updated: 2026-12-30
baseline: v2.4.0 (Phase 22)
---

# Now

## Shipped
- **`v2.4.0` (Phase 22 — Paper Manifest Web UI & UX Polish):** In-memory `#theme-toggle` (`html[data-theme]`, zero storage), full-window D&D overlay + focus-guarded `Ctrl+V` paste-to-send + `Ctrl/Cmd+Enter` submit, `#file-add-more-btn`/`#file-clear-all-btn`, live `#text-counter`, pause-aware throughput/ETA + WebCrypto/WASM engine badge + ARIA `progressbar` + CSS `.kdf-progress`, POSIX-escaped `#copy-cli-btn` + `.btn--copied` + live expiry countdown, local same-origin `#receive-link-form` with complete SPA teardown & zeroization (`web/src/`).
- **`c911e64` (`v2.3.1` packaging & CI fixes):** Updated Scoop, Winget 1.9.0, AUR manifests (`packaging/`), `README.md`, and `docs/INSTALL.md` to `v2.3.1`; pinned `.github/workflows/ci.yml` to `ubuntu-24.04` and fixed Windows Winsock test flakes (`45e8444`, `150efed`).
- **`v2.3.1` (Phase 21):** Whole-program security hardening, expanded fuzzing, SHA-pinned Actions, Cosign `--bundle`, digest-pinned `Dockerfile`, hardened `docker-compose.yml` & `docs/HOSTED.md`.
- **`v2.3.0` (`ffa6fa4`, Phase 20):** Pipelined CLI batching (`std::thread::scope` + `sync_channel(1)`).
- **`v2.2.0` (`a2fe0b6`, Phase 19):** Hybrid WebCrypto AES-GCM acceleration with automatic WASM fallback.

## Open Tech Debt / Deferred
- `web/package-lock.json` root `"version"` is `"0.1.0"` — intentionally deferred until the next real `web/package.json` dependency update (avoids unnecessary protected-boundary lockfile review).

## Next 3 Priorities
1. **Bump `packaging/` & Install Docs to `v2.4.0`:** Refresh Scoop, Winget, AUR manifests and `README.md`/`docs/INSTALL.md` once the `v2.4.0` GitHub Release publishes.
2. **Review & Triage Open Dependabot PRs (`#2`, `#3`, `#4`):** Evaluate against `docs/FORMAT.md §9` and security checks.
3. **`nulldrop.com` Hosted Launch & BTCPay Readiness:** Ready when operator is ready to launch (see [[private/hosted-nulldrop-com|private notes]]).

## Links
- [[00-Index|Vault Index]] | [[04-Gotchas/Engineering-Gotchas|Gotchas]]
