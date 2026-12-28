---
title: ADR-003 — Single-Binary Distribution, Web Client & Paper Manifest UI
status: accepted
tags:
  - adr
  - cli
  - web
  - ui
---

# ADR-003: Single-Binary Distribution, Web Client & Paper Manifest UI

## Context
Target users (journalists, NGOs, security-conscious developers) need zero-friction deployment with minimal supply-chain surface and zero third-party dependencies at runtime.

## Decisions

### 1. Single Executable per Platform (`v1.3.0`)
- **Choice:** One `nulldrop` binary (`crates/cli`) bundles the CLI (`send`, `receive`, `cancel`, `status`, `license`), the double-click/`start` launcher, the embedded relay (`nulldrop-relay`), and the embedded `web/dist` via `include_dir = "0.7"`. CLI HTTP client paths continue to use synchronous `ureq` only.
- **Why:** Zero install/unpack friction on Windows/Linux/macOS; eliminates version skew between CLI, relay, and web UI.
- **Rejected:** Separate `relay` and `nulldrop` binaries; config-file-first CLI setup; `tokio` in CLI HTTP client paths.

### 2. Vanilla TypeScript + WebCrypto + WASM (`v1.0.0`)
- **Choice:** Zero runtime npm dependencies (`esbuild`, `typescript`, `@playwright/test` dev-only). Vendored Nayuki `qrcodegen` (MIT) renders inline SVG (no `<canvas>`). Zero browser storage (Rule 7), zero CDN, zero analytics.
- **Why:** Minimal supply-chain surface, auditable bundle, works offline/on `.onion`/in Tor Browser Standard mode.
- **Rejected:** React/SvelteKit/Next.js; CDN fonts/scripts; `localStorage`/`IndexedDB` resume in browser.

### 3. "Paper Manifest" UI Design System (`v1.13.0`–`v1.13.1`)
- **Choice:** Self-hosted IBM Plex Sans (400, 600) + JetBrains Mono (400), light paper (`#F1F0EA`) default + dark (`#0E0E0D`) via `prefers-color-scheme`, vermilion accent (`#BD2B24` / `#E25C53`, WCAG >= 4.91:1), 1px rules, 0–2px radius, no gradients/shadows/glassmorphism, split URL component at `#` (`sent to relay` / `never sent to relay`), 6px relay status pixel.
- **Why:** Communicates mechanical honesty and protocol transparency; eliminates fake marketing chrome (hero banners, trust-badge rows).
- **Rejected:** Glassmorphism/gradients, hero banners, decorative trust badges, external font CDNs.

### 4. Text Mode & EFF Diceware Passphrase Generator (`v1.14.0`, Phase 15)
- **Choice:** Web File/Text toggle (encrypts UTF-8 bytes with exact same STREAM framing; default `note.txt`), "View as text" toggle for UTF-8 `< 1 MiB` rendered strictly via `.value`/`textContent` (never `innerHTML`). CLI supports `send --stdin` and `receive -o -` (rejects `--json` + `-o -`). EFF Large Wordlist (7,776 words, CC-BY 3.0) with 4/5/6-word Diceware using rejection sampling (`Math.floor(0x100000000 / 7776) * 7776`).
- **Why:** Covers text secrets without a second wire format or XSS surface, and gives users strong offline passphrases for `#p1.` links.
- **Rejected:** Rich media previews (PDF/video/image); `innerHTML` rendering; modulo-biased word selection.

### 5. Keyless Release Signing & SLSA Provenance (`v1.14.1`, Phase 16)
- **Choice:** Sign release artifacts with Sigstore cosign (keyless GitHub OIDC `.sig`) and attach GitHub SLSA build provenance (`actions/attest-build-provenance`) alongside `SHA256SUMS.txt`.
- **Why:** Verifiable CI-built binaries without paying for EV code-signing certificates or distributing long-lived signing keys.
- **Rejected:** Silent auto-updater; unsigned-only releases without provenance.

## Links
- `web/DESIGN-CONTRACT.md`, `docs/INSTALL.md`
- [[01-Architecture/System-Overview|System Overview]]
- [[04-Gotchas/Engineering-Gotchas|Engineering Gotchas]]
