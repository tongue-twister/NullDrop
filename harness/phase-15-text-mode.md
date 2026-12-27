# Phase 15 — Text/Secret Mode, Diceware Generator, and CLI stdin/stdout (v1.14.0)

## Goal
Add pure UX conveniences for sending/receiving short secrets and piping
streams without changing the v1 wire format, cryptography, or relay API:
1. CLI `--stdin` + `--name <NAME>` on `send`, and `-o -` (stdout) on `receive`.
2. Web **Text** send mode (paste secret, default filename `note.txt`) and
   receive **View as text** toggle for small (`< 1 MiB`) valid UTF-8 payloads.
3. Built-in EFF Large Wordlist (7,776 words) Diceware passphrase generator
   (4/5/6 words, default 5 words ≈ 65 bits entropy) next to the web password
   field.

## Normative constraints
- Zero changes to `crates/crypto/**`, `crates/relay/**`, `crates/license/**`.
- Zero changes to `docs/FORMAT.md`, `docs/API.md`, `docs/ABUSE.md`,
  `docs/THREAT_MODEL.md`.
- Zero new third-party Rust or npm dependencies (`Cargo.lock` workspace
  version bump only; `web/package-lock.json` untouched).
- Zero browser storage; zero `console.*`; zero `innerHTML` for user-controlled
  content (text preview uses `<textarea readonly>` `.value` / `textContent`).
- Paper manifest design rules (v1.13.0) preserved: IBM Plex Sans + JetBrains
  Mono, 1px rules, 0/2px max border-radius, no shadows/gradients, EN/HU key
  parity.

## Deliverables
1. **Docs (phase-15.0):** `docs/FAQ.md` (Q12, Q13), `README.md`,
   `CHANGELOG.md`, `harness/phase-15-text-mode.md`.
2. **CLI (phase-15.1):**
   - `nulldrop send --stdin [--name <NAME>]` (mutually exclusive with `FILE`;
     reads stdin into memory capped at relay `max_drop_bytes`; default
     filename `stdin.txt`).
   - `nulldrop receive <URL> -o -` writes decrypted plaintext to stdout with
     no `.part` file and no resume state.
   - Integration tests in `crates/cli/tests/stdin_stdout.rs`.
3. **Web (v1.14.0):**
   - File / Text mode toggle on Send (`#mode-file`, `#mode-text`,
     `#text-mode-section`, `#secret-textarea`, `#text-name-input`).
   - EFF Large Wordlist (`web/src/assets/eff_large_wordlist.txt` + bundled
     `web/src/assets/eff_wordlist.ts`) and `generatePassphrase(words)` using
     `crypto.getRandomValues` with rejection sampling (no modulo bias).
   - Receive **View as text** toggle (`#view-as-text-btn`, `#text-preview`,
     `#text-preview-content`, `#text-preview-copy-btn`) for `< 1 MiB` valid
     UTF-8 payloads.
   - Unit + Playwright e2e tests covering text mode, empty text error,
     diceware generation + password-protected send/receive, and text preview.

## Out of scope
- Multi-file bundles/archives.
- Streaming arbitrarily large stdin inputs (stdin is buffered in memory up to
  relay `max_drop_bytes`).
- v2 wire format or relay API changes.

## Done means
- `cargo fmt --check`, `cargo build --workspace`, `cargo test --workspace`,
  `cargo clippy --workspace -- -D warnings`, `cargo audit --deny warnings` all
  pass.
- `cd web && npm ci && npm run typecheck && npm run build && npm run test &&
  npm run test:e2e` all pass.
- All security grep checks (`localStorage|sessionStorage|indexedDB|cookie`,
  `console.`, `<canvas`, `innerHTML`) pass.
- `Cargo.lock` diff vs `v1.13.1` is workspace version bump only;
  `web/package-lock.json` diff is empty.
