---
title: Engineering Gotchas & Hard-Won Lessons
tags:
  - gotchas
  - debugging
---

# Engineering Gotchas

## Windows & PowerShell 5.1
- **No `&&` / `||` chaining:** Windows PowerShell 5.1 rejects `&&`; use `;` and check `$LASTEXITCODE`.
- **`@` splatting trap:** `--license @file` triggers PowerShell splatting; use `--license=@file` or quote `"@file"`.
- **Background pipe hang:** `& nulldrop start --background 2>&1 | Out-String` hangs waiting for inherited stdout/stderr handles; use `Start-Process` and explicit readiness timeouts (see `crates/cli/tests/background.rs`).
- **Unsigned binaries:** Windows SmartScreen warns on first run ("More info -> Run anyway"); macOS Gatekeeper requires `xattr -d com.apple.quarantine`. Always verify via `SHA256SUMS.txt`, Sigstore cosign, or `gh attestation verify`.

## CI & Docker
- **macOS runner flakiness:** `macos-latest` GitHub runners were flaky on capacity/timing -> macOS CI moved to manual `.github/workflows/ci-macos.yml`.
- **Pinned `rust-toolchain@1.100.1` in CI (`8208674`):** `.github/workflows/{ci,ci-macos,release}.yml` are pinned to `dtolnay/rust-toolchain@1.100.1` so new Rust clippy lints (e.g., `manual_checked_ops`, `result_large_err`) cannot unexpectedly break `-D warnings` or make SLSA release builds non-deterministic. `Dockerfile` remains pinned at `rust:1.89.0-bookworm` until the next Docker build pass.
- **Docker build pins:** Set `CARGO_TARGET_DIR=/tmp/target`, `CARGO_BUILD_JOBS=2`, and pin `cargo-audit` (`0.23.0`) + `wasm-pack` (`0.13.1`).
- **Playwright e2e:** Uses `mcr.microsoft.com/playwright:v1.50.0-noble`, deletes `window.showSaveFilePicker` where needed, sets `locale: "en-US"`, and uses route interception for `410` (never wall-clock sleeps).

## Browser & WASM
- **GB-scale memory limits:** Always slice files (`file.slice`) and use `WasmSha256Stream`; never call `Blob.arrayBuffer()` or full-buffer `crypto.subtle.digest` on large files.
- **v2 Web download vs FSA picker:** In wire format v2, the filename is encrypted inside chunk 0 and unknown before claim, so `showSaveFilePicker` cannot be invoked with the filename upfront; v2 web downloads use Blob download (`a.download` from decrypted metadata). For v1, acquire `showSaveFilePicker` *before* async Argon2 Worker (user gesture expires otherwise) and handle `AbortError` cleanly.
- **CSP `frame-ancestors`:** Must be sent in the HTTP `Content-Security-Policy` header (`crates/relay/src/web.rs`), NOT in HTML `<meta>` (browsers ignore it in `<meta>` and emit console warnings).
- **Tor Browser:** Works in **Standard** security level only; Safer/Safest disables WebAssembly (surfaced in startup notice & `docs/FAQ.md` Q7).
- **Zero browser storage (Rule 7):** Upload pause/resume in web UI is strictly in-memory only; page reload clears progress. `WasmStreamSealer` / `WasmStreamOpener` intentionally do not export `resume()`.

## Rust, SQLite & Relay
- **SQLite locking:** Run `BEGIN IMMEDIATE` inside `tokio::task::spawn_blocking`; never hold `Mutex<Connection>` across `.await`. Use `WAL` + `PRAGMA synchronous = NORMAL`.
- **Crash-during-DELETE resilience:** Map `ErrorKind::NotFound` on blob open after mutex release to `404 DROP_NOT_FOUND` (not `500`).
- **Static file serving:** Reject `..`, `\`, `%2e`, `%2f`, `%5c`, `%25`, `%00`; normalize `ServeDir` 3xx redirects to `404`.
- **Owner-only files:** Write CLI resume state, `.part` files, and `relay.json` via `write_owner_only` (`0600` on Unix).

## Crypto & Dependencies
- **`ring` PKCS#8 v1:** Use `from_pkcs8_maybe_unchecked` to accept OpenSSL-generated PKCS#8 v1 Ed25519 keys.
- **Dual `webpki-roots` in `Cargo.lock`:** Two versions (`0.26.11` and `1.0.12`) coexisting in `Cargo.lock` is legitimate (transitive split between `ureq`/rustls).
- **`web/package-lock.json` root version drift (Deferred):** Currently `"0.1.0"` while `web/package.json` is `"2.0.0"` (`"private": true`). Intentionally deferred until the next real devDependency change so we don't trigger a protected-boundary lockfile review for a cosmetic field.

## Links
- [[00-Index|Vault Index]]
- [[01-Architecture/System-Overview|System Overview]]
- [[05-Now|Current State]]
