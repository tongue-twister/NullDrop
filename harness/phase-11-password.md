# Phase 11 — Password-Protected Links (v1.9.0)

## Goal
Add an optional client-side password layer to NullDrop share URLs. The sender
wraps the 32-byte DEK with a password-derived key (Argon2id + AES-256-GCM) and
emits a `#p1.<salt>.<wrapped_dek>` URL fragment. The receiver prompts for the
password and unwraps the DEK locally before claiming the drop. Wire format and
relay are unchanged.

## Read first
- `AGENTS.md` (Rules 1, 7, 8, 12)
- `docs/FORMAT.md` (§8, §9.1, §9.4)
- `docs/THREAT_MODEL.md` (§1.6)
- `crates/crypto/src/lib.rs`, `crates/crypto/src/wasm.rs`
- `crates/cli/src/url.rs`, `crates/cli/src/commands.rs`, `crates/cli/src/main.rs`
- `web/src/url.ts`, `web/src/main.ts`, `web/src/index.html`, `web/build.mjs`

## Deliverables
1. **Crypto core (`crates/crypto/src/password.rs` + `wasm.rs`):**
   - `argon2 = "0.5"` (`default-features = false, features = ["alloc", "zeroize"]`).
   - Argon2id (`m = 65536 KiB`, `t = 3`, `p = 4`, `outlen = 44`): first 32 bytes
     `wrapping_key`, last 12 bytes `nonce`.
   - AES-256-GCM with AAD `b"nulldrop/v1/pw-wrap\0" || salt(16B)` → 48-byte
     `wrapped_dek`.
   - WASM exports `wrap_dek_with_password_wasm` and `unwrap_dek_with_password_wasm`.
   - `crates/crypto/src/format.rs`, `stream.rs`, `incremental.rs` remain untouched.
2. **CLI (`crates/cli`):**
   - `rpassword = "7"` for TTY no-echo prompts.
   - `--password`, `--password-file`, `--password-stdin` (mutually exclusive) on
     `send` and `receive`.
   - `SendJsonOut` includes `password_protected: bool`.
   - Strict fragment parser supporting legacy `#<43-char-DEK>`, `#p1.<salt>.<wrapped>`,
     and rejecting unknown `p<N>.` with `"unsupported link version"` (exit 2).
   - Unwrap BEFORE `POST /v1/drops/:id/claim`; wrong password exits `4`
     (`EXIT_CRYPTO`) with generic `"invalid password or corrupted link"` and
     leaves the drop claimable.
   - Non-TTY stdin without `--password*` on `#p1.` exits `2` (`EXIT_USAGE`).
3. **Web client (`web/`):**
   - `web/src/kdf-worker.ts` (ephemeral Web Worker terminated after each wrap/unwrap
     to free 64 MiB WASM linear memory).
   - Send form optional password input + show/hide toggle + post-upload warning
     with "Copy password" button.
   - Receive two-step flow: password prompt + "Unlock" first (no claim on wrong
     password), then reveal "Save as" + "Download & decrypt".
4. **Release:**
   - Bump workspace version in `Cargo.toml` and `web/package.json` to `1.9.0`.
   - Update `CHANGELOG.md` and tag `v1.9.0`.

## Constraints
- Wire format (`docs/FORMAT.md §§1-7`) and relay (`crates/relay/**`) unchanged.
- Zero browser storage, zero `console.*`, zero `<canvas>` in `web/src/`.
- Password never persisted in `UploadState` or `DownloadState`.
- No oracle distinguishing wrong password from tampered ciphertext.

## Out of scope
- Payment integration.
- Key rotation or re-wrapping of existing password-protected drops.
- Cross-version migration or Unicode normalization of passwords.
- Encrypting the `&n=<filename>` fragment parameter.

## Done means
- All Rust workspace tests, `password_format` KATs, CLI `password` integration
  tests, `cargo clippy --workspace -- -D warnings`, `cargo fmt --check`, and
  `cargo audit --deny warnings` pass.
- `wasm-pack build crates/crypto --target web --features wasm` succeeds.
- Web `typecheck`, `build`, unit tests, and Playwright e2e tests pass.
- All grep and `git diff v1.8.0` boundary checks pass.
