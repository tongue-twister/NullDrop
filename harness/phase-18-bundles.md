# Phase 18 — Multi-File Bundles & cargo-binstall Metadata (v2.1.0)

## Goal
Allow CLI and Web senders to transmit `2+` files as a single v2 encrypted drop
(1 share link, 1 claim, 1 single-use license) using a raw concatenated payload
and an encrypted JSON bundle manifest inside the existing 4 KiB v2 metadata
block — with zero new dependencies and zero relay or wire-version changes.
Also add `[package.metadata.binstall]` to `crates/cli/Cargo.toml`.

## Normative constraints
- Wire format `version = 0x02` unchanged; `crates/crypto/src/format.rs`
  untouched.
- Zero relay changes (`crates/relay/**` untouched — relay remains strictly
  blind).
- Zero license crate changes (`crates/license/**` untouched).
- Zero changes to `docs/THREAT_MODEL.md` and `docs/FORMAT.md §9`.
- Zero new third-party Rust or npm dependencies (`Cargo.lock` workspace
  version bump only; `web/package-lock.json` untouched).
- Rule 1 & 7: DEK stays fragment-only; zero browser storage; zero `console.*`;
  zero `innerHTML` for untrusted content (all bundle filenames rendered via
  `.textContent` only).
- Rule 8: every extracted bundle file streams to an owner-only (`0600`)
  `.part` file; rename all `.part` files to final names ONLY after
  `final_flag = 1` authenticates; unlink ALL `.part` files (and remove newly
  created output directory) on any `FormatError`.
- Rule 10 & 12: 1 single-use license burned atomically for the bundle drop;
  `#p1.` password unwraps DEK before claim and protects all bundled filenames
  and contents.

## Deliverables
1. **Docs (Stage 1 — Spec-Fix):**
   - `docs/FORMAT.md` (§10.2: `kind: "bundle"` metadata JSON schema, validation
     rules, synthetic omit-filename naming, raw concatenated payload).
   - `harness/phase-18-bundles.md`.
   - `CHANGELOG.md` (`## [2.1.0]` entry).
2. **Crypto WASM (`crates/crypto/src/wasm.rs`):**
   - Read-only getter `WasmStreamOpener::declared_len(&self) -> Option<f64>`
     wrapping existing `StreamOpener::declared_len()`.
3. **Packaging (`crates/cli/Cargo.toml`):**
   - `[package.metadata.binstall]` for `nulldrop-{ version }-{ target }`
     GitHub Release binaries (`pkg-fmt = "bin"`).
4. **CLI (`crates/cli/src/commands.rs`, `crates/cli/src/main.rs`,
   `crates/cli/src/state.rs`):**
   - Default `2+` files on `--wire-format v2` to bundle mode (1 drop, 1 link,
     1 license — allow `--license` with bundled multi-file sends).
   - Add `--separate` flag on `send` to opt into legacy 1-drop-per-file
     behavior (keep `--wire-format v1` separate; reject `--separate` +
     `--license`).
   - Send validation: all paths exist and are regular files; sanitized
     basenames are non-empty and case-insensitively unique
     (`to_ascii_lowercase()`); serialized metadata JSON `<= 4096` bytes
     checked before drop creation; `--no-name-in-url` substitutes synthetic
     names `file-01.bin`, `file-02.bin`, ...
   - `ConcatReader` over ordered file list for zero-copy streaming upload and
     v2-aware `UploadState` resume (`bundle_files`).
   - Receive bundle: validate manifest and checked
     `sum(size) == declared_len` immediately after chunk 0; reject `-o -`
     cleanly; default output directory `./nulldrop-<drop_id_8>/` (or
     `-o <dir>`), refusing if existing and non-empty without `--force`; stream
     to per-file `0600` `.part` files; rename all only after `final_flag = 1`
     authenticates; unlink all `.part` files (and remove newly created dir) on
     any `FormatError`; support download resume by mapping `received_bytes` to
     `(file_index, offset)`.
   - Update `--json` output (`SendJsonOut` / `ReceiveJsonOut`) with optional
     `bundle_files` metadata.
   - Integration and negative tests in `crates/cli/tests/bundles.rs` (3-file
     round-trip including 0-byte file, SHA-256 verification, 1-license bundle,
     `--separate` legacy mode, mid-bundle upload/download resume, duplicate
     filename, path traversal `../evil`, size sum mismatch, truncated final
     chunk unlinking all `.part` files, non-empty target dir refused without
     `--force`, `-o -` rejected).
5. **Web (`web/src/main.ts`, `web/src/index.html`, `web/src/styles.css`,
   `web/src/i18n/{en,hu}.ts`):**
   - Selecting `2..=20` files creates a single bundle drop (works with 1
     license).
   - Validate unique sanitized names and `<= 4096 B` metadata before PoW and
     drop creation; omit-filename mode uses synthetic names `file-01.bin`,
     `file-02.bin`, ...
   - Stream concatenated `File` slices sequentially into `WasmStreamSealerV2`
     without buffering all files in RAM.
   - Receive bundle: verify `sum(size) === opener.declared_len()` after
     chunk 0; slice decrypted bytes into per-file `Blob`s; render
     paper-manifest bundle table with filename (`.textContent` only), human
     size, per-file **Download** button, and **Download all** button.
   - Unit and Playwright e2e tests in `web/tests/` (bundle send -> receive
     manifest -> verify downloaded bytes, licensed bundle send,
     tamper/traversal manifest rejection).

## Out of scope
- Wire-format version bump (`0x03`).
- Relay changes.
- Nested subdirectories or symlinks in bundles (flat sanitized filenames
  only).
- TAR/ZIP/compression libraries in Rust or JS.
- External package manager manifests (`winget`, `scoop`, `AUR`) — follow-up
  after `v2.1.0` tag.

## Done means
- `cargo test --workspace` green (including `bundles` integration and negative
  tests).
- `cargo test -p nulldrop-crypto --features wasm` green.
- `cargo clippy --workspace -- -D warnings` and `cargo fmt --check` clean.
- `cargo audit --deny warnings` clean.
- `wasm-pack build crates/crypto --target web --features wasm` green.
- `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
  green.
- Security grep checks (`localStorage|sessionStorage|indexedDB|cookie`,
  `console.`, `<canvas`, `innerHTML`) pass.
- Fresh-session security review against `harness/review-security.md` -> `SHIP`.
