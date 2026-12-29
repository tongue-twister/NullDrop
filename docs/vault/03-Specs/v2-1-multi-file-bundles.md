---
title: v2.1 — Multi-File Bundles & cargo-binstall Metadata
slug: v2-1-multi-file-bundles
status: done
baseline: v2.0.0 (b71e672)
phase: Phase 18
---

# v2.1 — Multi-File Bundles (1 Link, 1 Drop, 1 License)

## Goal
Allow CLI and Web senders to transmit `2+` files as a **single v2 encrypted drop** (1 share link, 1 claim, 1 single-use license) using a raw concatenated payload and an encrypted JSON bundle manifest inside the existing 4 KiB v2 metadata block — with zero new dependencies and zero relay or wire-version changes. Also add `[package.metadata.binstall]` to `crates/cli/Cargo.toml`.

## Non-Goals
- No wire-format version bump (`version = 0x02` unchanged; `crates/crypto/src/format.rs` untouched).
- No relay changes (`crates/relay/` untouched — relay remains strictly blind).
- No nested subdirectories or symlinks in bundles (flat sanitized filenames only).
- No TAR/ZIP/compression libraries in Rust or JS (`docs/FORMAT.md §9`, `Cargo.lock`, `web/package-lock.json` untouched).
- No `winget` / `scoop` / `AUR` manifests in this phase (follow-up after `v2.1.0` tag).

## Locked Decisions
See [[02-ADRs/ADR-005-Multi-File-Bundles|ADR-005: Multi-File Bundles]].

## Protocol / Wire Contract (Spec-Fix Commit First -> `docs/FORMAT.md §10.2`)
1. **Bundle Metadata JSON Schema (inside existing `0..=4096 B` v2 `metadata_json`):**
   ```json
   {
     "kind": "bundle",
     "files": [
       { "name": "<sanitized_filename>", "size": 1048576, "mime": "<optional>" }
     ]
   }
   ```
   - `kind`: must equal `"bundle"` (single-file v2 metadata omits `kind` and uses `{"filename": ..., "mime": ...}`).
   - `files`: non-empty array (`len >= 1`). Each entry requires `name` (non-empty string) and `size` (integer `>= 0`; `0`-byte files allowed); `mime` is optional.
   - **Total size invariant:** Checked sum of `entry.size` MUST equal `original_len` (`StreamOpener::declared_len()`). Mismatch or `u64` overflow -> reject stream before writing/exposing any file.
   - **Filename & duplicate validation:** Every `entry.name` MUST pass `sanitize_filename`. Reject if any entry sanitizes to `None`/empty, or if any two entries have colliding case-insensitive sanitized names (`to_ascii_lowercase()`).
   - **4 KiB cap:** Senders MUST serialize and check `metadata_bytes.len() <= 4096` *before* creating a drop. On overflow, fail with a clear usage error (`"bundle metadata exceeds 4 KiB limit; send fewer files or shorter filenames"`).
   - **`--no-name-in-url` / Omit filename:** For bundles, replacing real filenames with synthetic names (`file-01.bin`, `file-02.bin`, ...) keeps the manifest valid while omitting original filenames from encrypted metadata.
2. **Concatenated Payload:** `file_0 || file_1 || ... || file_{N-1}` with `original_len = sum(file_i.size)`. Same PURB padding (`§10.3`) and `0x02` preamble (`§10.1`).
3. **Relay compatibility:** Zero relay changes. Relay sees one opaque drop and consumes one single-use license.

## Exact Files to Touch

### Stage 1 — Spec-Fix (Docs Commit First)
- `docs/FORMAT.md` (§10.2: document `kind: "bundle"` metadata schema & validation rules; do NOT touch §9).
- `harness/phase-18-bundles.md` (phase checklist & acceptance criteria).
- `CHANGELOG.md` (add `## [2.1.0]` section).

### Stage 2 — Implementation
- `crates/crypto/src/wasm.rs`: Add read-only getter `WasmStreamOpener::declared_len(&self) -> Option<f64>` (wraps existing `StreamOpener::declared_len()` at `crates/crypto/src/incremental.rs:540`). Do NOT touch `format.rs`.
- `crates/cli/Cargo.toml`: Add `[package.metadata.binstall]` for `nulldrop-{ version }-{ target }` GitHub Release binaries (`pkg-fmt = "bin"`). No dependency changes.
- `crates/cli/src/commands.rs`, `crates/cli/src/main.rs`, `crates/cli/src/state.rs`:
  - Default `2+` files on `--wire-format v2` to bundle mode (1 drop, 1 link, 1 license — allow `--license` with bundled multi-file sends!).
  - Add `--separate` flag on `send` to opt into legacy 1-drop-per-file behavior (and keep `--wire-format v1` separate; reject `--separate` + `--license` as before).
  - Validate on send: all paths exist & are regular files, sanitized basenames are non-empty & case-insensitively unique, total metadata JSON `<= 4096 B`.
  - Implement `ConcatReader` over ordered file list for zero-copy streaming upload + v2-aware `UploadState` resume (`bundle_files` list).
  - Receive bundle: validate manifest + `sum(size) == declared_len` immediately after chunk 0; reject `-o -` cleanly; default output dir `./nulldrop-<drop_id_8>/` (or `-o <dir>`), refuse if existing & non-empty without `--force`; stream to per-file `0600` `.part` files; rename all to final names ONLY after `final_flag = 1` authenticates; unlink ALL `.part` files (and remove newly created dir) on any `FormatError`; support download resume by mapping `received_bytes` to `(file_index, offset)`.
  - Update `--json` output (`SendJsonOut` / `ReceiveJsonOut`) cleanly with optional `bundle_files` metadata.
- `web/src/main.ts`, `web/src/index.html`, `web/src/styles.css`, `web/src/i18n/{en,hu}.ts`:
  - Selecting `2..=20` files creates a single bundle drop (works with 1 license! Remove the licensed multi-file block when bundling).
  - Validate unique sanitized names & `<= 4096 B` metadata before PoW/drop creation.
  - Stream concatenated `File` slices sequentially into `WasmStreamSealerV2` without buffering all files in RAM.
  - Receive bundle: check `sum(size) === opener.declared_len()` after chunk 0; slice decrypted bytes into per-file `Blob`s; render paper-manifest bundle table with filename (`.textContent` only!), human size, per-file **Download** button, and **Download all** button.
- Tests:
  - `crates/cli/tests/bundles.rs` (round-trip 3 files including 0-byte file, SHA-256 match, licensed 1-license bundle, `--separate` legacy mode, resume interrupted mid-bundle upload & download, negative tests: duplicate filename, path traversal `../evil`, size sum mismatch, truncated final chunk unlinks all `.part` files, non-empty target dir refused without `--force`, `-o -` rejected).
  - `web/tests/` unit + Playwright e2e (bundle send -> receive manifest -> verify downloaded bytes, licensed bundle send, tamper/traversal manifest rejection).

## Security Invariants Check
- **Rule 1 & 7:** DEK stays fragment-only; zero browser storage; all filenames rendered via `.textContent` (never `innerHTML`).
- **Rule 8:** Every extracted file goes to an owner-only (`0600`) `.part` file and is unlinked immediately on any `FormatError`; no partial plaintext survives failed authentication.
- **Rule 10 & 12:** 1 single-use license burned atomically for the bundle drop; `#p1.` password unwraps DEK before claim and protects all bundled filenames + contents.
- **Protected boundaries untouched:** `docs/THREAT_MODEL.md`, `docs/FORMAT.md §9`, `crates/crypto/src/format.rs`, `crates/license/**`, `Cargo.lock`, `web/package-lock.json`.

## Verification ("Done Means")
- `cargo test --workspace` green (including new `bundles` integration & negative tests)
- `cargo test -p nulldrop-crypto --features wasm` green
- `cargo clippy --workspace -- -D warnings` & `cargo fmt --check` clean
- `cargo audit --deny warnings` clean
- `wasm-pack build crates/crypto --target web --features wasm` green
- `cd web; npm run typecheck; npm run build; npm run test; npm run test:e2e` green
- Fresh-session security review against `harness/review-security.md` -> `SHIP`
