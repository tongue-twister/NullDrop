---
title: ADR-005 — Multi-File Bundles via v2 Encrypted Metadata Manifest
status: accepted
date: 2026-12-28
baseline: v2.0.0 (b71e672)
tags:
  - adr
  - bundles
  - wire-format
  - cli
  - web
---

# ADR-005: Multi-File Bundles via v2 Encrypted Metadata Manifest

## Context
Before `v2.1.0`, sending multiple files created N independent drops, N share links, and required N single-use licenses (blocking multi-file sends on licensed relays). Users need a 1-link, 1-drop, 1-license multi-file transfer without adding archive-parser dependencies, compression side-channels, or a new wire-format version.

## Decisions

### 1. Raw Concatenated Stream + v2 Encrypted Metadata Manifest (`kind: "bundle"`)
- **Choice:** Keep wire format `version = 0x02` (`docs/FORMAT.md §10`, `crates/crypto/src/format.rs` untouched). Payload bytes (`original_len`) are the exact concatenation `file_0 || file_1 || ... || file_{N-1}`. Encrypted `metadata_json` (`<= 4096 B`) carries:
  ```json
  {
    "kind": "bundle",
    "files": [
      { "name": "report.pdf", "size": 1048576, "mime": "application/pdf" },
      { "name": "notes.txt", "size": 512 }
    ]
  }
  ```
- **Why:** Zero new Rust crates or JS dependencies (`docs/FORMAT.md §9`, `Cargo.lock`, `web/package-lock.json` untouched); zero compression side-channels; zero TAR/ZIP parser-differential or ZipSlip surface; 100% streaming on CLI; fits ~60–80 files (and all 20 Web files) inside the 4 KiB metadata cap.
- **Rejected:** TAR or ZIP container inside `file_bytes`; bumping wire format to `0x03`.

### 2. Flat Sanitized Filenames Only & Duplicate Rejection
- **Choice:** Every `entry.name` MUST pass `sanitize_filename` (no directory separators, no `..`, no reserved Windows names, no control/NUL chars). Duplicate sanitized filenames are rejected on **both** send and receive (case-insensitive check on Windows / case-insensitive canonical check across all platforms so cross-OS bundles never collide on Windows/macOS).
- **Why:** Eliminates directory-traversal, symlink, and silent-overwrite attacks cleanly across Windows, macOS, and Linux.
- **Rejected:** Nested directory trees (`a/b/c.txt`) in `v2.1`; silent overwrite or auto-renaming of duplicate entries on receive.

### 3. Bundle by Default on v2 (`2+` Files)
- **Choice:** Passing `2+` files to `nulldrop send` (with default `--wire-format v2`) or selecting `2+` files in the Web UI creates a single bundle drop (1 link, 1 license). CLI provides `--separate` (and `--wire-format v1`) to opt into legacy independent per-file drops.
- **Why:** Makes 1-link/1-license the zero-friction default and immediately unlocks licensed multi-file sends on hosted relays.
- **Rejected:** Opt-in `--bundle` flag while keeping N-drop spam as default.

### 4. CLI Extraction Directory & Atomic `.part` Lifecycle (Rule 8)
- **Choice:** CLI `receive` extracts bundles into `./nulldrop-<drop_id_8>/` by default (or `-o <dir>`), refusing if the target directory already exists and is non-empty unless `--force` is passed. Each file streams to an owner-only (`0600`) `.part` file; all `.part` files are renamed to final names **only after** `final_flag = 1` authenticates. On any `FormatError`, all `.part` files are unlinked immediately (and the directory removed if created by this run). `-o -` (stdout) is rejected cleanly for bundles.
- **Why:** Prevents loose-file clutter/collisions in CWD and preserves Rule 8 zero-unauthenticated-plaintext guarantees.
- **Rejected:** Dumping extracted files loose into CWD; staging a single `.bundle.part` file that doubles disk space.

### 5. Web Receive Manifest UI
- **Choice:** Web decrypts the bundle stream into memory, slices into per-file `Blob`s by `entry.size`, and renders a manifest table with per-file **Download** buttons plus a **Download all** button.
- **Why:** Zero runtime JS dependencies, zero browser storage (Rule 7), and no second full-size ZIP buffer in RAM.
- **Rejected:** Client-side JS ZIP archive generation.

### 6. Packaging Split (`cargo-binstall` in `v2.1.0`; External PMs After Tag)
- **Choice:** Add `[package.metadata.binstall]` to `crates/cli/Cargo.toml` in `v2.1.0`. Submit `winget`, `scoop`, and `AUR` manifests in a follow-up packaging pass once `v2.1.0` binaries and `SHA256SUMS.txt` are published.
- **Why:** Keeps `v2.1.0` security review focused on bundle code while giving external package managers final `v2.1.0` release URLs and hashes.

## Links
- Spec: [[03-Specs/v2-1-multi-file-bundles|v2.1 Multi-File Bundles Spec]]
- [[01-Architecture/System-Overview|System Overview]]
- [[02-ADRs/ADR-001-Wire-Format-v1-and-v2|ADR-001: Wire Format v1 & v2]]
