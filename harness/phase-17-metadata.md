# Phase 17 — Wire Format v2 (Encrypted Metadata)

Release: `v2.0.0` (major bump — wire format change).

## Goal
Move filename and optional MIME type out of the URL fragment (`&n=`) into the
AEAD-encrypted stream, closing the last real threat-model gap where `&n=` leaked
the filename even on `#p1.` password-protected links.

## Normative Specification
- `docs/FORMAT.md §10` — preamble version `0x02`, HKDF info
  `b"nulldrop/v2/segment"`, plaintext framing
  `uint64_be(original_len) || uint32_be(metadata_len) || metadata_json_bytes || file_bytes || 0x00 * pad_len`,
  `MAX_METADATA_BYTES = 4096`, PURB padding over `12 + metadata_len + original_len`.
- `docs/THREAT_MODEL.md` — `&n=` leak closed in v2; untrusted metadata JSON
  parsing mitigated by 4 KiB cap, UTF-8 validation, and `sanitize_filename`.

## Locked Decisions
1. `format.rs`: add `VERSION_V2 = 0x02`, `HKDF_INFO_V2`, `MAX_METADATA_BYTES = 4096`,
   `METADATA_LEN_SIZE = 4`, `FormatError::MetadataTooLarge(usize, usize)`,
   `FormatError::MetadataInvalidUtf8`. Leave v1 constants and behavior unchanged.
2. Crypto crate is JSON-agnostic (zero new dependencies): validates size and
   UTF-8; CLI (`serde_json`) and Web (`JSON.parse`) parse/build JSON.
3. Web v2 uses Blob download (`a.download` from decrypted metadata); no
   `showSaveFilePicker` for v2.
4. CLI v2 without `-o` resolves target filename from chunk 0 metadata; if target
   exists without `--force`, fails cleanly noting the drop was already claimed.
5. `HeaderVersion` maps to an explicit update hint in v2.0+ clients.
6. CLI `send` defaults to `--wire-format v2`; `--wire-format v1` preserved for
   backward compat. `--no-name-in-url` in v2 emits empty metadata.
7. Resume state (`UploadState` / `DownloadState`) stores `wire_version`,
   `metadata_len`, and `metadata_bytes`; v2 offset math accounts for
   `8 + 4 + metadata_len`.

## Verification Gates
- `cargo fmt --check`, `cargo test --workspace`, `cargo clippy --workspace -- -D warnings`
- `cargo test -p nulldrop-crypto --test vectors --features test-vectors` (v01–v08)
- `cargo test -p nulldrop-crypto --test metadata_format`
- `cargo test -p nulldrop-cli --test metadata`
- `cargo audit --deny warnings`
- `wasm-pack build crates/crypto --target web --features wasm`
- `cd web && npm ci && npm run typecheck && npm run build && npm run test && npm run test:e2e`
- Zero diff on `crates/relay/`, `crates/license/`, `web/package-lock.json`, and
  no new crates in `Cargo.lock`.
