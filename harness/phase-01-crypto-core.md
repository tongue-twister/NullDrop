# Phase 01 — Crypto core

## Task: Implement the NullDrop crypto core (MVP)

### Read first
- AGENTS.md
- docs/FORMAT.md (normative wire format, all sections)
- docs/THREAT_MODEL.md (adversaries A1–A3)

### Instruction
1. Implement crates/crypto with these public items:
   - generate_file_key() -> [u8; 32]
   - seal_stream(key, original_len, reader, writer)
     -> Result<(), FormatError>
   - open_stream(key, reader, writer) -> Result<(), FormatError>
   - #[cfg(feature = "test-vectors")]
     seal_stream_deterministic(key, original_len, salt, nonce_prefix,
                               reader, writer)
     -> Result<(), FormatError>
2. Follow docs/FORMAT.md exactly:
   - 40-byte preamble at stream offset 0..40.
   - Plaintext = uint64_be(original_len) || file_bytes || 0x00*pad_len.
   - Chunked uniformly into 64 KiB chunks, each AEAD-sealed with
     AES-256-GCM, 96-bit nonce, 128-bit tag, preamble as AAD.
   - StreamKey = HKDF-SHA256(DEK, salt, "nulldrop/v1/segment").
   - Nonce = nonce_prefix(7) || uint32_be(index) || final_flag(1).
     nonce_prefix is at stream bytes 32..39.
   - pad_len per docs/FORMAT.md §7; total ciphertext length equals
     the PURB bucket exactly.
3. Implement header validation per docs/FORMAT.md §2, with the six
   distinct error codes listed there.
4. Implement next_purb_bucket per docs/FORMAT.md §7.
5. seal_stream reads exactly original_len bytes from reader; a short
   reader returns Io(UnexpectedEof). Both seal_stream and
   seal_stream_deterministic reject nonce_prefix == [0u8; 7] with
   HeaderNoncePrefixZero.

### Constraints
- The dependency allowlist in docs/FORMAT.md §9 is normative.
  Any addition requires a human-approved edit to that section, a
  Cargo.lock review, and a cargo audit --deny warnings pass.
- No I/O types in the public API; take Read/Write generics.
- Do not implement PQ crypto in this phase.
- Every function must be deterministic given key, salt, and input.

### Done means
- [ ] Known-answer test vectors under tests/vectors/ per its README.
- [ ] Negative tests: wrong key, truncated stream, reordered chunk,
      duplicated chunk, extended stream, zero frames — each returns
      ChunkAuth.
- [ ] Header validation tests, one per header error code (6 total),
      including the by-hand all-zero nonce_prefix case (Option A:
      construct the 40-byte preamble directly, no seal hook).
- [ ] Canary test: valid preamble + one sealed chunk whose plaintext
      is uint64_be(0) opens to an empty file with Ok.
- [ ] Length-prefix test: declared length exceeding decrypted
      plaintext returns LengthPrefixInvalid.
- [ ] Padding round-trip for lengths {0, 1, 65534, 65535, 65536,
      65537, 131072, 131073, 1048576}: sealed total length is exactly
      the target PURB bucket, and open_stream returns byte-identical
      plaintext.
- [ ] cargo test -p nulldrop-crypto green.
- [ ] cargo test -p nulldrop-crypto --features wasm green.
- [ ] cargo test -p nulldrop-crypto --test vectors --features test-vectors green.
- [ ] cargo clippy -p nulldrop-crypto -- -D warnings clean.
- [ ] cargo audit --deny warnings clean.
