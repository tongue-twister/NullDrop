# Phase 01 — Crypto core

## Task: Implement the NullDrop crypto core (MVP)

### Read first
- AGENTS.md
- docs/FORMAT.md (normative wire format, all sections)
- docs/THREAT_MODEL.md (adversaries A1–A3)

### Instruction
1. Implement crates/crypto with these public items:
   - generate_file_key() -> [u8; 32]
   - seal_stream(key, reader, writer) -> Result<StreamHeader>
   - open_stream(key, header, reader, writer) -> Result<()>
2. Follow docs/FORMAT.md exactly:
   - 40-byte preamble at stream offset 0..40.
   - Chunk frames: AES-256-GCM, 64 KiB plaintext chunks, 96-bit nonce,
     128-bit tag. Preamble is AAD to every chunk.
   - StreamKey = HKDF-SHA256(DEK, salt, "nulldrop/v1/segment").
   - Nonce = nonce_prefix(7) || uint32_be(index) || final_flag(1).
     nonce_prefix is at stream bytes 32..39.
   - Padding inside last chunk plaintext:
     tail_bytes || 0x00*pad_len || uint16_be(len(tail_bytes)),
     pad_len chosen so total ciphertext length lands on the next
     PURB bucket (docs/FORMAT.md §7).
3. Implement header validation per docs/FORMAT.md §2, with the six
   distinct error codes listed there.
4. Implement next_purb_bucket per docs/FORMAT.md §7.

### Constraints
- The dependency allowlist in docs/FORMAT.md §9 is normative.
  Any addition requires a human-approved edit to that section, a
  Cargo.lock review, and a cargo audit --deny warnings pass.
- No I/O types in the public API; take Read/Write generics.
- Do not implement PQ crypto in this phase.
- Every function must be deterministic given key, salt, and input.

### Done means
- [ ] Known-answer test vectors under tests/vectors/.
- [ ] Negative tests: wrong key, truncated stream, reordered chunk,
      duplicated chunk, extended stream with valid prefix.
- [ ] Header validation tests: non-zero reserved, non-zero reserved2,
      and all-zero nonce_prefix each fail with the specific error code.
- [ ] Padding round-trip for lengths
      {0, 1, 65534, 65535, 65536, 65537, 131072, 131073}:
      sealed total length equals next_purb_bucket(needed), and
      open_stream returns byte-identical plaintext.
- [ ] cargo test -p nulldrop-crypto green.
- [ ] cargo test -p nulldrop-crypto --features wasm green.
- [ ] cargo clippy -p nulldrop-crypto -- -D warnings clean.
- [ ] cargo audit --deny warnings clean.
