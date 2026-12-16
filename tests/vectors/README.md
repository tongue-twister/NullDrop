Known-answer test vectors for `nulldrop-crypto` (Phase 01).

Each vector is a triple:
- *.input.bin    — plaintext file bytes (original_len bytes)
- *.expected.bin — sealed stream (40-byte preamble + chunk frames)
- *.json         — { key_hex, salt_hex, nonce_prefix_hex,
                     original_len, expected_total_len }

expected_total_len is a member of the PURB bucket set and equals
40 + (8 + original_len + pad_len) + 16 * chunk_count for that vector.
