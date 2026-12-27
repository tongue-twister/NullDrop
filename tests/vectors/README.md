Known-answer test vectors for `nulldrop-crypto` (wire format v1 and v2).

Vectors `v01`–`v04` are wire format v1 (no metadata in stream).
Vectors `v05`–`v08` are wire format v2 (encrypted metadata in stream).

Each vector is a triple:
- *.input.bin    — plaintext file bytes (original_len bytes)
- *.expected.bin — sealed stream (40-byte preamble + chunk frames)
- *.json         — { [version], key_hex, salt_hex, nonce_prefix_hex,
                     original_len, [metadata_len, metadata_json],
                     expected_total_len }

expected_total_len is a member of the PURB bucket set and equals
40 + (8 + original_len + pad_len) + 16 * chunk_count for v1 vectors, or
40 + (12 + metadata_len + original_len + pad_len) + 16 * chunk_count for v2 vectors.

## Generator

The vectors are produced by `tests/vectors/generate.py`, a standalone,
deterministic Python implementation of `docs/FORMAT.md` (using the Python
standard library and `cryptography`'s `AESGCM`).

`generate.py` is intentionally an independent implementation rather than a
Rust generator in `nulldrop-crypto`, so the KATs cross-check the crate's
HKDF-SHA256, preamble AAD, nonce construction, length-prefix framing, and
PURB padding instead of being generated from the code under test.

To regenerate and verify reproducibility:

```sh
pip install cryptography
python3 tests/vectors/generate.py
cargo test -p nulldrop-crypto --test vectors --features test-vectors
```

Re-running `generate.py` must produce byte-identical `*.input.bin`,
`*.expected.bin`, and `*.json` files.
