#!/usr/bin/env python3
"""Independent NullDrop v1 KAT vector generator.

Implements the normative wire format in docs/FORMAT.md independently of
nulldrop-crypto (using Python stdlib + cryptography AESGCM) so the
known-answer vectors cross-check the Rust implementation rather than
being self-generated from it.

Deterministic and reproducible: uses fixed inputs and parameters only,
no randomness. Writes triples into the same directory as this script.

Usage:
    python3 tests/vectors/generate.py
"""

import hashlib
import hmac
import json
import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OUT_DIR = Path(__file__).resolve().parent
MAGIC = b"NDRP"
VERSION = 1
CHUNK_SIZE = 65536
HEADER_LEN = 40
TAG_LEN = 16
HKDF_INFO = b"nulldrop/v1/segment"


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


def next_purb_bucket(needed: int) -> int:
    best = None
    for e in range(48):
        base = 1 << e
        m = max(1, (needed + base - 1) // base)
        if m > 255:
            continue
        cand = m * base
        if cand >= needed and (best is None or cand < best):
            best = cand
    assert best is not None
    return best


def compute_pad_len(original_len: int) -> int:
    unpadded_len = 8 + original_len
    min_chunks = (unpadded_len + CHUNK_SIZE - 1) // CHUNK_SIZE
    unpadded_total = HEADER_LEN + unpadded_len + TAG_LEN * min_chunks
    bucket = next_purb_bucket(unpadded_total)
    n = min_chunks
    while True:
        overhead = HEADER_LEN + TAG_LEN * n
        if overhead + unpadded_len > bucket:
            break
        padded_len = bucket - overhead
        if (padded_len + CHUNK_SIZE - 1) // CHUNK_SIZE == n:
            return padded_len - unpadded_len
        n += 1
    return 0


def seal_independent(key: bytes, salt: bytes, nonce_prefix: bytes, data: bytes) -> bytes:
    assert len(key) == 32
    assert len(salt) == 20
    assert len(nonce_prefix) == 7 and nonce_prefix != b"\x00" * 7

    preamble = (
        MAGIC
        + bytes([VERSION])
        + struct.pack(">I", CHUNK_SIZE)[1:]
        + salt
        + b"\x00" * 4
        + nonce_prefix
        + b"\x00"
    )
    assert len(preamble) == HEADER_LEN

    stream_key = hkdf_sha256(key, salt, HKDF_INFO, 32)
    aesgcm = AESGCM(stream_key)

    original_len = len(data)
    pad_len = compute_pad_len(original_len)
    plaintext = struct.pack(">Q", original_len) + data + (b"\x00" * pad_len)

    chunks = [
        plaintext[i : i + CHUNK_SIZE] for i in range(0, len(plaintext), CHUNK_SIZE)
    ]
    out = bytearray(preamble)
    for idx, chunk in enumerate(chunks):
        is_final = 1 if idx == len(chunks) - 1 else 0
        nonce = nonce_prefix + struct.pack(">I", idx) + bytes([is_final])
        assert len(nonce) == 12
        out.extend(aesgcm.encrypt(nonce, chunk, preamble))
    return bytes(out)


def pattern(n: int) -> bytes:
    return bytes((i * 37 + 13) & 0xFF for i in range(n))


VECTORS = [
    (
        "v01_empty",
        bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3"),
        bytes.fromhex("01020304050607"),
        b"",
    ),
    (
        "v02_hello",
        bytes.fromhex("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"),
        bytes.fromhex("102030405060708090a0b0c0d0e0f00102030405"),
        bytes.fromhex("11223344556677"),
        b"NullDrop v1 test vector.",
    ),
    (
        "v03_boundary_65536",
        bytes.fromhex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        bytes.fromhex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        bytes.fromhex("cccccccccccccc"),
        pattern(65536),
    ),
    (
        "v04_multi_131073",
        bytes.fromhex("5555555555555555555555555555555555555555555555555555555555555555"),
        bytes.fromhex("1234567890abcdef1234567890abcdef12345678"),
        bytes.fromhex("fedcba98765432"),
        pattern(131073),
    ),
]


def main() -> None:
    for name, key, salt, nonce_prefix, data in VECTORS:
        sealed = seal_independent(key, salt, nonce_prefix, data)
        assert next_purb_bucket(len(sealed)) == len(sealed), (
            f"{name}: {len(sealed)} not a PURB bucket"
        )
        (OUT_DIR / f"{name}.input.bin").write_bytes(data)
        (OUT_DIR / f"{name}.expected.bin").write_bytes(sealed)
        meta = {
            "key_hex": key.hex(),
            "salt_hex": salt.hex(),
            "nonce_prefix_hex": nonce_prefix.hex(),
            "original_len": len(data),
            "expected_total_len": len(sealed),
        }
        (OUT_DIR / f"{name}.json").write_text(
            json.dumps(meta, indent=2) + "\n", encoding="utf-8"
        )
        print(
            f"Generated {name}: original_len={len(data)}, expected_total_len={len(sealed)}"
        )


if __name__ == "__main__":
    main()
