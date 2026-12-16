# NullDrop — Wire Format (normative)

Version: 1
Status: normative. Changes require a human-approved edit to this file
and a security review pass.

## 1. Stream layout

A NullDrop stream is a 40-byte preamble followed by one or more chunk
frames. The preamble is plaintext. Chunk frames are AEAD ciphertext.

    offset  size  field
    0       4     magic        = "NDRP" (0x4E 0x44 0x52 0x50)
    4       1     version      = 0x01
    5       3     chunk_size   = 0x010000 (65536, big-endian)
    8       20    salt         (random per stream)
    28      4     reserved     = 0x00000000
    32      7     nonce_prefix (random per stream)
    39      1     reserved2    = 0x00
    40      ...   chunk frames

A chunk frame is: ciphertext || tag(16 bytes).
Plaintext of one chunk is at most chunk_size bytes.

## 2. Header validation

open_stream reads exactly 40 bytes and MUST reject with a distinct error
code if any of the following holds:

- magic != "NDRP"                       -> ERR_HEADER_MAGIC
- version != 0x01                       -> ERR_HEADER_VERSION
- chunk_size != 0x010000                -> ERR_HEADER_CHUNK_SIZE
- reserved != 0x00000000                -> ERR_HEADER_RESERVED_NONZERO
- reserved2 != 0x00                     -> ERR_HEADER_RESERVED2_NONZERO
- nonce_prefix == 0x00 * 7              -> ERR_HEADER_NONCE_PREFIX_ZERO

reserved and reserved2 are the v2+ extension hooks. Unknown values are
rejected, not ignored, to prevent silent downgrade.

## 3. Key derivation

- DEK: 32 random bytes, generated on the sender, lives only in the
  URL fragment. Never transmitted.
- StreamKey = HKDF-SHA256(DEK,
                           salt  = header.salt,
                           info  = "nulldrop/v1/segment",
                           len   = 32)

A fresh random salt per stream is mandatory. It is what keeps nonces
apart across streams that reuse a DEK.

## 4. AEAD

AES-256-GCM. 96-bit nonce. 128-bit tag. 64 KiB plaintext chunks.
The 40-byte preamble is passed as AAD to every chunk.

This is the STREAM construction. 64 KiB chunks keep memory at
O(chunk size) and avoid the per-message plaintext limit of GCM.

## 5. Nonce

    nonce(12) = nonce_prefix(7) || uint32_be(index)(4) || final_flag(1)

- nonce_prefix comes from stream offset 32..39.
- index starts at 0 and MUST equal previous_index + 1.
- final_flag is 1 on the last chunk, 0 on all others.

open_stream MUST reject, each with a distinct error code:

- index != previous_index + 1              -> ERR_CHUNK_OUT_OF_ORDER
- any chunk after a chunk with final_flag=1 -> ERR_CHUNK_AFTER_FINAL
- stream ends without seeing final_flag=1  -> ERR_STREAM_TRUNCATED
- AEAD tag mismatch                         -> ERR_CHUNK_AUTH

These four checks together detect reordering, truncation, extension,
and chunk duplication.

## 6. Padding (sender-side rule)

Padding is encrypted. It lives inside the last chunk's plaintext. It
never creates an extra chunk beyond what the file needs.

Last chunk plaintext:

    last_plaintext = tail_bytes
                  || 0x00 * pad_len
                  || uint16_be(len(tail_bytes))

where:
- tail_bytes is the actual final bytes of the file, 1..=65535 bytes.
  If the file length is an exact multiple of 64 KiB, the last chunk is
  a full chunk and tail_bytes may be 0 bytes (see empty-file rule).
- pad_len is chosen so the total ciphertext length lands on the next
  PURB bucket (see §7). pad_len is in
  0..=(65535 - len(tail_bytes) - 2).
- The final 2 bytes of the last chunk plaintext are always
  uint16_be(len(tail_bytes)). open_stream reads these 2 bytes, strips
  them, strips the pad_len zero bytes, and returns the original length.

Padding bytes are 0x00 but this is not a security property: they are
inside the AEAD and indistinguishable from random after encryption.
The uint16_be tail marker is the only structural signal, also inside
the AEAD.

Empty-file rule: a 0-byte file produces one chunk whose plaintext is
exactly uint16_be(0), padded per §7. open_stream returns an empty file.

## 7. PURB length buckets (sender-side rule)

Buckets are the PURB length set:

    buckets = { m * 2^e | e in 0..48, m in 1..=255 }   # dedup, sorted

Bucket selection:

    target_bucket = smallest bucket >= (40
                                        + ciphertext_body_len
                                        + 16 * chunk_count
                                        + 2)

where ciphertext_body_len is the total plaintext length, chunk_count is
ceil((ciphertext_body_len + 2) / 65536), and +2 accounts for the tail
marker. The sender pads the last chunk so total ciphertext length equals
target_bucket.

The receiver does not need to know the bucket rule. It reads the last 2
bytes of the last chunk and truncates. Bucket rule is therefore
sender-side and reviewer-side only, which means it can be refined in a
future version without breaking wire compatibility.

## 8. URL fragment

    https://<host>/d/<drop_id>#<base64url(DEK)>

The fragment is never sent in HTTP requests. It is the only place the
key is stored. Clients MUST strip the fragment before building any HTTP
request. A unit test MUST assert this for every client.

## 9. Dependencies (normative allowlist)

The crypto crate may depend on exactly these crates (workspace-pinned):

    aes-gcm  0.10.x
    hkdf     0.12.x
    sha2     0.10.x
    getrandom 0.2.x
    thiserror 1.x
    zeroize  1.x
    subtle   2.x

Dev-dependencies: hex 0.4.x.

Any addition requires a human-approved change to this section, a
Cargo.lock diff review, and a `cargo audit --deny warnings` pass.
