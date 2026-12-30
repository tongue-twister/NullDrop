//! STREAM-based chunked AEAD sealing and opening.
//! Normative spec: docs/FORMAT.md.

use std::io::{self, Read, Write};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::format::{
    next_purb_bucket, FormatError, CHUNK_SIZE, HEADER_LEN, HKDF_INFO, MAGIC, NONCE_PREFIX_LEN,
    NONCE_PREFIX_OFFSET, RESERVED2_OFFSET, RESERVED_OFFSET, SALT_LEN, TAG_LEN, VERSION,
};

pub(crate) const CHUNK_SIZE_USIZE: usize = CHUNK_SIZE as usize;
pub(crate) const FRAME_MAX_LEN: usize = CHUNK_SIZE_USIZE + TAG_LEN;
pub(crate) const LEN_PREFIX_SIZE: usize = 8;
const NONCE_LEN: usize = 12;

/// Generates a 32-byte random data encryption key (DEK) from the OS CSPRNG.
pub fn generate_file_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).expect("OS CSPRNG unavailable");
    key
}

/// Seals `original_len` bytes from `reader` into `writer` using a fresh random
/// 20-byte salt and 7-byte nonce prefix.
pub fn seal_stream<R: Read, W: Write>(
    key: &[u8; 32],
    original_len: u64,
    reader: R,
    writer: W,
) -> Result<(), FormatError> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::getrandom(&mut salt).map_err(csprng_io_error)?;

    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    loop {
        getrandom::getrandom(&mut nonce_prefix).map_err(csprng_io_error)?;
        if !is_all_zero_nonce_prefix(&nonce_prefix) {
            break;
        }
    }

    seal_stream_inner(key, original_len, salt, nonce_prefix, reader, writer)
}

/// Deterministic variant of [`seal_stream`] for generating and verifying
/// known-answer test vectors. Rejects an all-zero `nonce_prefix` with
/// [`FormatError::HeaderNoncePrefixZero`].
#[cfg(feature = "test-vectors")]
pub fn seal_stream_deterministic<R: Read, W: Write>(
    key: &[u8; 32],
    original_len: u64,
    salt: [u8; SALT_LEN],
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    reader: R,
    writer: W,
) -> Result<(), FormatError> {
    seal_stream_inner(key, original_len, salt, nonce_prefix, reader, writer)
}

/// Opens and authenticates a NullDrop v1 stream from `reader`, writing the
/// exact original plaintext bytes to `writer`.
pub fn open_stream<R: Read, W: Write>(
    key: &[u8; 32],
    mut reader: R,
    mut writer: W,
) -> Result<(), FormatError> {
    let mut preamble = [0u8; HEADER_LEN];
    reader.read_exact(&mut preamble)?;

    let (salt, nonce_prefix) = validate_preamble(&preamble)?;
    let cipher = derive_cipher(key, &salt)?;

    let mut current_frame = vec![0u8; FRAME_MAX_LEN];
    let mut next_frame = vec![0u8; FRAME_MAX_LEN];

    let mut current_len = read_up_to(&mut reader, &mut current_frame)?;
    if current_len == 0 {
        return Err(FormatError::ChunkAuth);
    }

    let mut index: u32 = 0;
    let mut len_prefix_buf = [0u8; LEN_PREFIX_SIZE];
    let mut len_prefix_filled: usize = 0;
    let mut declared_len: Option<u64> = None;
    let mut written_file_bytes: u64 = 0;
    let mut total_decrypted_bytes: u64 = 0;

    loop {
        let next_len = read_up_to(&mut reader, &mut next_frame)?;
        if current_len < FRAME_MAX_LEN && next_len > 0 {
            return Err(FormatError::ChunkAuth);
        }

        let is_final = next_len == 0;
        if current_len < TAG_LEN {
            return Err(FormatError::ChunkAuth);
        }

        let nonce_bytes = build_nonce(&nonce_prefix, index, is_final);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &current_frame[..current_len],
                        aad: &preamble,
                    },
                )
                .map_err(|_| FormatError::ChunkAuth)?,
        );

        total_decrypted_bytes = total_decrypted_bytes
            .checked_add(plaintext.len() as u64)
            .ok_or(FormatError::LengthPrefixInvalid)?;

        let mut slice: &[u8] = &plaintext;
        if len_prefix_filled < LEN_PREFIX_SIZE {
            let need = LEN_PREFIX_SIZE - len_prefix_filled;
            let take = need.min(slice.len());
            len_prefix_buf[len_prefix_filled..len_prefix_filled + take]
                .copy_from_slice(&slice[..take]);
            len_prefix_filled += take;
            slice = &slice[take..];

            if len_prefix_filled == LEN_PREFIX_SIZE {
                declared_len = Some(u64::from_be_bytes(len_prefix_buf));
            }
        }

        if let Some(target_len) = declared_len {
            if written_file_bytes < target_len && !slice.is_empty() {
                let remaining = target_len - written_file_bytes;
                let to_write = usize::try_from(remaining)
                    .unwrap_or(usize::MAX)
                    .min(slice.len());
                writer.write_all(&slice[..to_write])?;
                written_file_bytes += to_write as u64;
            }
        }

        if is_final {
            break;
        }

        index = index.checked_add(1).ok_or(FormatError::ChunkAuth)?;
        std::mem::swap(&mut current_frame, &mut next_frame);
        current_len = next_len;
    }

    let Some(target_len) = declared_len else {
        return Err(FormatError::LengthPrefixInvalid);
    };

    let available_body = total_decrypted_bytes
        .checked_sub(LEN_PREFIX_SIZE as u64)
        .ok_or(FormatError::LengthPrefixInvalid)?;
    if target_len > available_body {
        return Err(FormatError::LengthPrefixInvalid);
    }

    Ok(())
}

fn seal_stream_inner<R: Read, W: Write>(
    key: &[u8; 32],
    original_len: u64,
    salt: [u8; SALT_LEN],
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    mut reader: R,
    mut writer: W,
) -> Result<(), FormatError> {
    if is_all_zero_nonce_prefix(&nonce_prefix) {
        return Err(FormatError::HeaderNoncePrefixZero);
    }

    let preamble = build_preamble(&salt, &nonce_prefix);
    let cipher = derive_cipher(key, &salt)?;
    let pad_len = compute_pad_len(original_len)?;

    let total_plaintext_len = (LEN_PREFIX_SIZE as u64)
        .checked_add(original_len)
        .and_then(|v| v.checked_add(pad_len))
        .ok_or(FormatError::LengthPrefixInvalid)?;
    let chunk_size_u64 = u64::from(CHUNK_SIZE);
    let total_chunks = total_plaintext_len.div_ceil(chunk_size_u64);
    if total_chunks > u64::from(u32::MAX) {
        return Err(FormatError::LengthPrefixInvalid);
    }

    writer.write_all(&preamble)?;

    let len_prefix = original_len.to_be_bytes();
    let mut len_prefix_pos: usize = 0;
    let mut file_bytes_remaining: u64 = original_len;
    let mut pad_bytes_remaining: u64 = pad_len;

    let mut chunk_buf = Zeroizing::new(vec![0u8; CHUNK_SIZE_USIZE]);
    let mut remaining_total = total_plaintext_len;

    for chunk_idx in 0..total_chunks {
        let this_len =
            usize::try_from(remaining_total.min(chunk_size_u64)).expect("chunk size fits in usize");
        let buf = &mut chunk_buf[..this_len];
        let mut offset = 0usize;

        if len_prefix_pos < LEN_PREFIX_SIZE && offset < this_len {
            let take = (LEN_PREFIX_SIZE - len_prefix_pos).min(this_len - offset);
            buf[offset..offset + take]
                .copy_from_slice(&len_prefix[len_prefix_pos..len_prefix_pos + take]);
            len_prefix_pos += take;
            offset += take;
        }

        if file_bytes_remaining > 0 && offset < this_len {
            let want = usize::try_from(file_bytes_remaining.min((this_len - offset) as u64))
                .expect("bounded by CHUNK_SIZE");
            reader.read_exact(&mut buf[offset..offset + want])?;
            file_bytes_remaining -= want as u64;
            offset += want;
        }

        if offset < this_len {
            let pad_here = this_len - offset;
            debug_assert!(pad_bytes_remaining >= pad_here as u64);
            buf[offset..this_len].fill(0);
            pad_bytes_remaining -= pad_here as u64;
        }

        let is_final = chunk_idx + 1 == total_chunks;
        let nonce_bytes = build_nonce(&nonce_prefix, chunk_idx as u32, is_final);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &chunk_buf[..this_len],
                    aad: &preamble,
                },
            )
            .map_err(|_| FormatError::ChunkAuth)?;

        writer.write_all(&ciphertext)?;
        remaining_total -= this_len as u64;
    }

    Ok(())
}

pub(crate) fn compute_pad_len(original_len: u64) -> Result<u64, FormatError> {
    let chunk_size = u64::from(CHUNK_SIZE);
    let unpadded_len = (LEN_PREFIX_SIZE as u64)
        .checked_add(original_len)
        .ok_or(FormatError::LengthPrefixInvalid)?;
    let min_chunks = unpadded_len.div_ceil(chunk_size);
    if min_chunks > u64::from(u32::MAX) {
        return Err(FormatError::LengthPrefixInvalid);
    }
    let unpadded_total = (HEADER_LEN as u64)
        .checked_add(unpadded_len)
        .and_then(|v| v.checked_add((TAG_LEN as u64).checked_mul(min_chunks)?))
        .ok_or(FormatError::LengthPrefixInvalid)?;

    let mut bucket = next_purb_bucket(unpadded_total);
    loop {
        let mut n = min_chunks.max(
            bucket
                .saturating_sub(HEADER_LEN as u64)
                .div_ceil(FRAME_MAX_LEN as u64),
        );
        while let Some(tag_bytes) = (TAG_LEN as u64).checked_mul(n) {
            if n > u64::from(u32::MAX) {
                return Ok(0);
            }
            let Some(overhead) = (HEADER_LEN as u64).checked_add(tag_bytes) else {
                break;
            };
            let Some(padded_len) = bucket.checked_sub(overhead) else {
                break;
            };
            if padded_len < unpadded_len {
                break;
            }
            let needed_chunks = padded_len.div_ceil(chunk_size);
            if needed_chunks == n {
                return Ok(padded_len - unpadded_len);
            }
            if needed_chunks < n {
                break;
            }
            n += 1;
        }
        let Some(next_start) = bucket.checked_add(1) else {
            break;
        };
        let next_bucket = next_purb_bucket(next_start);
        if next_bucket <= bucket {
            break;
        }
        bucket = next_bucket;
    }

    Ok(0)
}

pub(crate) fn build_preamble(
    salt: &[u8; SALT_LEN],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
) -> [u8; HEADER_LEN] {
    let mut preamble = [0u8; HEADER_LEN];
    preamble[0..4].copy_from_slice(&MAGIC);
    preamble[4] = VERSION;
    let chunk_be = CHUNK_SIZE.to_be_bytes();
    preamble[5..8].copy_from_slice(&chunk_be[1..4]);
    preamble[8..8 + SALT_LEN].copy_from_slice(salt);
    // preamble[28..32] is reserved = 0x00000000
    preamble[NONCE_PREFIX_OFFSET..NONCE_PREFIX_OFFSET + NONCE_PREFIX_LEN]
        .copy_from_slice(nonce_prefix);
    // preamble[39] is reserved2 = 0x00
    preamble
}

pub(crate) fn validate_preamble(
    preamble: &[u8; HEADER_LEN],
) -> Result<([u8; SALT_LEN], [u8; NONCE_PREFIX_LEN]), FormatError> {
    if preamble[0..4] != MAGIC {
        return Err(FormatError::HeaderMagic);
    }
    if preamble[4] != VERSION {
        return Err(FormatError::HeaderVersion);
    }
    let chunk_size = u32::from_be_bytes([0, preamble[5], preamble[6], preamble[7]]);
    if chunk_size != CHUNK_SIZE {
        return Err(FormatError::HeaderChunkSize);
    }
    if preamble[RESERVED_OFFSET..RESERVED_OFFSET + 4] != [0u8; 4] {
        return Err(FormatError::HeaderReservedNonzero);
    }
    if preamble[RESERVED2_OFFSET] != 0x00 {
        return Err(FormatError::HeaderReserved2Nonzero);
    }

    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    nonce_prefix
        .copy_from_slice(&preamble[NONCE_PREFIX_OFFSET..NONCE_PREFIX_OFFSET + NONCE_PREFIX_LEN]);
    if is_all_zero_nonce_prefix(&nonce_prefix) {
        return Err(FormatError::HeaderNoncePrefixZero);
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&preamble[8..8 + SALT_LEN]);

    Ok((salt, nonce_prefix))
}

pub(crate) fn derive_cipher(
    key: &[u8; 32],
    salt: &[u8; SALT_LEN],
) -> Result<Aes256Gcm, FormatError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), key);
    let mut stream_key = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO, stream_key.as_mut())
        .map_err(|_| FormatError::ChunkAuth)?;
    Aes256Gcm::new_from_slice(stream_key.as_ref()).map_err(|_| FormatError::ChunkAuth)
}

pub(crate) fn build_nonce(
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    index: u32,
    is_final: bool,
) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..NONCE_PREFIX_LEN].copy_from_slice(nonce_prefix);
    nonce[NONCE_PREFIX_LEN..NONCE_PREFIX_LEN + 4].copy_from_slice(&index.to_be_bytes());
    nonce[NONCE_LEN - 1] = u8::from(is_final);
    nonce
}

pub(crate) fn is_all_zero_nonce_prefix(nonce_prefix: &[u8; NONCE_PREFIX_LEN]) -> bool {
    bool::from(nonce_prefix.ct_eq(&[0u8; NONCE_PREFIX_LEN]))
}

fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

pub(crate) fn csprng_io_error(err: getrandom::Error) -> FormatError {
    FormatError::Io(io::Error::other(err.to_string()))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn compute_pad_len_rejects_oversized_original_len() {
        let err = compute_pad_len(1u64 << 56).unwrap_err();
        assert!(
            matches!(err, FormatError::LengthPrefixInvalid),
            "got {err:?}"
        );

        let key = [0x11u8; 32];
        let mut out = Vec::new();
        let seal_err = seal_stream(&key, 1u64 << 56, Cursor::new(&[]), &mut out).unwrap_err();
        assert!(
            matches!(seal_err, FormatError::LengthPrefixInvalid),
            "got {seal_err:?}"
        );
    }

    #[test]
    fn compute_pad_len_advances_past_purb_dead_zone() {
        // Bucket 192 * 2^22 = 805_306_368 lies in the 16-byte inter-chunk dead zone
        // ((805_306_368 - 40) % 65_552 == 8). Sizes around 764..=768 MiB whose
        // first candidate bucket is 192 * 2^22 must advance to the next PURB bucket
        // (193 * 2^22 = 809_500_672) instead of returning pad_len == 0.
        let dead_bucket: u64 = 192 * (1u64 << 22);
        let next_bucket: u64 = 193 * (1u64 << 22);
        assert_eq!(next_purb_bucket(dead_bucket), dead_bucket);
        assert_eq!(next_purb_bucket(dead_bucket + 1), next_bucket);

        for original_len in [
            764 * 1024 * 1024u64,
            765 * 1024 * 1024u64,
            766 * 1024 * 1024u64,
            767 * 1024 * 1024u64,
            805_000_000u64,
        ] {
            let pad_len = compute_pad_len(original_len).expect("valid pad_len");
            assert!(
                pad_len > 0,
                "original_len={original_len} must not fall back to zero padding"
            );
            let padded_len = (LEN_PREFIX_SIZE as u64) + original_len + pad_len;
            let chunks = padded_len.div_ceil(u64::from(CHUNK_SIZE));
            let wire_total = (HEADER_LEN as u64) + padded_len + (TAG_LEN as u64) * chunks;
            assert_eq!(
                wire_total,
                next_purb_bucket(wire_total),
                "wire_total={wire_total} for original_len={original_len} must equal a valid PURB bucket"
            );
            assert_eq!(wire_total, next_bucket);
        }
    }
}
