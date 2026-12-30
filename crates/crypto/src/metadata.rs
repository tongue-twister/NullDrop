//! Wire format v2: encrypted metadata inside the AEAD stream.
//! Normative spec: docs/FORMAT.md §10.
//!
//! `nulldrop-crypto` is JSON-agnostic: metadata is validated for size
//! (`<= MAX_METADATA_BYTES`) and UTF-8 validity, while JSON parsing and
//! filename sanitization live in the CLI and Web clients.

use std::io::{self, Read, Write};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::format::{
    next_purb_bucket, FormatError, CHUNK_SIZE, HEADER_LEN, HKDF_INFO, HKDF_INFO_V2, MAGIC,
    MAX_METADATA_BYTES, METADATA_LEN_SIZE, NONCE_PREFIX_LEN, NONCE_PREFIX_OFFSET, RESERVED2_OFFSET,
    RESERVED_OFFSET, SALT_LEN, TAG_LEN, VERSION, VERSION_V2,
};
use crate::stream::{
    build_nonce, csprng_io_error, is_all_zero_nonce_prefix, CHUNK_SIZE_USIZE, FRAME_MAX_LEN,
    LEN_PREFIX_SIZE,
};

pub(crate) const V2_FIXED_PREFIX_SIZE: usize = LEN_PREFIX_SIZE + METADATA_LEN_SIZE;

/// Detected stream wire format version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireVersion {
    V1,
    V2,
}

impl WireVersion {
    pub fn as_u8(self) -> u8 {
        match self {
            Self::V1 => VERSION,
            Self::V2 => VERSION_V2,
        }
    }
}

/// Validates that v2 metadata bytes fit within [`MAX_METADATA_BYTES`] and are
/// valid UTF-8. Empty metadata (`&[]`) is valid.
pub fn validate_metadata_bytes(bytes: &[u8]) -> Result<(), FormatError> {
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(FormatError::MetadataTooLarge(
            bytes.len(),
            MAX_METADATA_BYTES,
        ));
    }
    if std::str::from_utf8(bytes).is_err() {
        return Err(FormatError::MetadataInvalidUtf8);
    }
    Ok(())
}

/// Seals `original_len` bytes from `reader` plus `metadata` UTF-8 bytes into
/// `writer` using wire format v2 (`version = 0x02`, HKDF info `nulldrop/v2/segment`).
pub fn seal_stream_v2<R: Read, W: Write>(
    key: &[u8; 32],
    original_len: u64,
    metadata: &[u8],
    reader: R,
    writer: W,
) -> Result<(), FormatError> {
    validate_metadata_bytes(metadata)?;

    let mut salt = [0u8; SALT_LEN];
    getrandom::getrandom(&mut salt).map_err(csprng_io_error)?;

    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    loop {
        getrandom::getrandom(&mut nonce_prefix).map_err(csprng_io_error)?;
        if !is_all_zero_nonce_prefix(&nonce_prefix) {
            break;
        }
    }

    seal_stream_v2_inner(
        key,
        original_len,
        metadata,
        salt,
        nonce_prefix,
        reader,
        writer,
    )
}

/// Deterministic variant of [`seal_stream_v2`] for KAT vector verification.
#[cfg(feature = "test-vectors")]
pub fn seal_stream_v2_deterministic<R: Read, W: Write>(
    key: &[u8; 32],
    original_len: u64,
    metadata: &[u8],
    salt: [u8; SALT_LEN],
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    reader: R,
    writer: W,
) -> Result<(), FormatError> {
    seal_stream_v2_inner(
        key,
        original_len,
        metadata,
        salt,
        nonce_prefix,
        reader,
        writer,
    )
}

/// Opens and authenticates a NullDrop v2 stream from `reader`, writing the
/// exact original plaintext bytes to `writer` and returning the validated
/// UTF-8 metadata bytes (empty `Vec` if `metadata_len == 0`).
pub fn open_stream_v2<R: Read, W: Write>(
    key: &[u8; 32],
    mut reader: R,
    writer: W,
) -> Result<Vec<u8>, FormatError> {
    let mut preamble = [0u8; HEADER_LEN];
    reader.read_exact(&mut preamble)?;

    let (version, salt, nonce_prefix) = validate_preamble_any(&preamble)?;
    if version != VERSION_V2 {
        return Err(FormatError::HeaderVersion);
    }

    open_stream_v2_with_preamble(key, &preamble, &salt, &nonce_prefix, reader, writer)
}

/// Auto-detects wire format v1 (`0x01`) or v2 (`0x02`) from the 40-byte
/// preamble, writes the exact original plaintext bytes to `writer`, and
/// returns `(WireVersion, metadata_bytes)` (empty `Vec` for v1 or v2 with
/// `metadata_len == 0`).
pub fn open_stream_auto<R: Read, W: Write>(
    key: &[u8; 32],
    mut reader: R,
    writer: W,
) -> Result<(WireVersion, Vec<u8>), FormatError> {
    let mut preamble = [0u8; HEADER_LEN];
    reader.read_exact(&mut preamble)?;

    let (version, salt, nonce_prefix) = validate_preamble_any(&preamble)?;
    match version {
        VERSION => {
            open_stream_v1_with_preamble(key, &preamble, &salt, &nonce_prefix, reader, writer)?;
            Ok((WireVersion::V1, Vec::new()))
        }
        VERSION_V2 => {
            let meta =
                open_stream_v2_with_preamble(key, &preamble, &salt, &nonce_prefix, reader, writer)?;
            Ok((WireVersion::V2, meta))
        }
        _ => Err(FormatError::HeaderVersion),
    }
}

fn seal_stream_v2_inner<R: Read, W: Write>(
    key: &[u8; 32],
    original_len: u64,
    metadata: &[u8],
    salt: [u8; SALT_LEN],
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    mut reader: R,
    mut writer: W,
) -> Result<(), FormatError> {
    validate_metadata_bytes(metadata)?;
    if is_all_zero_nonce_prefix(&nonce_prefix) {
        return Err(FormatError::HeaderNoncePrefixZero);
    }

    let metadata_len = metadata.len() as u32;
    let preamble = build_preamble_v2(&salt, &nonce_prefix);
    let cipher = derive_cipher_for_version(key, &salt, VERSION_V2)?;
    let pad_len = compute_pad_len_v2(original_len, metadata_len)?;

    let prefix_len = (V2_FIXED_PREFIX_SIZE as u64)
        .checked_add(u64::from(metadata_len))
        .ok_or(FormatError::LengthPrefixInvalid)?;
    let total_plaintext_len = prefix_len
        .checked_add(original_len)
        .and_then(|v| v.checked_add(pad_len))
        .ok_or(FormatError::LengthPrefixInvalid)?;
    let chunk_size_u64 = u64::from(CHUNK_SIZE);
    let total_chunks = total_plaintext_len.div_ceil(chunk_size_u64);
    if total_chunks > u64::from(u32::MAX) {
        return Err(FormatError::LengthPrefixInvalid);
    }

    writer.write_all(&preamble)?;

    let mut prefix_bytes =
        Zeroizing::new(Vec::with_capacity(V2_FIXED_PREFIX_SIZE + metadata.len()));
    prefix_bytes.extend_from_slice(&original_len.to_be_bytes());
    prefix_bytes.extend_from_slice(&metadata_len.to_be_bytes());
    prefix_bytes.extend_from_slice(metadata);

    let mut prefix_pos: usize = 0;
    let mut file_bytes_remaining: u64 = original_len;
    let mut pad_bytes_remaining: u64 = pad_len;

    let mut chunk_buf = Zeroizing::new(vec![0u8; CHUNK_SIZE_USIZE]);
    let mut remaining_total = total_plaintext_len;

    for chunk_idx in 0..total_chunks {
        let this_len =
            usize::try_from(remaining_total.min(chunk_size_u64)).expect("chunk size fits in usize");
        let buf = &mut chunk_buf[..this_len];
        let mut offset = 0usize;

        if prefix_pos < prefix_bytes.len() && offset < this_len {
            let take = (prefix_bytes.len() - prefix_pos).min(this_len - offset);
            buf[offset..offset + take]
                .copy_from_slice(&prefix_bytes[prefix_pos..prefix_pos + take]);
            prefix_pos += take;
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

fn open_stream_v1_with_preamble<R: Read, W: Write>(
    key: &[u8; 32],
    preamble: &[u8; HEADER_LEN],
    salt: &[u8; SALT_LEN],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    mut reader: R,
    mut writer: W,
) -> Result<(), FormatError> {
    let cipher = derive_cipher_for_version(key, salt, VERSION)?;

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

        let nonce_bytes = build_nonce(nonce_prefix, index, is_final);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &current_frame[..current_len],
                        aad: preamble,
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

fn open_stream_v2_with_preamble<R: Read, W: Write>(
    key: &[u8; 32],
    preamble: &[u8; HEADER_LEN],
    salt: &[u8; SALT_LEN],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    mut reader: R,
    mut writer: W,
) -> Result<Vec<u8>, FormatError> {
    let cipher = derive_cipher_for_version(key, salt, VERSION_V2)?;

    let mut current_frame = vec![0u8; FRAME_MAX_LEN];
    let mut next_frame = vec![0u8; FRAME_MAX_LEN];

    let mut current_len = read_up_to(&mut reader, &mut current_frame)?;
    if current_len == 0 {
        return Err(FormatError::ChunkAuth);
    }

    let mut index: u32 = 0;
    let mut declared_len: Option<u64> = None;
    let mut metadata_len: usize = 0;
    let mut metadata_bytes: Option<Zeroizing<Vec<u8>>> = None;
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

        let nonce_bytes = build_nonce(nonce_prefix, index, is_final);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &current_frame[..current_len],
                        aad: preamble,
                    },
                )
                .map_err(|_| FormatError::ChunkAuth)?,
        );

        total_decrypted_bytes = total_decrypted_bytes
            .checked_add(plaintext.len() as u64)
            .ok_or(FormatError::LengthPrefixInvalid)?;

        let slice: &[u8] = if index == 0 {
            if plaintext.len() < V2_FIXED_PREFIX_SIZE {
                return Err(FormatError::LengthPrefixInvalid);
            }
            let orig_len =
                u64::from_be_bytes(plaintext[0..LEN_PREFIX_SIZE].try_into().expect("8 bytes"));
            let meta_len_u32 = u32::from_be_bytes(
                plaintext[LEN_PREFIX_SIZE..V2_FIXED_PREFIX_SIZE]
                    .try_into()
                    .expect("4 bytes"),
            );
            let meta_len = meta_len_u32 as usize;
            if meta_len > MAX_METADATA_BYTES {
                return Err(FormatError::MetadataTooLarge(meta_len, MAX_METADATA_BYTES));
            }
            let header_end = V2_FIXED_PREFIX_SIZE + meta_len;
            if plaintext.len() < header_end {
                return Err(FormatError::LengthPrefixInvalid);
            }
            let meta = &plaintext[V2_FIXED_PREFIX_SIZE..header_end];
            validate_metadata_bytes(meta)?;

            declared_len = Some(orig_len);
            metadata_len = meta_len;
            metadata_bytes = Some(Zeroizing::new(meta.to_vec()));
            &plaintext[header_end..]
        } else {
            &plaintext
        };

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
    let prefix_total = (V2_FIXED_PREFIX_SIZE as u64)
        .checked_add(metadata_len as u64)
        .ok_or(FormatError::LengthPrefixInvalid)?;
    let available_body = total_decrypted_bytes
        .checked_sub(prefix_total)
        .ok_or(FormatError::LengthPrefixInvalid)?;
    if target_len > available_body {
        return Err(FormatError::LengthPrefixInvalid);
    }

    Ok(metadata_bytes
        .map(|mut z| std::mem::take(&mut *z))
        .unwrap_or_default())
}

pub(crate) fn compute_pad_len_v2(original_len: u64, metadata_len: u32) -> Result<u64, FormatError> {
    if metadata_len as usize > MAX_METADATA_BYTES {
        return Err(FormatError::MetadataTooLarge(
            metadata_len as usize,
            MAX_METADATA_BYTES,
        ));
    }
    let chunk_size = u64::from(CHUNK_SIZE);
    let unpadded_len = (V2_FIXED_PREFIX_SIZE as u64)
        .checked_add(u64::from(metadata_len))
        .and_then(|v| v.checked_add(original_len))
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

pub(crate) fn build_preamble_v2(
    salt: &[u8; SALT_LEN],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
) -> [u8; HEADER_LEN] {
    let mut preamble = [0u8; HEADER_LEN];
    preamble[0..4].copy_from_slice(&MAGIC);
    preamble[4] = VERSION_V2;
    let chunk_be = CHUNK_SIZE.to_be_bytes();
    preamble[5..8].copy_from_slice(&chunk_be[1..4]);
    preamble[8..8 + SALT_LEN].copy_from_slice(salt);
    preamble[NONCE_PREFIX_OFFSET..NONCE_PREFIX_OFFSET + NONCE_PREFIX_LEN]
        .copy_from_slice(nonce_prefix);
    preamble
}

pub(crate) fn validate_preamble_any(
    preamble: &[u8; HEADER_LEN],
) -> Result<(u8, [u8; SALT_LEN], [u8; NONCE_PREFIX_LEN]), FormatError> {
    if preamble[0..4] != MAGIC {
        return Err(FormatError::HeaderMagic);
    }
    let version = preamble[4];
    if version != VERSION && version != VERSION_V2 {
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

    Ok((version, salt, nonce_prefix))
}

/// Validates a 40-byte v1 or v2 preamble and derives the 32-byte per-stream
/// AES-256-GCM key using HKDF-SHA256 with the version-matched info string.
pub fn derive_stream_key_from_preamble(
    key: &[u8; 32],
    preamble_bytes: &[u8],
) -> Result<Zeroizing<[u8; 32]>, FormatError> {
    let preamble: [u8; HEADER_LEN] = preamble_bytes
        .try_into()
        .map_err(|_| FormatError::ChunkAuth)?;
    let (version, salt, _nonce_prefix) = validate_preamble_any(&preamble)?;
    derive_stream_key_for_version(key, &salt, version)
}

pub(crate) fn derive_stream_key_for_version(
    key: &[u8; 32],
    salt: &[u8; SALT_LEN],
    version: u8,
) -> Result<Zeroizing<[u8; 32]>, FormatError> {
    let info = match version {
        VERSION => HKDF_INFO,
        VERSION_V2 => HKDF_INFO_V2,
        _ => return Err(FormatError::HeaderVersion),
    };
    let hk = Hkdf::<Sha256>::new(Some(salt), key);
    let mut stream_key = Zeroizing::new([0u8; 32]);
    hk.expand(info, stream_key.as_mut())
        .map_err(|_| FormatError::ChunkAuth)?;
    Ok(stream_key)
}

pub(crate) fn derive_cipher_for_version(
    key: &[u8; 32],
    salt: &[u8; SALT_LEN],
    version: u8,
) -> Result<Aes256Gcm, FormatError> {
    let stream_key = derive_stream_key_for_version(key, salt, version)?;
    Aes256Gcm::new_from_slice(stream_key.as_ref()).map_err(|_| FormatError::ChunkAuth)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_pad_len_v2_advances_past_purb_dead_zone() {
        let next_bucket: u64 = 193 * (1u64 << 22);
        for (original_len, meta_len) in [
            (764 * 1024 * 1024u64, 0u32),
            (765 * 1024 * 1024u64, 64u32),
            (767 * 1024 * 1024u64, 512u32),
            (805_000_000u64, 128u32),
        ] {
            let pad_len = compute_pad_len_v2(original_len, meta_len).expect("valid pad_len");
            assert!(
                pad_len > 0,
                "original_len={original_len} meta_len={meta_len} must not fall back to zero padding"
            );
            let padded_len =
                (V2_FIXED_PREFIX_SIZE as u64) + u64::from(meta_len) + original_len + pad_len;
            let chunks = padded_len.div_ceil(u64::from(CHUNK_SIZE));
            let wire_total = (HEADER_LEN as u64) + padded_len + (TAG_LEN as u64) * chunks;
            assert_eq!(wire_total, next_purb_bucket(wire_total));
            assert_eq!(wire_total, next_bucket);
        }
    }
}
