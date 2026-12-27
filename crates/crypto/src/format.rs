//! Wire-format constants, error types, and PURB bucket helper.
//! Normative spec: docs/FORMAT.md.

use thiserror::Error;

pub const MAGIC: [u8; 4] = *b"NDRP";
pub const VERSION: u8 = 0x01;
pub const VERSION_V2: u8 = 0x02;
pub const CHUNK_SIZE: u32 = 65_536;
pub const SALT_LEN: usize = 20;
pub const NONCE_PREFIX_LEN: usize = 7;
pub const TAG_LEN: usize = 16;
pub const HEADER_LEN: usize = 40;
pub const MAX_METADATA_BYTES: usize = 4096;
pub const METADATA_LEN_SIZE: usize = 4;

pub const NONCE_PREFIX_OFFSET: usize = 32;
pub const RESERVED_OFFSET: usize = 28;
pub const RESERVED2_OFFSET: usize = 39;

pub const HKDF_INFO: &[u8] = b"nulldrop/v1/segment";
pub const HKDF_INFO_V2: &[u8] = b"nulldrop/v2/segment";

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("header magic mismatch")]
    HeaderMagic,
    #[error("header version mismatch")]
    HeaderVersion,
    #[error("header chunk_size mismatch")]
    HeaderChunkSize,
    #[error("header reserved field non-zero")]
    HeaderReservedNonzero,
    #[error("header reserved2 field non-zero")]
    HeaderReserved2Nonzero,
    #[error("header nonce_prefix is all zeros")]
    HeaderNoncePrefixZero,

    /// Any chunk-level failure: AEAD tag mismatch, wrong key,
    /// reordered, duplicated, truncated, extended, zero frames,
    /// short frame followed by more bytes. Collapsed on purpose.
    #[error("chunk authentication failed")]
    ChunkAuth,

    /// The uint64 length prefix exceeds the total decrypted plaintext.
    #[error("length prefix invalid")]
    LengthPrefixInvalid,

    /// v2 metadata exceeds `MAX_METADATA_BYTES` (4096 bytes).
    #[error("metadata length exceeds maximum ({0} > {1})")]
    MetadataTooLarge(usize, usize),

    /// v2 metadata bytes are not valid UTF-8.
    #[error("metadata is not valid UTF-8")]
    MetadataInvalidUtf8,

    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// Smallest PURB bucket (m * 2^e, 1 <= m <= 255, e >= 0) >= `needed`.
pub fn next_purb_bucket(needed: u64) -> u64 {
    let mut best = u64::MAX;
    for e in 0..48u32 {
        let base = 1u64.checked_shl(e);
        let base = match base {
            Some(b) => b,
            None => continue,
        };
        // m such that m*base >= needed, clamped to 1..=255
        let m = needed.div_ceil(base).max(1);
        if m > 255 {
            continue;
        }
        let candidate = m * base;
        if candidate >= needed && candidate < best {
            best = candidate;
        }
    }
    debug_assert!(best != u64::MAX, "needed too large for PURB bucket set");
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_is_at_least_needed() {
        for n in [1u64, 2, 40, 41, 65535, 65536, 65537, 131072, 131073] {
            let b = next_purb_bucket(n);
            assert!(b >= n, "bucket {b} < needed {n}");
        }
    }

    #[test]
    fn bucket_matches_form() {
        // every bucket must be m * 2^e with 1 <= m <= 255
        for n in [1u64, 100, 10_000, 1_000_000, 100_000_000] {
            let b = next_purb_bucket(n);
            let mut m = b;
            while m % 2 == 0 && m > 255 {
                m /= 2;
            }
            assert!(m >= 1 && m <= 255, "bucket {b} reduced to {m}");
        }
    }

    #[test]
    fn small_overhead_on_large_inputs() {
        for n in [1_000_000u64, 10_000_000, 100_000_000] {
            let b = next_purb_bucket(n);
            let ratio = b as f64 / n as f64;
            assert!(ratio < 1.02, "overhead too high: {ratio}");
        }
    }
}
