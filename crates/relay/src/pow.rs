//! Proof-of-work verification and adaptive difficulty (docs/ABUSE.md §3).

use sha2::{Digest, Sha256};

use crate::error::ApiError;

pub const POW_NONCE_BYTES: usize = 32;
pub const POW_NONCE_HEX_LEN: usize = 64;

/// Generates a 32-byte random PoW challenge nonce encoded as 64 lowercase hex chars.
pub fn generate_nonce_hex() -> Result<String, ApiError> {
    let mut bytes = [0u8; POW_NONCE_BYTES];
    getrandom::getrandom(&mut bytes).map_err(|_| ApiError::Internal)?;
    Ok(hex::encode(bytes))
}

/// Validates and decodes a 64-char lowercase hex PoW nonce into 32 raw bytes.
pub fn decode_nonce_hex(nonce_hex: &str) -> Result<[u8; POW_NONCE_BYTES], ApiError> {
    if nonce_hex.len() != POW_NONCE_HEX_LEN {
        return Err(ApiError::PowInvalid("invalid pow nonce length".to_string()));
    }
    if !nonce_hex
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ApiError::PowInvalid(
            "pow nonce must be lowercase hex".to_string(),
        ));
    }
    let bytes = hex::decode(nonce_hex)
        .map_err(|_| ApiError::PowInvalid("invalid pow nonce hex".to_string()))?;
    let arr: [u8; POW_NONCE_BYTES] = bytes
        .try_into()
        .map_err(|_| ApiError::PowInvalid("invalid pow nonce length".to_string()))?;
    Ok(arr)
}

/// Verifies `SHA-256(nonce_bytes(32) || uint64_be(counter))` has at least
/// `difficulty` leading zero bits (MSB-first).
pub fn verify_pow(nonce_bytes: &[u8; POW_NONCE_BYTES], counter: u64, difficulty: u8) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(nonce_bytes);
    hasher.update(counter.to_be_bytes());
    let digest = hasher.finalize();

    let zeros = leading_zero_bits(&digest);
    zeros >= u32::from(difficulty)
}

/// Computes adaptive difficulty over the sliding 60-second creation window.
pub fn compute_adaptive_difficulty(base: u8, threshold: u64, max: u8, window_count: u64) -> u8 {
    let bump = if threshold == 0 {
        0
    } else {
        window_count / threshold
    };
    let raw = u64::from(base).saturating_add(bump);
    raw.min(u64::from(max)) as u8
}

fn leading_zero_bits(bytes: &[u8]) -> u32 {
    let mut count = 0u32;
    for &b in bytes {
        if b == 0 {
            count += 8;
        } else {
            count += b.leading_zeros();
            break;
        }
    }
    count
}
