//! Drop ID generation, validation, and domain-separated hashing (docs/API.md §1.2).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::ApiError;

pub const DROP_ID_RAW_BYTES: usize = 16;
pub const DROP_ID_ENCODED_LEN: usize = 22;

const DB_KEY_DOMAIN: &[u8] = b"nulldrop/v1/drop-id";
const LOG_ID_DOMAIN: &[u8] = b"nulldrop/v1/log-id";

/// Derived identifiers for a drop. Raw `drop_id` is intentionally omitted here
/// so it is never accidentally persisted or logged.
#[derive(Debug, Clone)]
pub struct DropKey {
    pub db_key: String,
    pub log_id: String,
}

/// Generates a fresh 128-bit CSPRNG drop ID, returning `(raw_base64url, derived)`.
pub fn generate_drop_id() -> Result<(String, DropKey), ApiError> {
    let mut raw = [0u8; DROP_ID_RAW_BYTES];
    getrandom::getrandom(&mut raw).map_err(|_| ApiError::Internal)?;
    let encoded = URL_SAFE_NO_PAD.encode(raw);
    let derived = derive_from_bytes(&raw);
    Ok((encoded, derived))
}

/// Decodes and validates a client-supplied `:id` path parameter.
/// Requires canonical unpadded base64url decoding to exactly 16 bytes.
pub fn parse_drop_id(encoded: &str) -> Result<DropKey, ApiError> {
    if encoded.len() != DROP_ID_ENCODED_LEN {
        return Err(ApiError::BadRequest("invalid drop_id length".to_string()));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ApiError::BadRequest("invalid drop_id encoding".to_string()))?;
    if decoded.len() != DROP_ID_RAW_BYTES {
        return Err(ApiError::BadRequest("invalid drop_id length".to_string()));
    }
    // Reject non-canonical trailing bits in the final base64url character.
    if URL_SAFE_NO_PAD.encode(&decoded) != encoded {
        return Err(ApiError::BadRequest("non-canonical drop_id".to_string()));
    }
    let mut bytes = [0u8; DROP_ID_RAW_BYTES];
    bytes.copy_from_slice(&decoded);
    Ok(derive_from_bytes(&bytes))
}

/// Constant-time comparison of two `db_key` hex strings.
pub fn ct_eq_db_key(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn derive_from_bytes(raw: &[u8; DROP_ID_RAW_BYTES]) -> DropKey {
    let mut db_hasher = Sha256::new();
    db_hasher.update(DB_KEY_DOMAIN);
    db_hasher.update(raw);
    let db_key = hex::encode(db_hasher.finalize());

    let mut log_hasher = Sha256::new();
    log_hasher.update(LOG_ID_DOMAIN);
    log_hasher.update(raw);
    let log_full = hex::encode(log_hasher.finalize());
    let log_id = log_full[..16].to_string();

    DropKey { db_key, log_id }
}
