//! RFC 9474 Blind-Signed Quota Credits (`ndc1.`) verifier and strict RSA-2048
//! SPKI -> PKCS#1 DER extractor using existing `ring 0.17` (zero new crates).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nulldrop_license::parse_rfc3339_unix;
use ring::signature::{UnparsedPublicKey, ED25519, RSA_PSS_2048_8192_SHA384};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use time::{Date, Month, PrimitiveDateTime, Time};

use crate::error::ApiError;

pub const CREDIT_UNIT_BYTES: u64 = 268_435_456; // 256 MiB (0.25 GiB)
pub const MAX_CREDITS_PER_REQUEST: usize = 64;
pub const CREDIT_TTL_LONG_THRESHOLD_SECS: u64 = 30 * 86_400; // 30 days
pub const CREDIT_TTL_LONG_MULTIPLIER: u32 = 2;
pub const EPOCH_VALIDITY_SECS: i64 = 90 * 86_400; // 90 days
pub const EPOCH_CERT_DOMAIN: &[u8] = b"nulldrop/v1/epoch-cert\0";
pub const EPOCH_CERT_PREFIX: &str = "ndec1.";
pub const CREDIT_NULLIFIER_DOMAIN: &[u8] = b"nulldrop/v1/credit-nullifier\0";

pub const RSA_2048_SPKI_DER_BYTES: usize = 294;
pub const RSA_2048_PKCS1_DER_BYTES: usize = 270;
const MAX_EPOCH_CERT_PAYLOAD_BYTES: usize = 2048;

/// Exact 24-byte ASN.1 DER prefix of a canonical RSA-2048 (`e = 65537`)
/// SubjectPublicKeyInfo (`rsaEncryption` OID 1.2.840.113549.1.1.1 + NULL + BIT STRING).
const RSA_2048_SPKI_PREFIX: [u8; 24] = [
    0x30, 0x82, 0x01, 0x22, // SEQUENCE (290 bytes)
    0x30, 0x0d, // SEQUENCE (13 bytes) AlgorithmIdentifier
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, // OID rsaEncryption
    0x05, 0x00, // NULL
    0x03, 0x82, 0x01, 0x0f, 0x00, // BIT STRING (271 bytes, 0 unused bits)
];

/// Exact 9-byte ASN.1 DER prefix of a canonical RSA-2048 PKCS#1 RSAPublicKey
/// (`SEQUENCE (266) || INTEGER (257: 0x00 sign byte + 256-byte modulus)`).
const RSA_2048_PKCS1_PREFIX: [u8; 9] = [
    0x30, 0x82, 0x01, 0x0a, // SEQUENCE (266 bytes)
    0x02, 0x82, 0x01, 0x01, 0x00, // INTEGER (257 bytes, leading 0x00 for MSB=1)
];

/// Exact 5-byte ASN.1 DER encoding of public exponent `e = 65537`.
const RSA_EXPONENT_65537_DER: [u8; 5] = [0x02, 0x03, 0x01, 0x00, 0x01];

/// Exact v2 PURB-padded wire size for `plaintext_bytes` with maximum v2
/// metadata (`4096` bytes), matching `nulldrop-crypto`'s `compute_pad_len_v2`.
pub fn exact_purb_wire_v2(plaintext_bytes: u64) -> u64 {
    const HEADER_LEN: u64 = 40;
    const CHUNK_SIZE: u64 = 65_536;
    const TAG_LEN: u64 = 16;
    const FRAME_MAX_LEN: u64 = CHUNK_SIZE + TAG_LEN;
    const V2_PREFIX_LEN: u64 = 12 + 4096; // uint64 len + uint32 meta_len + max 4 KiB metadata

    fn next_purb_bucket(needed: u64) -> u64 {
        let mut best = u64::MAX;
        for e in 0..48u32 {
            let Some(base) = 1u64.checked_shl(e) else {
                continue;
            };
            let m = needed.div_ceil(base).max(1);
            if m > 255 {
                continue;
            }
            if let Some(candidate) = m.checked_mul(base) {
                if candidate >= needed && candidate < best {
                    best = candidate;
                }
            }
        }
        best
    }

    let unpadded_len = V2_PREFIX_LEN.saturating_add(plaintext_bytes);
    let min_chunks = unpadded_len.div_ceil(CHUNK_SIZE);
    let unpadded_total = HEADER_LEN
        .saturating_add(unpadded_len)
        .saturating_add(TAG_LEN.saturating_mul(min_chunks));

    let mut bucket = next_purb_bucket(unpadded_total);
    loop {
        let mut n = min_chunks.max(bucket.saturating_sub(HEADER_LEN).div_ceil(FRAME_MAX_LEN));
        while let Some(tag_bytes) = TAG_LEN.checked_mul(n) {
            if n > u64::from(u32::MAX) {
                return unpadded_total;
            }
            let Some(overhead) = HEADER_LEN.checked_add(tag_bytes) else {
                break;
            };
            let Some(padded_len) = bucket.checked_sub(overhead) else {
                break;
            };
            if padded_len < unpadded_len {
                break;
            }
            let needed_chunks = padded_len.div_ceil(CHUNK_SIZE);
            if needed_chunks == n {
                return bucket;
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
    unpadded_total
}

/// Strictly parse a 294-byte RSA-2048 SubjectPublicKeyInfo DER into a 270-byte
/// PKCS#1 RSAPublicKey DER, enforcing:
/// - exact 294-byte SPKI DER with `rsaEncryption` OID
/// - exact 2048-bit modulus (`n[0] & 0x80 != 0`)
/// - odd modulus (`n[255] & 1 == 1`)
/// - exact public exponent `e == 65537`
///
/// Rejects 1024/3072/4096/8192-bit keys, non-canonical DER, and `e != 65537`.
pub fn extract_rsa2048_pkcs1_from_spki(
    spki_der: &[u8],
) -> Result<[u8; RSA_2048_PKCS1_DER_BYTES], ApiError> {
    if spki_der.len() != RSA_2048_SPKI_DER_BYTES {
        return Err(ApiError::EpochCertInvalid(
            "RSA SPKI DER must be exact 294 bytes (RSA-2048, e=65537)".to_string(),
        ));
    }
    if spki_der[..24] != RSA_2048_SPKI_PREFIX {
        return Err(ApiError::EpochCertInvalid(
            "invalid RSA-2048 SPKI DER header".to_string(),
        ));
    }
    let pkcs1 = &spki_der[24..294];
    if pkcs1[..9] != RSA_2048_PKCS1_PREFIX {
        return Err(ApiError::EpochCertInvalid(
            "invalid RSA-2048 PKCS#1 header".to_string(),
        ));
    }
    let modulus = &pkcs1[9..265];
    if (modulus[0] & 0x80) == 0 {
        return Err(ApiError::EpochCertInvalid(
            "RSA modulus is not exact 2048 bits".to_string(),
        ));
    }
    if (modulus[255] & 0x01) == 0 {
        return Err(ApiError::EpochCertInvalid(
            "RSA modulus must be odd".to_string(),
        ));
    }
    if pkcs1[265..270] != RSA_EXPONENT_65537_DER {
        return Err(ApiError::EpochCertInvalid(
            "RSA public exponent must be 65537".to_string(),
        ));
    }
    let mut out = [0u8; RSA_2048_PKCS1_DER_BYTES];
    out.copy_from_slice(pkcs1);
    Ok(out)
}

/// Validate `YYYY-MM` epoch key ID and return `(year, month)`.
pub fn parse_kid(kid: &str) -> Result<(i32, Month), ApiError> {
    let bytes = kid.as_bytes();
    if bytes.len() != 7 || bytes[4] != b'-' {
        return Err(ApiError::EpochCertInvalid(
            "invalid epoch kid format (expected YYYY-MM)".to_string(),
        ));
    }
    if !bytes[0..4].iter().all(|b| b.is_ascii_digit())
        || !bytes[5..7].iter().all(|b| b.is_ascii_digit())
    {
        return Err(ApiError::EpochCertInvalid(
            "invalid epoch kid digits".to_string(),
        ));
    }
    let year: i32 = kid[0..4]
        .parse()
        .map_err(|_| ApiError::EpochCertInvalid("invalid epoch year".to_string()))?;
    let month_num: u8 = kid[5..7]
        .parse()
        .map_err(|_| ApiError::EpochCertInvalid("invalid epoch month".to_string()))?;
    if !(2020..=2100).contains(&year) {
        return Err(ApiError::EpochCertInvalid(
            "epoch year out of range".to_string(),
        ));
    }
    let month = Month::try_from(month_num)
        .map_err(|_| ApiError::EpochCertInvalid("invalid epoch month".to_string()))?;
    Ok((year, month))
}

pub fn epoch_expires_at_unix(kid: &str) -> Result<i64, ApiError> {
    let (year, month) = parse_kid(kid)?;
    let date = Date::from_calendar_date(year, month, 1)
        .map_err(|_| ApiError::EpochCertInvalid("invalid epoch calendar date".to_string()))?;
    let start = PrimitiveDateTime::new(date, Time::MIDNIGHT)
        .assume_utc()
        .unix_timestamp();
    Ok(start.saturating_add(EPOCH_VALIDITY_SECS))
}

#[derive(Debug, Deserialize)]
struct EpochKeyCertPayload {
    v: u32,
    kid: String,
    expires_at: String,
    rsa_spki_b64: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedEpochKey {
    pub kid: String,
    pub pkcs1_der: Vec<u8>,
    pub spki_sha256: String,
    pub expires_at: i64,
}

/// Verify an `EpochKeyCert` (`ndec1.<payload_b64>.<sig_b64>`).
///
/// Rule 10: verifies the Ed25519 signature BEFORE base64url-decoding or
/// JSON-parsing the payload.
pub fn verify_epoch_cert(
    cert: &str,
    license_pubkey: &[u8; 32],
    now_secs: i64,
) -> Result<VerifiedEpochKey, ApiError> {
    let mut parts = cert.split('.');
    let prefix = parts.next().unwrap_or("");
    let payload_b64 = parts.next().unwrap_or("");
    let sig_b64 = parts.next().unwrap_or("");
    if parts.next().is_some() || prefix != "ndec1" || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(ApiError::EpochCertInvalid(
            "malformed epoch certificate".to_string(),
        ));
    }
    if payload_b64.contains('=') || sig_b64.contains('=') {
        return Err(ApiError::EpochCertInvalid(
            "epoch certificate must use unpadded base64url".to_string(),
        ));
    }
    if payload_b64.len() > MAX_EPOCH_CERT_PAYLOAD_BYTES {
        return Err(ApiError::EpochCertInvalid(
            "epoch certificate payload too large".to_string(),
        ));
    }
    let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64.as_bytes()).map_err(|_| {
        ApiError::EpochCertInvalid("invalid epoch cert signature encoding".to_string())
    })?;
    if sig_bytes.len() != 64 {
        return Err(ApiError::EpochCertInvalid(
            "invalid epoch cert signature length".to_string(),
        ));
    }

    // Rule 10: Verify Ed25519 signature BEFORE base64url-decoding or JSON-parsing payload_b64.
    let mut signing_input =
        Vec::with_capacity(EPOCH_CERT_DOMAIN.len() + EPOCH_CERT_PREFIX.len() + payload_b64.len());
    signing_input.extend_from_slice(EPOCH_CERT_DOMAIN);
    signing_input.extend_from_slice(EPOCH_CERT_PREFIX.as_bytes());
    signing_input.extend_from_slice(payload_b64.as_bytes());

    let verifier = UnparsedPublicKey::new(&ED25519, license_pubkey.as_slice());
    verifier
        .verify(&signing_input, &sig_bytes)
        .map_err(|_| ApiError::EpochCertInvalid("invalid epoch cert signature".to_string()))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64.as_bytes())
        .map_err(|_| {
            ApiError::EpochCertInvalid("invalid epoch cert payload encoding".to_string())
        })?;
    let payload: EpochKeyCertPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| ApiError::EpochCertInvalid("invalid epoch cert JSON payload".to_string()))?;

    if payload.v != 1 {
        return Err(ApiError::EpochCertInvalid(
            "unsupported epoch cert version".to_string(),
        ));
    }
    let expected_expires = epoch_expires_at_unix(&payload.kid)?;
    let parsed_expires = parse_rfc3339_unix(&payload.expires_at)
        .map_err(|_| ApiError::EpochCertInvalid("invalid epoch cert expires_at".to_string()))?;
    if parsed_expires != expected_expires {
        return Err(ApiError::EpochCertInvalid(
            "epoch cert expires_at does not match deterministic 90d validity".to_string(),
        ));
    }
    if now_secs >= parsed_expires {
        return Err(ApiError::CreditExpired);
    }

    if payload.rsa_spki_b64.contains('=') {
        return Err(ApiError::EpochCertInvalid(
            "rsa_spki_b64 must be unpadded base64url".to_string(),
        ));
    }
    let spki_der = URL_SAFE_NO_PAD
        .decode(payload.rsa_spki_b64.as_bytes())
        .map_err(|_| ApiError::EpochCertInvalid("invalid rsa_spki_b64 encoding".to_string()))?;
    let pkcs1_der = extract_rsa2048_pkcs1_from_spki(&spki_der)?;
    let spki_sha256 = hex::encode(Sha256::digest(&spki_der));

    Ok(VerifiedEpochKey {
        kid: payload.kid,
        pkcs1_der: pkcs1_der.to_vec(),
        spki_sha256,
        expires_at: parsed_expires,
    })
}

#[derive(Debug, Clone)]
pub struct ParsedCredit {
    pub kid: String,
    pub prepared_msg: [u8; 64],
    pub sig: [u8; 256],
}

#[derive(Debug, Clone)]
pub struct VerifiedCredit {
    pub kid: String,
    pub nullifier: String,
    pub expires_at: i64,
}

/// Parse `ndc1.<YYYY-MM>.<b64url(64B prepared_msg)>.<b64url(256B sig)>`.
pub fn parse_credit_token(token: &str) -> Result<ParsedCredit, ApiError> {
    let mut parts = token.split('.');
    let prefix = parts.next().unwrap_or("");
    let kid = parts.next().unwrap_or("");
    let msg_b64 = parts.next().unwrap_or("");
    let sig_b64 = parts.next().unwrap_or("");
    if parts.next().is_some()
        || prefix != "ndc1"
        || kid.is_empty()
        || msg_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(ApiError::CreditInvalid(
            "malformed credit token".to_string(),
        ));
    }
    if msg_b64.contains('=') || sig_b64.contains('=') {
        return Err(ApiError::CreditInvalid(
            "credit token must use unpadded base64url".to_string(),
        ));
    }
    parse_kid(kid).map_err(|_| ApiError::CreditInvalid("invalid credit epoch kid".to_string()))?;

    let msg_bytes = URL_SAFE_NO_PAD
        .decode(msg_b64.as_bytes())
        .map_err(|_| ApiError::CreditInvalid("invalid credit message encoding".to_string()))?;
    if msg_bytes.len() != 64 {
        return Err(ApiError::CreditInvalid(
            "credit prepared_msg must be 64 bytes".to_string(),
        ));
    }
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| ApiError::CreditInvalid("invalid credit signature encoding".to_string()))?;
    if sig_bytes.len() != 256 {
        return Err(ApiError::CreditInvalid(
            "credit signature must be 256 bytes".to_string(),
        ));
    }

    let mut prepared_msg = [0u8; 64];
    prepared_msg.copy_from_slice(&msg_bytes);
    let mut sig = [0u8; 256];
    sig.copy_from_slice(&sig_bytes);

    Ok(ParsedCredit {
        kid: kid.to_string(),
        prepared_msg,
        sig,
    })
}

pub fn compute_credit_nullifier(kid: &str, prepared_msg: &[u8; 64]) -> String {
    let mut h = Sha256::new();
    h.update(CREDIT_NULLIFIER_DOMAIN);
    h.update(kid.as_bytes());
    h.update(b"\0");
    h.update(prepared_msg);
    hex::encode(h.finalize())
}

/// Verify a parsed `ndc1.` credit token against a pinned 270-byte PKCS#1 RSA-2048
/// public key using `ring::signature::RSA_PSS_2048_8192_SHA384` (strictly `sLen = 48`).
pub fn verify_credit_signature(
    parsed: &ParsedCredit,
    pkcs1_der: &[u8],
    now_secs: i64,
) -> Result<VerifiedCredit, ApiError> {
    let expires_at = epoch_expires_at_unix(&parsed.kid)
        .map_err(|_| ApiError::CreditInvalid("invalid credit epoch kid".to_string()))?;
    if now_secs >= expires_at {
        return Err(ApiError::CreditExpired);
    }
    if pkcs1_der.len() != RSA_2048_PKCS1_DER_BYTES {
        return Err(ApiError::Internal);
    }
    let verifier = UnparsedPublicKey::new(&RSA_PSS_2048_8192_SHA384, pkcs1_der);
    verifier
        .verify(&parsed.prepared_msg, &parsed.sig)
        .map_err(|_| ApiError::CreditInvalid("invalid credit RSA-PSS signature".to_string()))?;

    let nullifier = compute_credit_nullifier(&parsed.kid, &parsed.prepared_msg);
    Ok(VerifiedCredit {
        kid: parsed.kid.clone(),
        nullifier,
        expires_at,
    })
}

/// Compute `ttl_multiplier`: `1` for `<= 30d`, `2` for `31–90d`.
pub fn ttl_multiplier_for_secs(ttl_secs: u64) -> u32 {
    if ttl_secs > CREDIT_TTL_LONG_THRESHOLD_SECS {
        CREDIT_TTL_LONG_MULTIPLIER
    } else {
        1
    }
}

/// Compute the exact maximum whole credit units (`256 MiB` each) whose v2 PURB
/// wire size fits within `licensed_max_drop_bytes`.
pub fn max_units_for_drop_cap(licensed_max_drop_bytes: u64) -> u32 {
    let mut u = licensed_max_drop_bytes / CREDIT_UNIT_BYTES;
    while u > 0 {
        let Some(plaintext_bytes) = u.checked_mul(CREDIT_UNIT_BYTES) else {
            u -= 1;
            continue;
        };
        if exact_purb_wire_v2(plaintext_bytes) <= licensed_max_drop_bytes {
            break;
        }
        u -= 1;
    }
    u32::try_from(u).unwrap_or(u32::MAX / CREDIT_TTL_LONG_MULTIPLIER)
}

/// Compute `max_credits_per_drop` advertised in `GET /v1/capabilities`.
pub fn max_credits_for_drop_cap(licensed_max_drop_bytes: u64) -> u32 {
    max_units_for_drop_cap(licensed_max_drop_bytes).saturating_mul(CREDIT_TTL_LONG_MULTIPLIER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purb_wire_matches_known_values() {
        const GIB: u64 = 1024 * 1024 * 1024;
        assert_eq!(exact_purb_wire_v2(100 * 1024 * 1024), 105_381_888);
        assert_eq!(exact_purb_wire_v2(5 * GIB), 5_402_263_552);
        assert_eq!(exact_purb_wire_v2(25 * GIB), 26_977_763_328);
        assert_eq!(exact_purb_wire_v2(100 * GIB), 107_911_053_312);
        assert_eq!(exact_purb_wire_v2(20 * CREDIT_UNIT_BYTES), 5_402_263_552);
    }

    #[test]
    fn spki_extractor_rejects_wrong_size_even_modulus_and_bad_exponent() {
        // Construct a syntactically valid 294-byte RSA-2048 SPKI
        let mut valid = Vec::with_capacity(294);
        valid.extend_from_slice(&RSA_2048_SPKI_PREFIX);
        valid.extend_from_slice(&RSA_2048_PKCS1_PREFIX);
        let mut modulus = [0xAAu8; 256];
        modulus[0] = 0x81; // MSB = 1
        modulus[255] = 0x01; // odd
        valid.extend_from_slice(&modulus);
        valid.extend_from_slice(&RSA_EXPONENT_65537_DER);
        assert_eq!(valid.len(), 294);
        assert!(extract_rsa2048_pkcs1_from_spki(&valid).is_ok());

        // Reject 3072-bit / oversized SPKI
        let mut too_big = valid.clone();
        too_big.extend_from_slice(&[0u8; 128]);
        assert!(extract_rsa2048_pkcs1_from_spki(&too_big).is_err());

        // Reject even modulus
        let mut even = valid.clone();
        even[24 + 9 + 255] = 0x02;
        assert!(extract_rsa2048_pkcs1_from_spki(&even).is_err());

        // Reject < 2048-bit modulus (MSB = 0)
        let mut short_mod = valid.clone();
        short_mod[24 + 9] = 0x7F;
        assert!(extract_rsa2048_pkcs1_from_spki(&short_mod).is_err());

        // Reject e = 3
        let mut bad_e = valid.clone();
        bad_e[291] = 0x00;
        bad_e[292] = 0x00;
        bad_e[293] = 0x03;
        assert!(extract_rsa2048_pkcs1_from_spki(&bad_e).is_err());
    }

    #[test]
    fn max_credits_for_drop_cap_accounts_for_purb_overhead() {
        const GIB: u64 = 1024 * 1024 * 1024;
        for gib in [100u64, 128, 200] {
            let cap = exact_purb_wire_v2(gib * GIB);
            let max_u = max_units_for_drop_cap(cap);
            assert!(
                u64::from(max_u) >= gib * 4,
                "cap for {gib} GiB must allow at least {} units, got {max_u}",
                gib * 4
            );
            assert!(exact_purb_wire_v2(u64::from(max_u) * CREDIT_UNIT_BYTES) <= cap);
            assert!(exact_purb_wire_v2(u64::from(max_u + 1) * CREDIT_UNIT_BYTES) > cap);
            assert_eq!(max_credits_for_drop_cap(cap), max_u * 2);
        }
    }
}
