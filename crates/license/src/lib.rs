//! NullDrop Ed25519 single-use license library (`docs/API.md §7`).
//!
//! Format: `ndl1.<payload_b64>.<sig_b64>` (unpadded base64url).
//! Signing input: `b"nulldrop/v1/license\0" || b"ndl1." || payload_b64.as_bytes()`.
//!
//! Signature verification always executes BEFORE base64url-decoding or
//! JSON-parsing the payload (AGENTS.md rule 10).

#![forbid(unsafe_code)]

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::digest::{Context, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::Zeroizing;

pub const SIGNING_DOMAIN: &[u8] = b"nulldrop/v1/license\0";
pub const VERSION_PREFIX: &str = "ndl1.";
pub const MAX_LICENSE_BLOB_LEN: usize = 4096;
const VERSION_TAG: &str = "ndl1";
const ID_HASH_DOMAIN: &[u8] = b"nulldrop/v1/license-id";
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicensePayload {
    pub v: u8,
    pub id: String,
    pub tier: String,
    pub max_ttl_secs: u64,
    pub max_drop_bytes: u64,
    pub max_uses: u32,
    pub not_before: String,
    pub expires_at: String,
}

#[derive(Debug, Error)]
pub enum LicenseError {
    #[error("malformed license: {0}")]
    Malformed(String),
    #[error("unsupported license version")]
    BadVersion,
    #[error("invalid license signature")]
    InvalidSignature,
    #[error("invalid license payload: {0}")]
    BadPayload(String),
    #[error("license expired")]
    Expired,
    #[error("license not yet valid")]
    NotYetValid,
    #[error("unsupported license max_uses: {0} (must be 1)")]
    WrongUses(u32),
    #[error("invalid license id")]
    BadId,
}

fn build_signing_input(payload_b64: &str) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(SIGNING_DOMAIN.len() + VERSION_PREFIX.len() + payload_b64.len());
    out.extend_from_slice(SIGNING_DOMAIN);
    out.extend_from_slice(VERSION_PREFIX.as_bytes());
    out.extend_from_slice(payload_b64.as_bytes());
    out
}

fn decode_b64url_strict(input: &str) -> Result<Vec<u8>, LicenseError> {
    if input.is_empty() || input.contains('=') {
        return Err(LicenseError::Malformed(
            "invalid base64url encoding (empty or padded)".to_string(),
        ));
    }
    URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|_| LicenseError::Malformed("invalid base64url encoding".to_string()))
}

pub fn decode_id_bytes(id: &str) -> Result<[u8; 16], LicenseError> {
    if id.len() != 22 || id.contains('=') {
        return Err(LicenseError::BadId);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(id)
        .map_err(|_| LicenseError::BadId)?;
    let arr: [u8; 16] = bytes.try_into().map_err(|_| LicenseError::BadId)?;
    Ok(arr)
}

pub fn parse_rfc3339_unix(ts: &str) -> Result<i64, LicenseError> {
    OffsetDateTime::parse(ts, &Rfc3339)
        .map(|dt| dt.unix_timestamp())
        .map_err(|_| LicenseError::BadPayload(format!("invalid RFC3339 timestamp: {ts}")))
}

fn validate_payload(payload: &LicensePayload) -> Result<(i64, i64), LicenseError> {
    if payload.v != 1 {
        return Err(LicenseError::BadVersion);
    }
    if payload.max_uses != 1 {
        return Err(LicenseError::WrongUses(payload.max_uses));
    }
    decode_id_bytes(&payload.id)?;
    if payload.tier.trim().is_empty() {
        return Err(LicenseError::BadPayload(
            "tier must not be empty".to_string(),
        ));
    }
    if payload.max_ttl_secs == 0 {
        return Err(LicenseError::BadPayload(
            "max_ttl_secs must be >= 1".to_string(),
        ));
    }
    if payload.max_drop_bytes == 0 {
        return Err(LicenseError::BadPayload(
            "max_drop_bytes must be >= 1".to_string(),
        ));
    }
    let not_before = parse_rfc3339_unix(&payload.not_before)?;
    let expires_at = parse_rfc3339_unix(&payload.expires_at)?;
    if not_before >= expires_at {
        return Err(LicenseError::BadPayload(
            "not_before must be strictly before expires_at".to_string(),
        ));
    }
    Ok((not_before, expires_at))
}

/// Verify a license blob (signature + base64url/JSON parse + field validation + time check).
///
/// Signature verification runs BEFORE base64url-decoding or JSON-parsing the payload.
/// Does NOT check `used_licenses` (relay-side).
pub fn verify_blob(
    blob: &str,
    pubkey: &[u8; 32],
    now_unix_secs: u64,
) -> Result<LicensePayload, LicenseError> {
    if blob.len() > MAX_LICENSE_BLOB_LEN {
        return Err(LicenseError::Malformed(format!(
            "license blob exceeds maximum length ({MAX_LICENSE_BLOB_LEN} bytes)"
        )));
    }
    let mut parts = blob.split('.');
    let version = parts
        .next()
        .ok_or_else(|| LicenseError::Malformed("missing version prefix".to_string()))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| LicenseError::Malformed("missing payload segment".to_string()))?;
    let sig_b64 = parts
        .next()
        .ok_or_else(|| LicenseError::Malformed("missing signature segment".to_string()))?;
    if parts.next().is_some() {
        return Err(LicenseError::Malformed(
            "license blob must have exactly 3 dot-separated parts".to_string(),
        ));
    }

    if version != VERSION_TAG {
        return Err(LicenseError::BadVersion);
    }
    if payload_b64.is_empty() || payload_b64.contains('=') {
        return Err(LicenseError::Malformed(
            "invalid payload base64url segment".to_string(),
        ));
    }

    let sig_bytes = decode_b64url_strict(sig_b64)?;
    if sig_bytes.len() != 64 {
        return Err(LicenseError::Malformed(
            "signature must be exactly 64 bytes".to_string(),
        ));
    }

    let signing_input = build_signing_input(payload_b64);
    UnparsedPublicKey::new(&ED25519, pubkey)
        .verify(&signing_input, &sig_bytes)
        .map_err(|_| LicenseError::InvalidSignature)?;

    let payload_json = decode_b64url_strict(payload_b64)?;
    let payload: LicensePayload = serde_json::from_slice(&payload_json)
        .map_err(|e| LicenseError::BadPayload(format!("invalid JSON: {e}")))?;

    let (not_before, expires_at) = validate_payload(&payload)?;

    let now = i64::try_from(now_unix_secs)
        .map_err(|_| LicenseError::BadPayload("timestamp overflow".to_string()))?;
    if now >= expires_at {
        return Err(LicenseError::Expired);
    }
    if now < not_before {
        return Err(LicenseError::NotYetValid);
    }

    Ok(payload)
}

/// Parse a license blob WITHOUT signature verification or time checks.
///
/// Used by clients for pre-check UX only (e.g., extracting `max_drop_bytes`
/// before upload). Never use for authorization — the relay runs `verify_blob`.
pub fn parse_blob_unverified(blob: &str) -> Result<LicensePayload, LicenseError> {
    if blob.len() > MAX_LICENSE_BLOB_LEN {
        return Err(LicenseError::Malformed(format!(
            "license blob exceeds maximum length ({MAX_LICENSE_BLOB_LEN} bytes)"
        )));
    }
    let mut parts = blob.split('.');
    let version = parts
        .next()
        .ok_or_else(|| LicenseError::Malformed("missing version prefix".to_string()))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| LicenseError::Malformed("missing payload segment".to_string()))?;
    let sig_b64 = parts
        .next()
        .ok_or_else(|| LicenseError::Malformed("missing signature segment".to_string()))?;
    if parts.next().is_some() {
        return Err(LicenseError::Malformed(
            "license blob must have exactly 3 dot-separated parts".to_string(),
        ));
    }
    if version != VERSION_TAG {
        return Err(LicenseError::BadVersion);
    }
    let sig_bytes = decode_b64url_strict(sig_b64)?;
    if sig_bytes.len() != 64 {
        return Err(LicenseError::Malformed(
            "signature must be exactly 64 bytes".to_string(),
        ));
    }

    let payload_json = decode_b64url_strict(payload_b64)?;
    let payload: LicensePayload = serde_json::from_slice(&payload_json)
        .map_err(|e| LicenseError::BadPayload(format!("invalid JSON: {e}")))?;
    validate_payload(&payload)?;
    Ok(payload)
}

/// Sign a validated payload with an Ed25519 keypair, returning `ndl1.<payload_b64>.<sig_b64>`.
pub fn sign_blob(
    payload: &LicensePayload,
    keypair: &Ed25519KeyPair,
) -> Result<String, LicenseError> {
    validate_payload(payload)?;
    let json = serde_json::to_vec(payload)
        .map_err(|e| LicenseError::BadPayload(format!("failed to serialize payload: {e}")))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&json);
    let signing_input = build_signing_input(&payload_b64);
    let sig = keypair.sign(&signing_input);
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    Ok(format!("{VERSION_PREFIX}{payload_b64}.{sig_b64}"))
}

/// Generate a new Ed25519 keypair, returning `(pkcs8_v2_der, raw_32_byte_pubkey)`.
pub fn generate_keypair() -> Result<(Zeroizing<Vec<u8>>, [u8; 32]), LicenseError> {
    let rng = SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| LicenseError::Malformed("failed to generate Ed25519 keypair".to_string()))?;
    let der = Zeroizing::new(doc.as_ref().to_vec());
    let keypair = Ed25519KeyPair::from_pkcs8(&der)
        .map_err(|_| LicenseError::Malformed("generated PKCS#8 keypair invalid".to_string()))?;
    let pubkey: [u8; 32] = keypair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| LicenseError::Malformed("unexpected Ed25519 pubkey length".to_string()))?;
    Ok((der, pubkey))
}

/// Load an Ed25519 keypair from PKCS#8 DER bytes.
///
/// Prefers strict PKCS#8 v2 parsing (`Ed25519KeyPair::from_pkcs8`) which
/// verifies that the embedded public key matches the private seed. Falls back
/// to PKCS#8 v1 parsing (`from_pkcs8_maybe_unchecked`) only when a sign+verify
/// self-check against the keypair's public key succeeds.
pub fn load_keypair_from_pkcs8_der(der: &[u8]) -> Result<Ed25519KeyPair, LicenseError> {
    if let Ok(kp) = Ed25519KeyPair::from_pkcs8(der) {
        return Ok(kp);
    }
    let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der)
        .map_err(|_| LicenseError::Malformed("invalid PKCS#8 Ed25519 private key".to_string()))?;
    const SELF_CHECK_MSG: &[u8] = b"nulldrop/v1/pkcs8-self-check";
    let sig = kp.sign(SELF_CHECK_MSG);
    UnparsedPublicKey::new(&ED25519, kp.public_key().as_ref())
        .verify(SELF_CHECK_MSG, sig.as_ref())
        .map_err(|_| {
            LicenseError::Malformed("PKCS#8 Ed25519 keypair failed self-check".to_string())
        })?;
    Ok(kp)
}

/// Decode a PEM block into zeroizing raw DER bytes.
pub fn pem_to_der(pem: &str) -> Result<Zeroizing<Vec<u8>>, LicenseError> {
    let mut in_body = false;
    let mut b64 = Zeroizing::new(String::new());
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("-----") {
            in_body = true;
            continue;
        }
        if trimmed.starts_with("-----END ") && trimmed.ends_with("-----") {
            break;
        }
        if in_body && !trimmed.is_empty() {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return Err(LicenseError::Malformed(
            "empty or missing PEM block".to_string(),
        ));
    }
    STANDARD
        .decode(b64.as_str())
        .map(Zeroizing::new)
        .map_err(|_| LicenseError::Malformed("invalid base64 in PEM block".to_string()))
}

/// Encode raw DER bytes as a zeroizing 64-column PEM block.
pub fn der_to_pem(label: &str, der: &[u8]) -> Zeroizing<String> {
    let b64 = Zeroizing::new(STANDARD.encode(der));
    let mut out = Zeroizing::new(String::new());
    out.push_str(&format!("-----BEGIN {label}-----\n"));
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Decode a public key from either unpadded base64url (43 chars -> 32 bytes)
/// or an Ed25519 SubjectPublicKeyInfo PEM block (`-----BEGIN PUBLIC KEY-----`).
pub fn decode_pubkey(input: &str) -> Result<[u8; 32], LicenseError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(LicenseError::Malformed("empty public key".to_string()));
    }
    let raw: [u8; 32] = if trimmed.starts_with("-----BEGIN ") {
        let der = pem_to_der(trimmed)?;
        if der.len() == 44 && der[..12] == ED25519_SPKI_PREFIX {
            der[12..44]
                .try_into()
                .map_err(|_| LicenseError::Malformed("invalid SPKI public key".to_string()))?
        } else {
            return Err(LicenseError::Malformed(
                "PEM public key is not a valid Ed25519 SubjectPublicKeyInfo".to_string(),
            ));
        }
    } else {
        let bytes = decode_b64url_strict(trimmed)?;
        bytes.try_into().map_err(|_| {
            LicenseError::Malformed("public key must decode to exactly 32 bytes".to_string())
        })?
    };

    if raw == [0u8; 32] {
        return Err(LicenseError::Malformed(
            "all-zero public key is invalid".to_string(),
        ));
    }
    Ok(raw)
}

/// Compute `SHA-256("nulldrop/v1/license-id" || id_bytes)` for `used_licenses`.
pub fn id_hash(id_bytes: &[u8; 16]) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    ctx.update(ID_HASH_DOMAIN);
    ctx.update(id_bytes);
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Format `id_hash` as 64 lowercase hex characters.
pub fn id_hash_hex(id_bytes: &[u8; 16]) -> String {
    let hash = id_hash(id_bytes);
    let mut out = String::with_capacity(64);
    for b in hash {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Generate a random 16-byte license ID encoded as 22-char unpadded base64url.
pub fn generate_license_id() -> Result<String, LicenseError> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|_| LicenseError::Malformed("OS CSPRNG failure".to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Parse a human duration (`30d`, `90d`, `2160h`, `7776000s`, or bare seconds) into `u64` seconds.
/// Rejects `0` and invalid units.
pub fn parse_duration_secs(input: &str) -> Result<u64, LicenseError> {
    let s = input.trim();
    if s.is_empty() {
        return Err(LicenseError::Malformed("empty duration".to_string()));
    }
    let (num_str, mult): (&str, u64) = if let Some(v) = s.strip_suffix('d') {
        (v, 86_400)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3_600)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60)
    } else if let Some(v) = s.strip_suffix('s') {
        (v, 1)
    } else {
        (s, 1)
    };
    let n = num_str
        .parse::<u64>()
        .map_err(|_| LicenseError::Malformed(format!("invalid duration: {input}")))?;
    let secs = n
        .checked_mul(mult)
        .ok_or_else(|| LicenseError::Malformed(format!("duration overflow: {input}")))?;
    if secs == 0 {
        return Err(LicenseError::Malformed(
            "duration must be >= 1 second".to_string(),
        ));
    }
    Ok(secs)
}
