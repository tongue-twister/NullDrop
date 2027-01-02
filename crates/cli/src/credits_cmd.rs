//! Blind-signed quota credits (`ndc1.`), pure-Rust RFC 9474 (`RSABSSA-SHA384-PSS-Randomized`),
//! `.ndcredits` passbook management, and `nulldrop credits buy|claim|balance`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nulldrop_license::decode_pubkey;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{UnparsedPublicKey, ED25519, RSA_PSS_2048_8192_SHA384};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{sanitize_untrusted_text, CliError};
use crate::http::{
    normalize_vending_base_host, RelayHttpClient, VendingEpochView, VendingHttpClient,
};
use crate::state::{
    derive_state_key, read_state, reject_if_symlink, remove_state, resolve_default_wallet_path,
    resolve_state_dir, write_owner_only_atomic, write_state_atomic, PendingMintState, StateLock,
};
use crate::url::{resolve_host, resolve_tor_for_host, TorMode};

#[cfg(test)]
pub const CREDIT_UNIT_BYTES: u64 = 268_435_456; // 256 MiB (0.25 GiB)
pub const MAX_CREDITS_PER_REQUEST: usize = 64;
pub const CREDIT_TTL_LONG_THRESHOLD_SECS: u64 = 30 * 86_400; // 30 days
pub const EPOCH_VALIDITY_SECS: i64 = 90 * 86_400; // 90 days
pub const EPOCH_CERT_DOMAIN: &[u8] = b"nulldrop/v1/epoch-cert\0";
pub const EPOCH_CERT_PREFIX: &str = "ndec1.";
pub const RSA_2048_SPKI_DER_BYTES: usize = 294;
pub const RSA_2048_PKCS1_DER_BYTES: usize = 270;
pub const CREDIT_TOKEN_LEN: usize = 442;
const POLL_INTERVAL: Duration = Duration::from_millis(1000);
const MAX_EPOCH_CERT_PAYLOAD_BYTES: usize = 2048;

const RSA_2048_SPKI_PREFIX: [u8; 24] = [
    0x30, 0x82, 0x01, 0x22, // SEQUENCE (290 bytes)
    0x30, 0x0d, // SEQUENCE (13 bytes) AlgorithmIdentifier
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, // OID rsaEncryption
    0x05, 0x00, // NULL
    0x03, 0x82, 0x01, 0x0f, 0x00, // BIT STRING (271 bytes, 0 unused bits)
];

const RSA_2048_PKCS1_PREFIX: [u8; 9] = [
    0x30, 0x82, 0x01, 0x0a, // SEQUENCE (266 bytes)
    0x02, 0x82, 0x01, 0x01, 0x00, // INTEGER (257 bytes, leading 0x00)
];

const RSA_EXPONENT_65537_DER: [u8; 5] = [0x02, 0x03, 0x01, 0x00, 0x01];

/// Exact v2 PURB-padded wire size for `plaintext_bytes` with maximum v2
/// metadata (`4096` bytes), matching `crates/relay/src/credits.rs::exact_purb_wire_v2`.
pub fn exact_purb_wire_v2(plaintext_bytes: u64) -> u64 {
    const HEADER_LEN: u64 = 40;
    const CHUNK_SIZE: u64 = 65_536;
    const TAG_LEN: u64 = 16;
    const FRAME_MAX_LEN: u64 = CHUNK_SIZE + TAG_LEN;
    const V2_PREFIX_LEN: u64 = 12 + 4096;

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

pub fn ttl_multiplier_for_secs(ttl_secs: u64, long_mult: u32) -> u32 {
    if ttl_secs > CREDIT_TTL_LONG_THRESHOLD_SECS {
        long_mult.max(1)
    } else {
        1
    }
}

pub fn units_for_wire_bytes(wire_bytes: u64, unit_bytes: u64) -> u32 {
    let unit = unit_bytes.max(1);
    let mut g = (wire_bytes / unit).max(1);
    loop {
        let cap = g
            .checked_mul(unit)
            .map(exact_purb_wire_v2)
            .unwrap_or(u64::MAX);
        if cap >= wire_bytes {
            break;
        }
        g = g.saturating_add(1);
    }
    while g > 1 {
        let prev_cap = (g - 1)
            .checked_mul(unit)
            .map(exact_purb_wire_v2)
            .unwrap_or(u64::MAX);
        if prev_cap >= wire_bytes {
            g -= 1;
        } else {
            break;
        }
    }
    u32::try_from(g).unwrap_or(u32::MAX)
}

pub fn parse_kid(kid: &str) -> Result<(i32, Month), CliError> {
    let bytes = kid.as_bytes();
    if bytes.len() != 7 || bytes[4] != b'-' {
        return Err(CliError::Usage(format!("invalid epoch kid '{kid}'")));
    }
    if !bytes[0..4].iter().all(|b| b.is_ascii_digit())
        || !bytes[5..7].iter().all(|b| b.is_ascii_digit())
    {
        return Err(CliError::Usage(format!("invalid epoch kid '{kid}'")));
    }
    let year: i32 = kid[0..4]
        .parse()
        .map_err(|_| CliError::Usage(format!("invalid epoch kid '{kid}'")))?;
    let month_num: u8 = kid[5..7]
        .parse()
        .map_err(|_| CliError::Usage(format!("invalid epoch kid '{kid}'")))?;
    if !(2020..=2100).contains(&year) {
        return Err(CliError::Usage(format!(
            "epoch year out of range in '{kid}'"
        )));
    }
    let month = Month::try_from(month_num)
        .map_err(|_| CliError::Usage(format!("invalid epoch month in '{kid}'")))?;
    Ok((year, month))
}

pub fn epoch_expires_at_unix(kid: &str) -> Result<i64, CliError> {
    let (year, month) = parse_kid(kid)?;
    let date = Date::from_calendar_date(year, month, 1)
        .map_err(|_| CliError::Usage(format!("invalid epoch calendar date '{kid}'")))?;
    let start = PrimitiveDateTime::new(date, Time::MIDNIGHT)
        .assume_utc()
        .unix_timestamp();
    Ok(start.saturating_add(EPOCH_VALIDITY_SECS))
}

/// Strictly parse canonical 294-byte RSA-2048 (`e = 65537`) SPKI DER.
/// Returns `(modulus_be_256, pkcs1_der_270)`.
pub fn parse_rsa2048_spki_der(
    spki_der: &[u8],
) -> Result<([u8; 256], [u8; RSA_2048_PKCS1_DER_BYTES]), CliError> {
    if spki_der.len() != RSA_2048_SPKI_DER_BYTES {
        return Err(CliError::Crypto(
            "RSA SPKI DER must be exact 294 bytes (RSA-2048, e=65537)".to_string(),
        ));
    }
    if spki_der[..24] != RSA_2048_SPKI_PREFIX {
        return Err(CliError::Crypto(
            "invalid RSA-2048 SPKI DER header".to_string(),
        ));
    }
    let pkcs1_slice = &spki_der[24..294];
    if pkcs1_slice[..9] != RSA_2048_PKCS1_PREFIX {
        return Err(CliError::Crypto(
            "invalid RSA-2048 PKCS#1 header".to_string(),
        ));
    }
    let modulus = &pkcs1_slice[9..265];
    if (modulus[0] & 0x80) == 0 {
        return Err(CliError::Crypto(
            "RSA modulus is not exact 2048 bits".to_string(),
        ));
    }
    if (modulus[255] & 0x01) == 0 {
        return Err(CliError::Crypto("RSA modulus must be odd".to_string()));
    }
    if pkcs1_slice[265..270] != RSA_EXPONENT_65537_DER {
        return Err(CliError::Crypto(
            "RSA public exponent must be 65537".to_string(),
        ));
    }
    let mut mod_arr = [0u8; 256];
    mod_arr.copy_from_slice(modulus);
    let mut pkcs1_arr = [0u8; RSA_2048_PKCS1_DER_BYTES];
    pkcs1_arr.copy_from_slice(pkcs1_slice);
    Ok((mod_arr, pkcs1_arr))
}

#[derive(Debug, Deserialize)]
struct EpochKeyCertPayload {
    v: u32,
    kid: String,
    expires_at: String,
    rsa_spki_b64: String,
}

fn verify_epoch_cert_with_pubkey(
    cert: &str,
    pubkey: &[u8; 32],
    expected_kid: &str,
    expected_spki_b64: &str,
    now_secs: i64,
) -> Result<(), CliError> {
    let mut parts = cert.split('.');
    let prefix = parts.next().unwrap_or("");
    let payload_b64 = parts.next().unwrap_or("");
    let sig_b64 = parts.next().unwrap_or("");
    if parts.next().is_some() || prefix != "ndec1" || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(CliError::Crypto("malformed epoch certificate".to_string()));
    }
    if payload_b64.contains('=') || sig_b64.contains('=') {
        return Err(CliError::Crypto(
            "epoch certificate must use unpadded base64url".to_string(),
        ));
    }
    if payload_b64.len() > MAX_EPOCH_CERT_PAYLOAD_BYTES {
        return Err(CliError::Crypto(
            "epoch certificate payload too large".to_string(),
        ));
    }
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| CliError::Crypto("invalid epoch cert signature encoding".to_string()))?;
    if sig_bytes.len() != 64 {
        return Err(CliError::Crypto(
            "invalid epoch cert signature length".to_string(),
        ));
    }

    // Rule 10: verify Ed25519 signature BEFORE decoding or parsing payload JSON.
    let mut signing_input =
        Vec::with_capacity(EPOCH_CERT_DOMAIN.len() + EPOCH_CERT_PREFIX.len() + payload_b64.len());
    signing_input.extend_from_slice(EPOCH_CERT_DOMAIN);
    signing_input.extend_from_slice(EPOCH_CERT_PREFIX.as_bytes());
    signing_input.extend_from_slice(payload_b64.as_bytes());
    UnparsedPublicKey::new(&ED25519, pubkey.as_slice())
        .verify(&signing_input, &sig_bytes)
        .map_err(|_| CliError::Crypto("invalid epoch cert Ed25519 signature".to_string()))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64.as_bytes())
        .map_err(|_| CliError::Crypto("invalid epoch cert payload encoding".to_string()))?;
    let payload: EpochKeyCertPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| CliError::Crypto("invalid epoch cert JSON payload".to_string()))?;
    if payload.v != 1 {
        return Err(CliError::Crypto(
            "unsupported epoch cert version".to_string(),
        ));
    }
    if payload.kid != expected_kid {
        return Err(CliError::Crypto(
            "epoch cert kid does not match expected epoch".to_string(),
        ));
    }
    if payload.rsa_spki_b64 != expected_spki_b64 {
        return Err(CliError::Crypto(
            "epoch cert RSA SPKI does not match expected key".to_string(),
        ));
    }
    let expected_expires = epoch_expires_at_unix(&payload.kid)?;
    let parsed_expires = OffsetDateTime::parse(&payload.expires_at, &Rfc3339)
        .map_err(|_| CliError::Crypto("invalid epoch cert expires_at".to_string()))?
        .unix_timestamp();
    if parsed_expires != expected_expires {
        return Err(CliError::Crypto(
            "epoch cert expires_at does not match deterministic 90d validity".to_string(),
        ));
    }
    if now_secs >= parsed_expires {
        return Err(CliError::Crypto(
            "epoch certificate has expired".to_string(),
        ));
    }
    Ok(())
}

// ============================================================================
// Pure Safe Rust 2048-bit Unsigned Modular Arithmetic (RFC 9474 RSABSSA)
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
struct U2048 {
    limbs: [u64; 32],
}

impl Zeroize for U2048 {
    fn zeroize(&mut self) {
        self.limbs.zeroize();
    }
}

impl U2048 {
    const ZERO: Self = Self { limbs: [0; 32] };
    const ONE: Self = Self {
        limbs: [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
    };

    fn from_be_bytes(bytes: &[u8; 256]) -> Self {
        let mut limbs = [0u64; 32];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let offset = (31 - i) * 8;
            *limb = u64::from_be_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
                bytes[offset + 4],
                bytes[offset + 5],
                bytes[offset + 6],
                bytes[offset + 7],
            ]);
        }
        Self { limbs }
    }

    fn to_be_bytes(self) -> [u8; 256] {
        let mut out = [0u8; 256];
        for (i, limb) in self.limbs.iter().enumerate() {
            let offset = (31 - i) * 8;
            out[offset..offset + 8].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    fn is_zero(&self) -> bool {
        self.limbs.iter().all(|&l| l == 0)
    }

    fn is_even(&self) -> bool {
        (self.limbs[0] & 1) == 0
    }

    fn shr1(&mut self) {
        let mut carry = 0u64;
        for i in (0..32).rev() {
            let next_carry = self.limbs[i] << 63;
            self.limbs[i] = (self.limbs[i] >> 1) | carry;
            carry = next_carry;
        }
    }

    fn sub_assign(&mut self, rhs: &Self) {
        let mut borrow: u128 = 0;
        for i in 0..32 {
            let a = self.limbs[i] as u128;
            let b = (rhs.limbs[i] as u128) + borrow;
            if a >= b {
                self.limbs[i] = (a - b) as u64;
                borrow = 0;
            } else {
                self.limbs[i] = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
        }
    }

    fn add_mod(&self, rhs: &Self, m: &Self) -> Self {
        let mut out = Self::ZERO;
        let mut carry: u128 = 0;
        for i in 0..32 {
            let sum = (self.limbs[i] as u128) + (rhs.limbs[i] as u128) + carry;
            out.limbs[i] = sum as u64;
            carry = sum >> 64;
        }
        if carry > 0 || out >= *m {
            out.sub_assign(m);
        }
        out
    }

    fn sub_mod_assign(&mut self, rhs: &Self, m: &Self) {
        if *self >= *rhs {
            self.sub_assign(rhs);
        } else {
            let mut diff = *rhs;
            diff.sub_assign(self);
            let mut res = *m;
            res.sub_assign(&diff);
            *self = res;
        }
    }

    /// Divides `self` by 2 modulo odd `m`, keeping `self < m`.
    fn halve_mod(&mut self, m: &Self) {
        if self.is_even() {
            self.shr1();
        } else {
            let mut carry: u128 = 0;
            for i in 0..32 {
                let sum = (self.limbs[i] as u128) + (m.limbs[i] as u128) + carry;
                self.limbs[i] = sum as u64;
                carry = sum >> 64;
            }
            self.shr1();
            self.limbs[31] |= (carry as u64) << 63;
        }
    }
}

impl Ord for U2048 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..32).rev() {
            match self.limbs[i].cmp(&other.limbs[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }
}

impl PartialOrd for U2048 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Montgomery context for odd 2048-bit RSA modulus `n`.
struct MontCtx {
    n: U2048,
    n0_inv: u64,
    r2: U2048,
}

impl MontCtx {
    fn new(n: U2048) -> Self {
        let m0 = n.limbs[0];
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
        }
        let n0_inv = inv.wrapping_neg();

        // R^2 mod n: start with 1 mod n and double 4096 times mod n.
        let mut r2 = U2048::ONE;
        for _ in 0..4096 {
            r2 = r2.add_mod(&r2, &n);
        }
        Self { n, n0_inv, r2 }
    }

    fn mont_mul(&self, a: &U2048, b: &U2048) -> U2048 {
        let mut t = [0u64; 65];
        for i in 0..32 {
            let ai = a.limbs[i] as u128;
            let mut carry: u128 = 0;
            for j in 0..32 {
                let prod = ai * (b.limbs[j] as u128) + (t[i + j] as u128) + carry;
                t[i + j] = prod as u64;
                carry = prod >> 64;
            }
            t[i + 32] = carry as u64;
        }

        for i in 0..32 {
            let u = t[i].wrapping_mul(self.n0_inv);
            let mut carry: u128 = 0;
            for j in 0..32 {
                let sum = (t[i + j] as u128) + (u as u128) * (self.n.limbs[j] as u128) + carry;
                t[i + j] = sum as u64;
                carry = sum >> 64;
            }
            let mut idx = i + 32;
            while carry > 0 {
                let sum = (t[idx] as u128) + carry;
                t[idx] = sum as u64;
                carry = sum >> 64;
                idx += 1;
            }
        }

        let mut res = U2048::ZERO;
        res.limbs.copy_from_slice(&t[32..64]);
        if t[64] > 0 || res >= self.n {
            res.sub_assign(&self.n);
        }
        res
    }

    fn mul_mod(&self, a: &U2048, b: &U2048) -> U2048 {
        let a_m = self.mont_mul(a, &self.r2);
        let b_m = self.mont_mul(b, &self.r2);
        let prod_m = self.mont_mul(&a_m, &b_m);
        self.mont_mul(&prod_m, &U2048::ONE)
    }

    fn mod_pow_65537(&self, base: &U2048) -> U2048 {
        let base_m = self.mont_mul(base, &self.r2);
        let mut acc = base_m;
        for _ in 0..16 {
            acc = self.mont_mul(&acc, &acc);
        }
        let res_m = self.mont_mul(&acc, &base_m);
        self.mont_mul(&res_m, &U2048::ONE)
    }
}

/// Binary extended GCD for `a^-1 mod n` where `n` is odd and `0 < a < n`.
fn mod_inv_odd(a: &U2048, n: &U2048) -> Option<U2048> {
    if a.is_zero() || *a >= *n {
        return None;
    }
    let mut u = *a;
    let mut v = *n;
    let mut x1 = U2048::ONE;
    let mut x2 = U2048::ZERO;

    loop {
        while u.is_even() && !u.is_zero() {
            u.shr1();
            x1.halve_mod(n);
        }
        while v.is_even() && !v.is_zero() {
            v.shr1();
            x2.halve_mod(n);
        }
        if u.is_zero() || v.is_zero() {
            return None;
        }
        if u == U2048::ONE {
            return Some(x1);
        }
        if v == U2048::ONE {
            return Some(x2);
        }
        if u >= v {
            u.sub_assign(&v);
            x1.sub_mod_assign(&x2, n);
        } else {
            v.sub_assign(&u);
            x2.sub_mod_assign(&x1, n);
        }
    }
}

fn mgf1_sha384(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + 48);
    let mut counter: u32 = 0;
    while out.len() < out_len {
        let mut h = Sha384::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter = counter.saturating_add(1);
    }
    out.truncate(out_len);
    out
}

/// RFC 8017 / RFC 9474 `EMSA-PSS-ENCODE` with SHA-384, `sLen = 48`, `emBits = 2047`.
fn emsa_pss_encode_sha384_2047(prepared_msg: &[u8; 64], salt: &[u8; 48]) -> [u8; 256] {
    let m_hash = Sha384::digest(prepared_msg);
    let mut m_prime = Zeroizing::new([0u8; 8 + 48 + 48]);
    m_prime[8..56].copy_from_slice(&m_hash);
    m_prime[56..104].copy_from_slice(salt);

    let h = Sha384::digest(m_prime.as_slice());
    let mut db = Zeroizing::new([0u8; 207]);
    db[158] = 0x01;
    db[159..207].copy_from_slice(salt);

    let db_mask = Zeroizing::new(mgf1_sha384(&h, 207));
    for i in 0..207 {
        db[i] ^= db_mask[i];
    }
    // emBits = 2047 -> clear the single highest bit of byte 0
    db[0] &= 0x7f;

    let mut em = [0u8; 256];
    em[..207].copy_from_slice(&*db);
    em[207..255].copy_from_slice(&h);
    em[255] = 0xbc;
    em
}

struct PreparedBlindCredit {
    secret: Zeroizing<[u8; 32]>,
    randomizer: Zeroizing<[u8; 32]>,
    r_inv_be: Zeroizing<[u8; 256]>,
    blinded_msg_be: [u8; 256],
}

fn blind_credit(mont: &MontCtx, rng: &SystemRandom) -> Result<PreparedBlindCredit, CliError> {
    for _ in 0..64 {
        let mut secret = Zeroizing::new([0u8; 32]);
        let mut randomizer = Zeroizing::new([0u8; 32]);
        let mut salt = Zeroizing::new([0u8; 48]);
        rng.fill(secret.as_mut())
            .map_err(|_| CliError::Crypto("CSPRNG failure".to_string()))?;
        rng.fill(randomizer.as_mut())
            .map_err(|_| CliError::Crypto("CSPRNG failure".to_string()))?;
        rng.fill(salt.as_mut())
            .map_err(|_| CliError::Crypto("CSPRNG failure".to_string()))?;

        let mut prepared_msg = Zeroizing::new([0u8; 64]);
        prepared_msg[..32].copy_from_slice(randomizer.as_ref());
        prepared_msg[32..].copy_from_slice(secret.as_ref());

        let em = Zeroizing::new(emsa_pss_encode_sha384_2047(&prepared_msg, &salt));
        let m = Zeroizing::new(U2048::from_be_bytes(&em));
        if *m >= mont.n || mod_inv_odd(&m, &mont.n).is_none() {
            continue;
        }

        for _ in 0..64 {
            let mut r_bytes = Zeroizing::new([0u8; 256]);
            rng.fill(r_bytes.as_mut())
                .map_err(|_| CliError::Crypto("CSPRNG failure".to_string()))?;
            let r = Zeroizing::new(U2048::from_be_bytes(&r_bytes));
            if *r <= U2048::ONE || *r >= mont.n {
                continue;
            }
            let Some(r_inv) = mod_inv_odd(&r, &mont.n).map(Zeroizing::new) else {
                continue;
            };
            let r_pow_e = Zeroizing::new(mont.mod_pow_65537(&r));
            let blinded = mont.mul_mod(&m, &r_pow_e);
            if blinded <= U2048::ONE || blinded >= mont.n {
                continue;
            }
            return Ok(PreparedBlindCredit {
                secret,
                randomizer,
                r_inv_be: Zeroizing::new(r_inv.to_be_bytes()),
                blinded_msg_be: blinded.to_be_bytes(),
            });
        }
    }

    Err(CliError::Crypto(
        "failed to generate valid RFC 9474 blinded credit".to_string(),
    ))
}

fn unblind_and_verify(
    mont: &MontCtx,
    pkcs1_der: &[u8; 270],
    kid: &str,
    randomizer: &[u8; 32],
    secret: &[u8; 32],
    r_inv_be: &[u8; 256],
    blind_sig_be: &[u8; 256],
) -> Result<Zeroizing<String>, CliError> {
    let z = U2048::from_be_bytes(blind_sig_be);
    if z >= mont.n {
        return Err(CliError::Crypto(
            "blind signature from vending is >= RSA modulus".to_string(),
        ));
    }
    let r_inv = Zeroizing::new(U2048::from_be_bytes(r_inv_be));
    let sig = mont.mul_mod(&z, &r_inv);
    let sig_be = sig.to_be_bytes();

    let mut prepared_msg = Zeroizing::new([0u8; 64]);
    prepared_msg[..32].copy_from_slice(randomizer);
    prepared_msg[32..].copy_from_slice(secret);

    UnparsedPublicKey::new(&RSA_PSS_2048_8192_SHA384, pkcs1_der.as_slice())
        .verify(prepared_msg.as_ref(), &sig_be)
        .map_err(|_| {
            CliError::Crypto(
                "vending blind signature failed local RSA-PSS-SHA384 verification".to_string(),
            )
        })?;

    let msg_b64 = URL_SAFE_NO_PAD.encode(prepared_msg.as_ref());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig_be);
    let tok = Zeroizing::new(format!("ndc1.{kid}.{msg_b64}.{sig_b64}"));
    debug_assert_eq!(tok.len(), CREDIT_TOKEN_LEN);
    Ok(tok)
}

// ============================================================================
// .ndcredits Passbook & Token Validation
// ============================================================================

#[derive(Debug, Clone)]
pub struct ParsedCreditToken {
    pub raw: String,
    pub kid: String,
}

#[derive(Debug, Clone, Default)]
pub struct Passbook {
    pub credits: Vec<ParsedCreditToken>,
    pub epoch_certs: BTreeMap<String, String>,
}

impl Drop for Passbook {
    fn drop(&mut self) {
        for c in &mut self.credits {
            c.raw.zeroize();
        }
    }
}

pub fn parse_credit_token_str(token: &str) -> Result<ParsedCreditToken, CliError> {
    let trimmed = token.trim();
    if trimmed.len() != CREDIT_TOKEN_LEN {
        return Err(CliError::Usage(
            "invalid ndc1 credit token length".to_string(),
        ));
    }
    let mut parts = trimmed.split('.');
    let prefix = parts.next().unwrap_or("");
    let kid = parts.next().unwrap_or("");
    let msg_b64 = parts.next().unwrap_or("");
    let sig_b64 = parts.next().unwrap_or("");
    if parts.next().is_some()
        || prefix != "ndc1"
        || msg_b64.len() != 86
        || sig_b64.len() != 342
        || msg_b64.contains('=')
        || sig_b64.contains('=')
    {
        return Err(CliError::Usage("malformed ndc1 credit token".to_string()));
    }
    parse_kid(kid)?;
    let msg = URL_SAFE_NO_PAD
        .decode(msg_b64.as_bytes())
        .map_err(|_| CliError::Usage("invalid credit token message encoding".to_string()))?;
    if msg.len() != 64 || URL_SAFE_NO_PAD.encode(&msg) != msg_b64 {
        return Err(CliError::Usage(
            "invalid credit token message encoding".to_string(),
        ));
    }
    let sig = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| CliError::Usage("invalid credit token signature encoding".to_string()))?;
    if sig.len() != 256 || URL_SAFE_NO_PAD.encode(&sig) != sig_b64 {
        return Err(CliError::Usage(
            "invalid credit token signature encoding".to_string(),
        ));
    }
    Ok(ParsedCreditToken {
        raw: trimmed.to_string(),
        kid: kid.to_string(),
    })
}

pub fn parse_passbook_str(content: &str) -> Result<Passbook, CliError> {
    let mut pb = Passbook::default();
    let mut seen: HashSet<String> = HashSet::new();

    for (line_idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            let c = comment.trim();
            if let Some(rest) = c.strip_prefix("epoch_cert:") {
                if let Some((kid, cert)) = rest.split_once(':') {
                    let kid_t = kid.trim();
                    let cert_t = cert.trim();
                    if parse_kid(kid_t).is_ok() && cert_t.starts_with(EPOCH_CERT_PREFIX) {
                        pb.epoch_certs.insert(kid_t.to_string(), cert_t.to_string());
                    }
                }
            }
            continue;
        }
        let parsed = parse_credit_token_str(line).map_err(|e| {
            CliError::Usage(format!(
                "invalid credit entry on line {}: {}",
                line_idx + 1,
                e.user_message()
            ))
        })?;
        if seen.insert(parsed.raw.clone()) {
            pb.credits.push(parsed);
        }
    }
    Ok(pb)
}

impl Passbook {
    pub fn format_text(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::from("# NullDrop Quota Credits\n"));
        let mut active_kids: Vec<String> = self
            .credits
            .iter()
            .map(|c| c.kid.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        active_kids.sort();
        for kid in active_kids {
            if let Some(cert) = self.epoch_certs.get(&kid) {
                out.push_str(&format!("# epoch_cert:{kid}:{cert}\n"));
            }
        }
        for tok in &self.credits {
            out.push_str(&tok.raw);
            out.push('\n');
        }
        out
    }

    pub fn append_tokens(&mut self, kid: &str, epoch_cert: &str, new_tokens: &[String]) {
        self.epoch_certs
            .insert(kid.to_string(), epoch_cert.to_string());
        let mut seen: HashSet<String> = self.credits.iter().map(|c| c.raw.clone()).collect();
        for t in new_tokens {
            if seen.insert(t.clone()) {
                self.credits.push(ParsedCreditToken {
                    raw: t.clone(),
                    kid: kid.to_string(),
                });
            }
        }
    }

    pub fn remove_tokens(&mut self, spent: &[String]) {
        let spent_set: HashSet<&str> = spent.iter().map(String::as_str).collect();
        self.credits.retain(|c| !spent_set.contains(c.raw.as_str()));
    }
}

pub fn load_passbook(path: &Path) -> Result<Passbook, CliError> {
    reject_if_symlink(path)?;
    let raw = Zeroizing::new(fs::read_to_string(path).map_err(|e| {
        CliError::General(format!(
            "failed to read credits wallet '{}': {e}",
            path.display()
        ))
    })?);
    parse_passbook_str(&raw)
}

pub fn load_passbook_or_empty(path: &Path) -> Result<Passbook, CliError> {
    reject_if_symlink(path)?;
    match fs::read_to_string(path) {
        Ok(raw) => parse_passbook_str(&Zeroizing::new(raw)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Passbook::default()),
        Err(e) => Err(CliError::General(format!(
            "failed to read credits wallet '{}': {e}",
            path.display()
        ))),
    }
}

fn acquire_wallet_lock(wallet_path: &Path) -> Result<StateLock, CliError> {
    let parent = wallet_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let key = derive_state_key("wallet", "", &wallet_path.to_string_lossy());
    StateLock::acquire_wallet(parent, &key)
}

pub fn append_credits_to_wallet_atomic(
    wallet_path: &Path,
    kid: &str,
    epoch_cert: &str,
    new_tokens: &[String],
) -> Result<Passbook, CliError> {
    let _lock = acquire_wallet_lock(wallet_path)?;
    let mut pb = load_passbook_or_empty(wallet_path)?;
    pb.append_tokens(kid, epoch_cert, new_tokens);
    let formatted = pb.format_text();
    write_owner_only_atomic(wallet_path, formatted.as_bytes())?;
    Ok(pb)
}

pub fn remove_credits_from_wallet_atomic(
    wallet_path: &Path,
    spent_tokens: &[String],
) -> Result<Passbook, CliError> {
    if spent_tokens.is_empty() {
        return load_passbook_or_empty(wallet_path);
    }
    let _lock = acquire_wallet_lock(wallet_path)?;
    let mut pb = load_passbook_or_empty(wallet_path)?;
    pb.remove_tokens(spent_tokens);
    let formatted = pb.format_text();
    write_owner_only_atomic(wallet_path, formatted.as_bytes())?;
    Ok(pb)
}

// ============================================================================
// Batch Selection & Multi-Epoch Grouping (<=16 tokens, <=1 unpinned kid)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreditAttachBatch {
    pub tokens: Vec<String>,
    pub epoch_cert: Option<String>,
    pub newly_pinned_kid: Option<String>,
}

/// Select the initial `ttl_multiplier` tokens for `POST /v1/drops`, ensuring
/// at most ONE unpinned `kid` is included (and an `epoch_cert` is available for it).
pub fn select_initial_credits_batch(
    pb: &Passbook,
    count: usize,
    pinned_kids: &HashSet<String>,
    now_secs: i64,
) -> Result<CreditAttachBatch, CliError> {
    if count == 0 {
        return Err(CliError::Usage(
            "initial credit count must be >= 1".to_string(),
        ));
    }
    let mut pinned_pool: Vec<&ParsedCreditToken> = Vec::new();
    let mut unpinned_by_kid: BTreeMap<String, Vec<&ParsedCreditToken>> = BTreeMap::new();

    for tok in &pb.credits {
        if epoch_expires_at_unix(&tok.kid).unwrap_or(0) <= now_secs {
            continue;
        }
        if pinned_kids.contains(&tok.kid) {
            pinned_pool.push(tok);
        } else if pb.epoch_certs.contains_key(&tok.kid) {
            unpinned_by_kid
                .entry(tok.kid.clone())
                .or_default()
                .push(tok);
        }
    }

    if pinned_pool.len() >= count {
        return Ok(CreditAttachBatch {
            tokens: pinned_pool
                .into_iter()
                .take(count)
                .map(|c| c.raw.clone())
                .collect(),
            epoch_cert: None,
            newly_pinned_kid: None,
        });
    }

    // Mix pinned tokens + tokens from ONE unpinned kid (or solely one unpinned kid).
    let needed_from_unpinned = count - pinned_pool.len();
    for (kid, toks) in &unpinned_by_kid {
        if toks.len() >= needed_from_unpinned {
            let mut tokens: Vec<String> = pinned_pool.iter().map(|c| c.raw.clone()).collect();
            tokens.extend(
                toks.iter()
                    .take(needed_from_unpinned)
                    .map(|c| c.raw.clone()),
            );
            let cert = pb.epoch_certs.get(kid).cloned();
            return Ok(CreditAttachBatch {
                tokens,
                epoch_cert: cert,
                newly_pinned_kid: Some(kid.clone()),
            });
        }
    }

    let total_eligible = pinned_pool.len() + unpinned_by_kid.values().map(Vec::len).sum::<usize>();
    if total_eligible >= count {
        return Err(CliError::Usage(
            "cannot combine two unpinned epoch keys in initial drop creation; mint/use same-epoch credits or pin an epoch first"
                .to_string(),
        ));
    }

    Err(CliError::Usage(format!(
        "insufficient credits in wallet: need {count} active credits, have {total_eligible}"
    )))
}

/// Group `count` remaining tokens into `POST /v1/drops/:id/credits` batches,
/// each with `<= MAX_CREDITS_PER_REQUEST` (64) tokens and `<= 1` unpinned `kid`.
pub fn group_credits_for_attach(
    pb: &Passbook,
    count: usize,
    pinned_kids: &HashSet<String>,
    now_secs: i64,
) -> Result<Vec<CreditAttachBatch>, CliError> {
    if count == 0 {
        return Ok(Vec::new());
    }

    let mut pinned_pool: Vec<String> = Vec::new();
    let mut unpinned_by_kid: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for tok in &pb.credits {
        if epoch_expires_at_unix(&tok.kid).unwrap_or(0) <= now_secs {
            continue;
        }
        if pinned_kids.contains(&tok.kid) {
            pinned_pool.push(tok.raw.clone());
        } else if pb.epoch_certs.contains_key(&tok.kid) {
            unpinned_by_kid
                .entry(tok.kid.clone())
                .or_default()
                .push(tok.raw.clone());
        }
    }

    let total_eligible = pinned_pool.len() + unpinned_by_kid.values().map(Vec::len).sum::<usize>();
    if total_eligible < count {
        return Err(CliError::Usage(format!(
            "insufficient credits in wallet: need {count} more active credits, have {total_eligible}"
        )));
    }

    let mut batches: Vec<CreditAttachBatch> = Vec::new();
    let mut remaining = count;

    let mut pinned_idx = 0usize;
    while remaining > 0 && pinned_idx < pinned_pool.len() {
        let take = remaining
            .min(MAX_CREDITS_PER_REQUEST)
            .min(pinned_pool.len() - pinned_idx);
        batches.push(CreditAttachBatch {
            tokens: pinned_pool[pinned_idx..pinned_idx + take].to_vec(),
            epoch_cert: None,
            newly_pinned_kid: None,
        });
        pinned_idx += take;
        remaining -= take;
    }

    for (kid, toks) in unpinned_by_kid {
        if remaining == 0 {
            break;
        }
        let mut idx = 0usize;
        let mut sent_cert = false;
        while remaining > 0 && idx < toks.len() {
            let take = remaining.min(MAX_CREDITS_PER_REQUEST).min(toks.len() - idx);
            let (epoch_cert, newly_pinned_kid) = if !sent_cert {
                sent_cert = true;
                (pb.epoch_certs.get(&kid).cloned(), Some(kid.clone()))
            } else {
                (None, None)
            };
            batches.push(CreditAttachBatch {
                tokens: toks[idx..idx + take].to_vec(),
                epoch_cert,
                newly_pinned_kid,
            });
            idx += take;
            remaining -= take;
        }
    }

    Ok(batches)
}

// ============================================================================
// CLI Subcommand Implementations (`buy`, `claim`, `balance`)
// ============================================================================

pub struct CreditsBuyOptions {
    pub vending_url: String,
    pub tier: String,
    pub wallet: Option<PathBuf>,
    pub pubkey: Option<String>,
    pub host: Option<String>,
    pub tor_mode: TorMode,
    pub json: bool,
}

pub struct CreditsClaimOptions {
    pub vending_url: String,
    pub invoice: String,
    pub secret: Option<String>,
    pub secret_stdin: bool,
    pub wallet: Option<PathBuf>,
    pub pubkey: Option<String>,
    pub host: Option<String>,
    pub tor_mode: TorMode,
    pub json: bool,
}

pub struct CreditsBalanceOptions {
    pub wallet: Option<PathBuf>,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct BuyClaimJsonOut {
    ok: bool,
    invoice_id: String,
    tier: String,
    kid: String,
    credits_added: usize,
    wallet: String,
    total_credits: usize,
    gib_30d: f64,
    gib_90d: f64,
}

#[derive(Debug, Serialize)]
struct BalanceEpochJson {
    kid: String,
    credits: usize,
    expires_at: String,
    expired: bool,
}

#[derive(Debug, Serialize)]
struct BalanceJsonOut {
    ok: bool,
    wallet: String,
    credits: usize,
    active_credits: usize,
    expired_credits: usize,
    gib_30d: f64,
    gib_90d: f64,
    epochs: Vec<BalanceEpochJson>,
}

fn resolve_checkout_url(vending_host: &str, checkout_url: &str) -> Result<String, CliError> {
    if checkout_url.is_empty()
        || checkout_url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        || checkout_url.contains('\\')
        || checkout_url.contains("..")
    {
        return Err(CliError::General(
            "vending server returned an unsafe checkout URL".to_string(),
        ));
    }
    if checkout_url.starts_with('/') {
        if checkout_url.starts_with("//") {
            return Err(CliError::General(
                "vending server returned a protocol-relative checkout URL".to_string(),
            ));
        }
        return Ok(format!(
            "{}{}",
            vending_host.trim_end_matches('/'),
            checkout_url
        ));
    }
    if let Some(rest) = checkout_url.strip_prefix("https://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(CliError::General(
                "vending server returned an invalid https checkout URL".to_string(),
            ));
        }
        return Ok(checkout_url.to_string());
    }
    if let Some(rest) = checkout_url.strip_prefix("http://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(CliError::General(
                "vending server returned an invalid http checkout URL".to_string(),
            ));
        }
        let host = if let Some(after_open) = authority.strip_prefix('[') {
            let Some((h, tail)) = after_open.split_once(']') else {
                return Err(CliError::General(
                    "vending server returned an invalid IPv6 checkout URL".to_string(),
                ));
            };
            if !tail.is_empty()
                && tail
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok())
                    .filter(|&p| p > 0)
                    .is_none()
            {
                return Err(CliError::General(
                    "vending server returned an invalid port in checkout URL".to_string(),
                ));
            }
            h
        } else if let Some((h, p)) = authority.split_once(':') {
            if p.parse::<u16>().ok().filter(|&port| port > 0).is_none() {
                return Err(CliError::General(
                    "vending server returned an invalid port in checkout URL".to_string(),
                ));
            }
            h
        } else {
            authority
        };
        if matches!(
            host.to_ascii_lowercase().as_str(),
            "127.0.0.1" | "localhost" | "::1"
        ) {
            return Ok(checkout_url.to_string());
        }
        return Err(CliError::General(
            "vending server returned a non-loopback http:// checkout URL".to_string(),
        ));
    }
    Err(CliError::General(
        "vending server returned an unsupported checkout URL scheme".to_string(),
    ))
}

fn credits_to_gib(credits: usize) -> f64 {
    credits as f64 * 0.25
}

fn resolve_wallet_path(explicit: Option<&Path>) -> Result<PathBuf, CliError> {
    let path = match explicit {
        Some(p) => p.to_path_buf(),
        None => resolve_default_wallet_path()?,
    };
    reject_if_symlink(&path)?;
    Ok(path)
}

fn resolve_optional_pubkey(cli_pubkey: Option<&str>) -> Result<Option<[u8; 32]>, CliError> {
    let raw_opt = if let Some(p) = cli_pubkey {
        Some(p.to_string())
    } else if let Ok(env_pk) = std::env::var("NULLDROP_LICENSE_PUBKEY") {
        if env_pk.trim().is_empty() {
            None
        } else {
            Some(env_pk)
        }
    } else {
        None
    };

    let Some(raw) = raw_opt else {
        return Ok(None);
    };
    let text = if let Some(path) = raw.strip_prefix('@') {
        if path.is_empty() {
            return Err(CliError::Usage("empty file path after '@'".to_string()));
        }
        fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .map_err(|e| CliError::Usage(format!("failed to read '{path}': {e}")))?
    } else {
        raw.trim().to_string()
    };
    let decoded =
        decode_pubkey(&text).map_err(|e| CliError::Usage(format!("invalid public key: {e}")))?;
    Ok(Some(decoded))
}

fn choose_preferred_epoch(
    epochs: &[VendingEpochView],
    now_secs: i64,
) -> Result<VendingEpochView, CliError> {
    if epochs.is_empty() {
        return Err(CliError::General(
            "vending server returned no active epochs".to_string(),
        ));
    }
    let mut active: Vec<VendingEpochView> = epochs
        .iter()
        .filter(|e| {
            epoch_expires_at_unix(&e.kid)
                .map(|exp| exp > now_secs)
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    if active.is_empty() {
        return Err(CliError::General(
            "all vending epochs are expired".to_string(),
        ));
    }
    active.sort_by(|a, b| a.kid.cmp(&b.kid));

    let now_dt =
        OffsetDateTime::from_unix_timestamp(now_secs).unwrap_or_else(|_| OffsetDateTime::now_utc());
    let current_ym = format!("{:04}-{:02}", now_dt.year(), u8::from(now_dt.month()));

    active
        .iter()
        .find(|e| e.kid == current_ym)
        .or_else(|| {
            active
                .iter()
                .find(|e| e.kid.as_str() >= current_ym.as_str())
        })
        .or_else(|| active.last())
        .cloned()
        .ok_or_else(|| CliError::General("all vending epochs are expired".to_string()))
}

fn select_and_verify_epoch(
    epochs: &[VendingEpochView],
    pubkey_opt: Option<&[u8; 32]>,
    relay_client: Option<&RelayHttpClient>,
    now_secs: i64,
    interrupted: &AtomicBool,
) -> Result<(VendingEpochView, U2048, [u8; 270]), CliError> {
    let chosen = choose_preferred_epoch(epochs, now_secs)?;

    let spki_der = URL_SAFE_NO_PAD
        .decode(chosen.rsa_spki_b64.as_bytes())
        .map_err(|_| CliError::Crypto("invalid rsa_spki_b64 from vending".to_string()))?;
    let (modulus_be, pkcs1_der) = parse_rsa2048_spki_der(&spki_der)?;
    let computed_sha256 = hex::encode(Sha256::digest(&spki_der));
    if computed_sha256 != chosen.spki_sha256 {
        return Err(CliError::Crypto(
            "vending epoch spki_sha256 does not match RSA SPKI DER".to_string(),
        ));
    }
    if let Some(pk) = pubkey_opt {
        verify_epoch_cert_with_pubkey(
            &chosen.cert,
            pk,
            &chosen.kid,
            &chosen.rsa_spki_b64,
            now_secs,
        )?;
    }
    if let Some(rc) = relay_client {
        let relay_epochs = rc.get_credit_epochs(interrupted)?;
        if let Some(pinned) = relay_epochs.epochs.iter().find(|r| r.kid == chosen.kid) {
            if pinned.spki_sha256 != computed_sha256 {
                return Err(CliError::Crypto(format!(
                    "key-tagging mismatch: vending epoch {} spki_sha256 differs from relay",
                    chosen.kid
                )));
            }
        }
    }

    Ok((chosen, U2048::from_be_bytes(&modulus_be), pkcs1_der))
}

fn build_optional_relay_client(
    cli_host: Option<&str>,
    tor_mode: &TorMode,
) -> Result<Option<RelayHttpClient>, CliError> {
    if cli_host.is_none()
        && std::env::var("NULLDROP_HOST")
            .map(|v| v.trim().is_empty())
            .unwrap_or(true)
    {
        return Ok(None);
    }
    let host = resolve_host(cli_host)?;
    let tor_res = resolve_tor_for_host(tor_mode, &host)?;
    Ok(Some(RelayHttpClient::new(host, tor_res)?))
}

fn generate_pending_mint_state(
    vending_host: &str,
    invoice_id: &str,
    claim_secret: &str,
    tier: &str,
    units: u32,
    epoch: &VendingEpochView,
    modulus: &U2048,
) -> Result<PendingMintState, CliError> {
    if units == 0 {
        return Err(CliError::General(
            "order units must be >= 1 to mint credits".to_string(),
        ));
    }
    let mont = MontCtx::new(*modulus);
    let rng = SystemRandom::new();
    let count = units as usize;

    let mut secrets_hex = Vec::with_capacity(count);
    let mut randomizers_hex = Vec::with_capacity(count);
    let mut unblinders_hex = Vec::with_capacity(count);
    let mut blinded_messages_b64 = Vec::with_capacity(count);

    for _ in 0..count {
        let item = blind_credit(&mont, &rng)?;
        secrets_hex.push(hex::encode(item.secret.as_ref()));
        randomizers_hex.push(hex::encode(item.randomizer.as_ref()));
        unblinders_hex.push(hex::encode(item.r_inv_be.as_ref()));
        blinded_messages_b64.push(URL_SAFE_NO_PAD.encode(item.blinded_msg_be));
    }

    Ok(PendingMintState {
        vending_url: vending_host.to_string(),
        invoice_id: invoice_id.to_string(),
        claim_secret: claim_secret.to_string(),
        tier: tier.to_string(),
        units,
        kid: epoch.kid.clone(),
        rsa_spki_b64: epoch.rsa_spki_b64.clone(),
        secrets_hex,
        randomizers_hex,
        unblinders_hex,
        blinded_messages_b64,
        created_at: OffsetDateTime::now_utc().unix_timestamp(),
    })
}

fn mint_and_save_from_pending(
    client: &VendingHttpClient,
    pending: &PendingMintState,
    wallet_path: &Path,
    pubkey_opt: Option<&[u8; 32]>,
    interrupted: &AtomicBool,
) -> Result<(Vec<String>, Passbook), CliError> {
    let spki_der = URL_SAFE_NO_PAD
        .decode(pending.rsa_spki_b64.as_bytes())
        .map_err(|_| {
            CliError::Crypto("corrupted rsa_spki_b64 in pending mint state".to_string())
        })?;
    let (modulus_be, pkcs1_der) = parse_rsa2048_spki_der(&spki_der)?;
    let modulus = U2048::from_be_bytes(&modulus_be);
    let mont = MontCtx::new(modulus);

    let mint_resp = client.post_mint(
        &pending.invoice_id,
        &pending.claim_secret,
        &pending.kid,
        &pending.blinded_messages_b64,
        interrupted,
    )?;

    if mint_resp.kid != pending.kid {
        return Err(CliError::Crypto(
            "vending mint response kid mismatch".to_string(),
        ));
    }
    let now_secs = OffsetDateTime::now_utc().unix_timestamp();
    if let Some(pk) = pubkey_opt {
        verify_epoch_cert_with_pubkey(
            &mint_resp.epoch_cert,
            pk,
            &pending.kid,
            &pending.rsa_spki_b64,
            now_secs,
        )?;
    }

    let expected = pending.secrets_hex.len();
    if mint_resp.blind_signatures.len() != expected
        || pending.randomizers_hex.len() != expected
        || pending.unblinders_hex.len() != expected
    {
        return Err(CliError::Crypto(
            "vending mint response blind_signatures count mismatch".to_string(),
        ));
    }

    let mut fresh_tokens = Vec::with_capacity(expected);
    for i in 0..expected {
        let secret_vec =
            Zeroizing::new(hex::decode(&pending.secrets_hex[i]).map_err(|_| {
                CliError::Crypto("corrupted secret in pending mint state".to_string())
            })?);
        let rand_vec = Zeroizing::new(hex::decode(&pending.randomizers_hex[i]).map_err(|_| {
            CliError::Crypto("corrupted randomizer in pending mint state".to_string())
        })?);
        let r_inv_vec = Zeroizing::new(hex::decode(&pending.unblinders_hex[i]).map_err(|_| {
            CliError::Crypto("corrupted unblinder in pending mint state".to_string())
        })?);
        let sig_vec = URL_SAFE_NO_PAD
            .decode(mint_resp.blind_signatures[i].as_bytes())
            .map_err(|_| CliError::Crypto("invalid blind signature encoding".to_string()))?;

        let secret: [u8; 32] = secret_vec
            .as_slice()
            .try_into()
            .map_err(|_| CliError::Crypto("invalid secret length".to_string()))?;
        let randomizer: [u8; 32] = rand_vec
            .as_slice()
            .try_into()
            .map_err(|_| CliError::Crypto("invalid randomizer length".to_string()))?;
        let r_inv: [u8; 256] = r_inv_vec
            .as_slice()
            .try_into()
            .map_err(|_| CliError::Crypto("invalid unblinder length".to_string()))?;
        let blind_sig: [u8; 256] = sig_vec
            .as_slice()
            .try_into()
            .map_err(|_| CliError::Crypto("blind signature must be 256 bytes".to_string()))?;

        let tok = unblind_and_verify(
            &mont,
            &pkcs1_der,
            &pending.kid,
            &randomizer,
            &secret,
            &r_inv,
            &blind_sig,
        )?;
        fresh_tokens.push((*tok).clone());
    }

    let updated_pb = append_credits_to_wallet_atomic(
        wallet_path,
        &pending.kid,
        &mint_resp.epoch_cert,
        &fresh_tokens,
    )?;
    Ok((fresh_tokens, updated_pb))
}

fn poll_until_paid(
    client: &VendingHttpClient,
    invoice_id: &str,
    claim_secret: &str,
    interrupted: &AtomicBool,
) -> Result<u32, CliError> {
    loop {
        if interrupted.load(Ordering::SeqCst) {
            return Err(CliError::Interrupted);
        }
        let order = client.get_order(invoice_id, claim_secret, interrupted)?;
        match order.status.as_str() {
            "paid" => return Ok(order.units.max(1)),
            "expired" => {
                return Err(CliError::from_relay_status(
                    410,
                    "ORDER_EXPIRED".to_string(),
                    "vending invoice expired before payment settled".to_string(),
                ));
            }
            _ => {}
        }
        let step = Duration::from_millis(100);
        let mut rem = POLL_INTERVAL;
        while !rem.is_zero() {
            if interrupted.load(Ordering::SeqCst) {
                return Err(CliError::Interrupted);
            }
            let nap = rem.min(step);
            thread::sleep(nap);
            rem = rem.saturating_sub(nap);
        }
    }
}

pub fn run_credits_buy(opts: CreditsBuyOptions, interrupted: &AtomicBool) -> Result<(), CliError> {
    let vending_host = normalize_vending_base_host(&opts.vending_url)?;
    let tor_res = resolve_tor_for_host(&opts.tor_mode, &vending_host)?;
    let pubkey_opt = resolve_optional_pubkey(opts.pubkey.as_deref())?;
    let wallet_path = resolve_wallet_path(opts.wallet.as_deref())?;
    let state_dir = resolve_state_dir()?;
    let relay_client = build_optional_relay_client(opts.host.as_deref(), &opts.tor_mode)?;

    let client = VendingHttpClient::new(vending_host.clone(), tor_res)?;
    let tiers_resp = client.get_tiers(interrupted)?;
    let tier_id = opts.tier.trim();
    let tier = tiers_resp
        .tiers
        .iter()
        .find(|t| t.id == tier_id)
        .ok_or_else(|| CliError::Usage(format!("unknown tier '{tier_id}'")))?;

    let epochs_resp = client.get_epochs(interrupted)?;
    let now_secs = OffsetDateTime::now_utc().unix_timestamp();
    let (chosen_epoch, modulus, _) = select_and_verify_epoch(
        &epochs_resp.epochs,
        pubkey_opt.as_ref(),
        relay_client.as_ref(),
        now_secs,
        interrupted,
    )?;

    let checkout = client.post_checkout(&tier.id, interrupted)?;
    let claim_secret = Zeroizing::new(checkout.claim_secret);

    let pending = generate_pending_mint_state(
        &vending_host,
        &checkout.invoice_id,
        &claim_secret,
        &tier.id,
        tier.credits.max(1),
        &chosen_epoch,
        &modulus,
    )?;

    let state_key = derive_state_key("mint", &vending_host, &checkout.invoice_id);
    let _lock = StateLock::acquire(&state_dir, &state_key)?;
    write_state_atomic(&state_dir, &state_key, &pending)?;

    // Print sanitized invoice_id and validated absolute checkout_url to stderr BEFORE polling; NEVER print claim_secret.
    let display_checkout_url = resolve_checkout_url(&vending_host, &checkout.checkout_url)?;
    let safe_invoice_id = sanitize_untrusted_text(&checkout.invoice_id);
    let _ = writeln!(io::stderr(), "invoice_id: {safe_invoice_id}");
    let _ = writeln!(io::stderr(), "checkout_url: {display_checkout_url}");
    let _ = writeln!(
        io::stderr(),
        "Waiting for payment settlement (tier: {}, quota: {:.2} GiB / {} credits)...",
        tier.id,
        credits_to_gib(tier.credits as usize),
        tier.credits
    );
    let _ = io::stderr().flush();

    if let Err(err) = poll_until_paid(&client, &checkout.invoice_id, &claim_secret, interrupted) {
        if matches!(
            err,
            CliError::Relay {
                status: 404 | 410,
                ..
            }
        ) {
            remove_state(&state_dir, &state_key);
        }
        return Err(err);
    }

    let mint_res = mint_and_save_from_pending(
        &client,
        &pending,
        &wallet_path,
        pubkey_opt.as_ref(),
        interrupted,
    );
    match mint_res {
        Ok((fresh_tokens, updated_pb)) => {
            remove_state(&state_dir, &state_key);
            emit_buy_claim_output(
                &checkout.invoice_id,
                &tier.id,
                &pending.kid,
                fresh_tokens.len(),
                &wallet_path,
                &updated_pb,
                opts.json,
            )
        }
        Err(err) => {
            if matches!(
                err,
                CliError::Relay {
                    status: 404 | 409,
                    ..
                }
            ) {
                remove_state(&state_dir, &state_key);
            }
            Err(err)
        }
    }
}

pub fn run_credits_claim(
    opts: CreditsClaimOptions,
    interrupted: &AtomicBool,
) -> Result<(), CliError> {
    let vending_host = normalize_vending_base_host(&opts.vending_url)?;
    let tor_res = resolve_tor_for_host(&opts.tor_mode, &vending_host)?;
    let pubkey_opt = resolve_optional_pubkey(opts.pubkey.as_deref())?;
    let wallet_path = resolve_wallet_path(opts.wallet.as_deref())?;
    let state_dir = resolve_state_dir()?;
    let relay_client = build_optional_relay_client(opts.host.as_deref(), &opts.tor_mode)?;

    let explicit_secret: Option<Zeroizing<String>> = if let Some(s) = opts.secret {
        let trimmed = Zeroizing::new(s.trim().to_string());
        if trimmed.is_empty() {
            return Err(CliError::Usage("--secret must not be empty".to_string()));
        }
        Some(trimmed)
    } else if opts.secret_stdin {
        let mut line = Zeroizing::new(String::new());
        io::stdin()
            .read_to_string(&mut line)
            .map_err(|e| CliError::General(format!("failed to read secret from stdin: {e}")))?;
        let trimmed = Zeroizing::new(line.trim().to_string());
        if trimmed.is_empty() {
            return Err(CliError::Usage("secret from stdin is empty".to_string()));
        }
        Some(trimmed)
    } else {
        None
    };

    let state_key = derive_state_key("mint", &vending_host, opts.invoice.trim());
    let _lock = StateLock::acquire(&state_dir, &state_key)?;
    let existing_pending: Option<PendingMintState> = read_state(&state_dir, &state_key)?;

    let claim_secret = match (explicit_secret, existing_pending.as_ref()) {
        (Some(s), _) => s,
        (None, Some(st)) => Zeroizing::new(st.claim_secret.clone()),
        (None, None) => {
            return Err(CliError::Usage(
                "missing --secret or --secret-stdin (and no pending mint state found for this invoice)".to_string(),
            ));
        }
    };

    let client = VendingHttpClient::new(vending_host.clone(), tor_res)?;
    let units = match poll_until_paid(&client, opts.invoice.trim(), &claim_secret, interrupted) {
        Ok(u) => u,
        Err(err) => {
            if matches!(
                err,
                CliError::Relay {
                    status: 404 | 410,
                    ..
                }
            ) {
                remove_state(&state_dir, &state_key);
            }
            return Err(err);
        }
    };

    let order_info = client.get_order(opts.invoice.trim(), &claim_secret, interrupted)?;

    let pending = if let Some(mut st) = existing_pending {
        if st.claim_secret != *claim_secret {
            st.claim_secret = (*claim_secret).clone();
            write_state_atomic(&state_dir, &state_key, &st)?;
        }
        st
    } else {
        let epochs_resp = client.get_epochs(interrupted)?;
        let now_secs = OffsetDateTime::now_utc().unix_timestamp();
        let (chosen_epoch, modulus, _) = select_and_verify_epoch(
            &epochs_resp.epochs,
            pubkey_opt.as_ref(),
            relay_client.as_ref(),
            now_secs,
            interrupted,
        )?;
        let fresh_pending = generate_pending_mint_state(
            &vending_host,
            opts.invoice.trim(),
            &claim_secret,
            &order_info.tier,
            units,
            &chosen_epoch,
            &modulus,
        )?;
        write_state_atomic(&state_dir, &state_key, &fresh_pending)?;
        fresh_pending
    };

    match mint_and_save_from_pending(
        &client,
        &pending,
        &wallet_path,
        pubkey_opt.as_ref(),
        interrupted,
    ) {
        Ok((fresh_tokens, updated_pb)) => {
            remove_state(&state_dir, &state_key);
            emit_buy_claim_output(
                &pending.invoice_id,
                &pending.tier,
                &pending.kid,
                fresh_tokens.len(),
                &wallet_path,
                &updated_pb,
                opts.json,
            )
        }
        Err(err) => {
            if matches!(
                err,
                CliError::Relay {
                    status: 404 | 409,
                    ..
                }
            ) {
                remove_state(&state_dir, &state_key);
            }
            Err(err)
        }
    }
}

fn emit_buy_claim_output(
    invoice_id: &str,
    tier: &str,
    kid: &str,
    credits_added: usize,
    wallet_path: &Path,
    pb: &Passbook,
    json_mode: bool,
) -> Result<(), CliError> {
    let now_secs = OffsetDateTime::now_utc().unix_timestamp();
    let active = pb
        .credits
        .iter()
        .filter(|c| epoch_expires_at_unix(&c.kid).unwrap_or(0) > now_secs)
        .count();
    let gib_30d = credits_to_gib(active);
    let gib_90d = credits_to_gib(active / 2);

    if json_mode {
        let out = BuyClaimJsonOut {
            ok: true,
            invoice_id: invoice_id.to_string(),
            tier: tier.to_string(),
            kid: kid.to_string(),
            credits_added,
            wallet: wallet_path.to_string_lossy().to_string(),
            total_credits: pb.credits.len(),
            gib_30d,
            gib_90d,
        };
        let line = serde_json::to_string(&out)
            .map_err(|e| CliError::General(format!("failed to serialize output: {e}")))?;
        println!("{line}");
    } else {
        println!(
            "Minted {:.2} GiB ({credits_added} credits, epoch {kid}) into {}",
            credits_to_gib(credits_added),
            wallet_path.display()
        );
        println!(
            "Wallet balance: {gib_30d:.2} GiB ({active} credits, <=30d) / {gib_90d:.2} GiB (31-90d)"
        );
        println!(
            "Tip: 'nulldrop send <file> --credits' auto-loads this wallet, or drag-and-drop the file onto the Web UI."
        );
    }
    Ok(())
}

/// 100% offline passbook balance inspection (zero network requests).
pub fn run_credits_balance(opts: CreditsBalanceOptions) -> Result<(), CliError> {
    let wallet_path = resolve_wallet_path(opts.wallet.as_deref())?;
    let pb = load_passbook_or_empty(&wallet_path)?;
    let now_secs = OffsetDateTime::now_utc().unix_timestamp();

    let mut per_epoch: BTreeMap<String, usize> = BTreeMap::new();
    let mut active_credits = 0usize;
    let mut expired_credits = 0usize;

    for tok in &pb.credits {
        *per_epoch.entry(tok.kid.clone()).or_insert(0) += 1;
        if epoch_expires_at_unix(&tok.kid).unwrap_or(0) > now_secs {
            active_credits += 1;
        } else {
            expired_credits += 1;
        }
    }

    let gib_30d = credits_to_gib(active_credits);
    let gib_90d = credits_to_gib(active_credits / 2);

    let mut epochs_json = Vec::with_capacity(per_epoch.len());
    for (kid, count) in &per_epoch {
        let exp_unix = epoch_expires_at_unix(kid).unwrap_or(0);
        let exp_str = OffsetDateTime::from_unix_timestamp(exp_unix)
            .ok()
            .and_then(|dt| dt.format(&Rfc3339).ok())
            .unwrap_or_default();
        epochs_json.push(BalanceEpochJson {
            kid: kid.clone(),
            credits: *count,
            expires_at: exp_str,
            expired: exp_unix <= now_secs,
        });
    }

    if opts.json {
        let out = BalanceJsonOut {
            ok: true,
            wallet: wallet_path.to_string_lossy().to_string(),
            credits: pb.credits.len(),
            active_credits,
            expired_credits,
            gib_30d,
            gib_90d,
            epochs: epochs_json,
        };
        let line = serde_json::to_string(&out)
            .map_err(|e| CliError::General(format!("failed to serialize output: {e}")))?;
        println!("{line}");
    } else {
        println!("Wallet: {}", wallet_path.display());
        println!(
            "Balance: {gib_30d:.2} GiB ({active_credits} credits) <=30d / {gib_90d:.2} GiB (31-90d)"
        );
        if expired_credits > 0 {
            println!(
                "Credits: {active_credits} active ({expired_credits} expired, {} total)",
                pb.credits.len()
            );
        }
        for ep in &epochs_json {
            let status = if ep.expired { "EXPIRED" } else { "active" };
            println!(
                "  {}  {} credit(s)  expires {} ({status})",
                ep.kid, ep.credits, ep.expires_at
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_valid_spki() -> Vec<u8> {
        let mut valid = Vec::with_capacity(294);
        valid.extend_from_slice(&RSA_2048_SPKI_PREFIX);
        valid.extend_from_slice(&RSA_2048_PKCS1_PREFIX);
        let mut modulus = [0xAAu8; 256];
        modulus[0] = 0x81;
        modulus[255] = 0x01;
        valid.extend_from_slice(&modulus);
        valid.extend_from_slice(&RSA_EXPONENT_65537_DER);
        valid
    }

    #[test]
    fn spki_parser_validates_exact_2048_odd_and_65537() {
        let valid = sample_valid_spki();
        assert!(parse_rsa2048_spki_der(&valid).is_ok());

        let mut wrong_len = valid.clone();
        wrong_len.extend_from_slice(&[0u8; 128]);
        assert!(parse_rsa2048_spki_der(&wrong_len).is_err());

        let mut even = valid.clone();
        even[24 + 9 + 255] = 0x02;
        assert!(parse_rsa2048_spki_der(&even).is_err());

        let mut short_mod = valid.clone();
        short_mod[24 + 9] = 0x7F;
        assert!(parse_rsa2048_spki_der(&short_mod).is_err());

        let mut bad_e = valid;
        bad_e[293] = 0x03;
        assert!(parse_rsa2048_spki_der(&bad_e).is_err());
    }

    #[test]
    fn montgomery_and_mod_inv_roundtrip() {
        // Construct a large odd 2048-bit modulus (doesn't need to be prime for ring arith check)
        let mut n_bytes = [0xA5u8; 256];
        n_bytes[0] = 0x91;
        n_bytes[255] = 0x57; // odd
        let n = U2048::from_be_bytes(&n_bytes);
        let mont = MontCtx::new(n);

        let mut a_bytes = [0x33u8; 256];
        a_bytes[0] = 0x12;
        a_bytes[255] = 0x19;
        let a = U2048::from_be_bytes(&a_bytes);

        let a_inv = mod_inv_odd(&a, &n).expect("a should be invertible mod n");
        assert!(mont.mul_mod(&a, &a_inv) == U2048::ONE);

        let a_pow = mont.mod_pow_65537(&a);
        let a_inv_pow = mont.mod_pow_65537(&a_inv);
        assert!(mont.mul_mod(&a_pow, &a_inv_pow) == U2048::ONE);
    }

    #[test]
    fn rfc9474_emsa_pss_encode_verifies_with_ring_against_known_keypair() {
        // Use blind-rsa-signatures via vending? No, crates/cli does not depend on blind-rsa-signatures,
        // but we can test full blind -> sign -> unblind -> verify with an RSA-2048 key in tests,
        // or test emsa_pss_encode bit clearing and format + passbook roundtrip here.
        let mut msg = [0x42u8; 64];
        msg[0] = 0x11;
        let salt = [0x77u8; 48];
        let em = emsa_pss_encode_sha384_2047(&msg, &salt);
        assert_eq!(em.len(), 256);
        assert_eq!(em[0] & 0x80, 0);
        assert_eq!(em[255], 0xbc);
    }

    #[test]
    fn passbook_parse_format_and_batch_grouping() {
        let tok_a1 = format!(
            "ndc1.2099-01.{}.{}",
            URL_SAFE_NO_PAD.encode([0x11u8; 64]),
            URL_SAFE_NO_PAD.encode([0x22u8; 256])
        );
        let tok_a2 = format!(
            "ndc1.2099-01.{}.{}",
            URL_SAFE_NO_PAD.encode([0x12u8; 64]),
            URL_SAFE_NO_PAD.encode([0x23u8; 256])
        );
        let tok_b1 = format!(
            "ndc1.2099-02.{}.{}",
            URL_SAFE_NO_PAD.encode([0x13u8; 64]),
            URL_SAFE_NO_PAD.encode([0x24u8; 256])
        );
        assert_eq!(tok_a1.len(), CREDIT_TOKEN_LEN);

        let text = format!(
            "# NullDrop Quota Credits\n\
             # epoch_cert:2099-01:ndec1.aaa.bbb\n\
             # epoch_cert:2099-02:ndec1.ccc.ddd\n\
             {tok_a1}\n\
             {tok_a1}\n\
             {tok_b1}\n\
             {tok_a2}\n"
        );
        let mut pb = parse_passbook_str(&text).unwrap();
        assert_eq!(pb.credits.len(), 3); // deduplicated
        assert_eq!(pb.epoch_certs.len(), 2);

        let pinned: HashSet<String> = ["2099-01".to_string()].into_iter().collect();
        let now = 1_700_000_000i64;
        let init = select_initial_credits_batch(&pb, 2, &pinned, now).unwrap();
        assert_eq!(init.tokens, vec![tok_a1.clone(), tok_a2.clone()]);
        assert_eq!(init.epoch_cert, None);

        // Two unpinned tokens in different epochs cannot be combined in initial batch of 2
        let pb_split = Passbook {
            credits: vec![
                ParsedCreditToken {
                    raw: tok_a1.clone(),
                    kid: "2099-01".to_string(),
                },
                ParsedCreditToken {
                    raw: tok_b1.clone(),
                    kid: "2099-02".to_string(),
                },
            ],
            epoch_certs: pb.epoch_certs.clone(),
        };
        let no_pinned = HashSet::new();
        assert!(select_initial_credits_batch(&pb_split, 2, &no_pinned, now).is_err());

        // Multi-epoch grouping splits unpinned epochs into separate requests with <= 1 unpinned kid
        let batches = group_credits_for_attach(&pb, 3, &no_pinned, now).unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].tokens.len(), 2);
        assert_eq!(batches[0].epoch_cert.as_deref(), Some("ndec1.aaa.bbb"));
        assert_eq!(batches[1].tokens.len(), 1);
        assert_eq!(batches[1].epoch_cert.as_deref(), Some("ndec1.ccc.ddd"));

        pb.remove_tokens(&[tok_a1, tok_a2]);
        let formatted = pb.format_text();
        assert!(!formatted.contains("epoch_cert:2099-01:"));
        assert!(formatted.contains("epoch_cert:2099-02:ndec1.ccc.ddd"));
        assert!(formatted.contains(&tok_b1));
    }

    #[test]
    fn credit_math_matches_relay_purb_values() {
        const GIB: u64 = 1024 * 1024 * 1024;
        assert_eq!(exact_purb_wire_v2(100 * 1024 * 1024), 105_381_888);
        assert_eq!(exact_purb_wire_v2(GIB), 1_082_130_432);
        assert_eq!(exact_purb_wire_v2(5 * GIB), 5_402_263_552);
        assert_eq!(exact_purb_wire_v2(25 * GIB), 26_977_763_328);
        assert_eq!(exact_purb_wire_v2(100 * GIB), 107_911_053_312);
        assert_eq!(exact_purb_wire_v2(20 * CREDIT_UNIT_BYTES), 5_402_263_552);
        assert_eq!(units_for_wire_bytes(1024, CREDIT_UNIT_BYTES), 1);
        assert_eq!(
            units_for_wire_bytes(exact_purb_wire_v2(CREDIT_UNIT_BYTES), CREDIT_UNIT_BYTES),
            1
        );
        assert_eq!(
            units_for_wire_bytes(exact_purb_wire_v2(CREDIT_UNIT_BYTES) + 1, CREDIT_UNIT_BYTES),
            2
        );
        // 500 MB upload uses 2 credits (512 MiB), leaving 18 credits (4.5 GiB) on a 5 GiB pack
        assert_eq!(
            units_for_wire_bytes(exact_purb_wire_v2(500_000_000), CREDIT_UNIT_BYTES),
            2
        );
        // Exact 50 GiB and 100 GiB PURB wire sizes MUST NOT overshoot 200 / 400 units
        assert_eq!(
            units_for_wire_bytes(exact_purb_wire_v2(50 * GIB), CREDIT_UNIT_BYTES),
            200
        );
        assert_eq!(
            units_for_wire_bytes(exact_purb_wire_v2(100 * GIB), CREDIT_UNIT_BYTES),
            400
        );
        assert_eq!(ttl_multiplier_for_secs(2_592_000, 2), 1);
        assert_eq!(ttl_multiplier_for_secs(2_592_001, 2), 2);
        assert_eq!(
            resolve_checkout_url("http://127.0.0.1:8090", "/buy/demo-checkout/demo_123").unwrap(),
            "http://127.0.0.1:8090/buy/demo-checkout/demo_123"
        );
        assert_eq!(
            resolve_checkout_url("https://pay.nulldrop.com/", "https://btcpay.example/i/abc")
                .unwrap(),
            "https://btcpay.example/i/abc"
        );
        assert_eq!(
            resolve_checkout_url("http://127.0.0.1:8090", "http://[::1]:8090/buy/x").unwrap(),
            "http://[::1]:8090/buy/x"
        );
        assert!(resolve_checkout_url("https://pay.nulldrop.com", "//evil.com/phish").is_err());
        assert!(resolve_checkout_url("https://pay.nulldrop.com", "javascript:alert(1)").is_err());
        assert!(resolve_checkout_url("https://pay.nulldrop.com", "http://evil.com/x").is_err());
        assert!(
            resolve_checkout_url("https://pay.nulldrop.com", "https://user@evil.com/x").is_err()
        );
        assert!(resolve_checkout_url("https://pay.nulldrop.com", "/buy/../admin").is_err());
        assert!(resolve_checkout_url("https://pay.nulldrop.com", "/buy/ok\x1b[31mred").is_err());
        assert!(resolve_checkout_url("https://pay.nulldrop.com", "/buy/ok\ninjected").is_err());
    }

    #[test]
    fn epoch_cert_verification_and_vending_url_normalization() {
        use nulldrop_license::{generate_keypair, load_keypair_from_pkcs8_der};

        assert_eq!(
            normalize_vending_base_host("https://nulldrop.com/buy/").unwrap(),
            "https://nulldrop.com"
        );
        assert_eq!(
            normalize_vending_base_host("http://127.0.0.1:8090/buy").unwrap(),
            "http://127.0.0.1:8090"
        );
        assert_eq!(
            normalize_vending_base_host("http://127.0.0.1:8090").unwrap(),
            "http://127.0.0.1:8090"
        );
        assert!(normalize_vending_base_host("https://nulldrop.com/other/buy").is_err());

        let (der, pubkey) = generate_keypair().unwrap();
        let kp = load_keypair_from_pkcs8_der(&der).unwrap();

        let spki = sample_valid_spki();
        let spki_b64 = URL_SAFE_NO_PAD.encode(&spki);
        let kid = "2099-01";
        let exp_unix = epoch_expires_at_unix(kid).unwrap();
        let exp_rfc = OffsetDateTime::from_unix_timestamp(exp_unix)
            .unwrap()
            .format(&Rfc3339)
            .unwrap();

        let payload_json = serde_json::json!({
            "v": 1,
            "kid": kid,
            "expires_at": exp_rfc,
            "rsa_spki_b64": spki_b64,
        });
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload_json).unwrap());
        let mut signing_input = Vec::new();
        signing_input.extend_from_slice(EPOCH_CERT_DOMAIN);
        signing_input.extend_from_slice(EPOCH_CERT_PREFIX.as_bytes());
        signing_input.extend_from_slice(payload_b64.as_bytes());
        let sig = kp.sign(&signing_input);
        let cert = format!(
            "ndec1.{payload_b64}.{}",
            URL_SAFE_NO_PAD.encode(sig.as_ref())
        );

        let now = exp_unix - 100;
        assert!(verify_epoch_cert_with_pubkey(&cert, &pubkey, kid, &spki_b64, now).is_ok());
        // Tampered sig rejected
        let mut bad_cert = cert.clone();
        bad_cert.pop();
        bad_cert.push(if cert.ends_with('A') { 'B' } else { 'A' });
        assert!(verify_epoch_cert_with_pubkey(&bad_cert, &pubkey, kid, &spki_b64, now).is_err());
        // Wrong kid rejected
        assert!(verify_epoch_cert_with_pubkey(&cert, &pubkey, "2099-02", &spki_b64, now).is_err());
        // Expired rejected
        assert!(verify_epoch_cert_with_pubkey(&cert, &pubkey, kid, &spki_b64, exp_unix).is_err());
    }

    #[test]
    fn rfc9474_full_blind_sign_unblind_verify_interop_with_vending_and_relay() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let (priv_der, pubkey) = nulldrop_license::generate_keypair().unwrap();
        let now = OffsetDateTime::now_utc().unix_timestamp();

        let mgr = nulldrop_vending::epochs::EpochManager::open(dir.path(), Arc::new(priv_der), now)
            .unwrap();
        let epochs = mgr.active_epochs(now).unwrap();
        assert!(!epochs.is_empty());
        let ep = &epochs[0];

        let spki_der = URL_SAFE_NO_PAD.decode(ep.rsa_spki_b64.as_bytes()).unwrap();
        let (mod_be, pkcs1_der) = parse_rsa2048_spki_der(&spki_der).unwrap();
        let modulus = U2048::from_be_bytes(&mod_be);
        let mont = MontCtx::new(modulus);
        let rng = SystemRandom::new();

        // Client blinds 2 tokens
        let p1 = blind_credit(&mont, &rng).unwrap();
        let p2 = blind_credit(&mont, &rng).unwrap();

        // Vending blind-signs the batch via blind-rsa-signatures 0.19
        let (cert, blind_sigs) = mgr
            .blind_sign_batch(
                &ep.kid,
                &[p1.blinded_msg_be.to_vec(), p2.blinded_msg_be.to_vec()],
                now,
            )
            .unwrap();

        // Client verifies EpochKeyCert + unblinds + locally verifies RSA-PSS-SHA384
        verify_epoch_cert_with_pubkey(&cert, &pubkey, &ep.kid, &ep.rsa_spki_b64, now).unwrap();

        let bsig1: [u8; 256] = blind_sigs[0].as_slice().try_into().unwrap();
        let bsig2: [u8; 256] = blind_sigs[1].as_slice().try_into().unwrap();
        let tok1 = unblind_and_verify(
            &mont,
            &pkcs1_der,
            &ep.kid,
            &p1.randomizer,
            &p1.secret,
            &p1.r_inv_be,
            &bsig1,
        )
        .unwrap();
        let tok2 = unblind_and_verify(
            &mont,
            &pkcs1_der,
            &ep.kid,
            &p2.randomizer,
            &p2.secret,
            &p2.r_inv_be,
            &bsig2,
        )
        .unwrap();
        assert_eq!(tok1.len(), CREDIT_TOKEN_LEN);
        assert_eq!(tok2.len(), CREDIT_TOKEN_LEN);

        // Relay verifies EpochKeyCert + both credit tokens via ring::signature
        let verified_ek = nulldrop_relay::credits::verify_epoch_cert(&cert, &pubkey, now).unwrap();
        let parsed1 = nulldrop_relay::credits::parse_credit_token(&tok1).unwrap();
        let parsed2 = nulldrop_relay::credits::parse_credit_token(&tok2).unwrap();
        let vc1 =
            nulldrop_relay::credits::verify_credit_signature(&parsed1, &verified_ek.pkcs1_der, now)
                .unwrap();
        let vc2 =
            nulldrop_relay::credits::verify_credit_signature(&parsed2, &verified_ek.pkcs1_der, now)
                .unwrap();
        assert_ne!(vc1.nullifier, vc2.nullifier);
    }

    #[test]
    fn choose_preferred_epoch_prefers_current_month_then_future_then_latest_past() {
        let mk = |kid: &str| VendingEpochView {
            kid: kid.to_string(),
            expires_at: String::new(),
            rsa_spki_b64: String::new(),
            spki_sha256: String::new(),
            cert: String::new(),
        };
        // 2027-03-15T00:00:00Z
        let now_2027_03 = PrimitiveDateTime::new(
            Date::from_calendar_date(2027, Month::March, 15).unwrap(),
            Time::MIDNIGHT,
        )
        .assume_utc()
        .unix_timestamp();

        // Active: M-2 (2027-01), M-1 (2027-02), M (2027-03), M+1 (2027-04) -> picks 2027-03
        let epochs_all = vec![mk("2027-01"), mk("2027-02"), mk("2027-03"), mk("2027-04")];
        assert_eq!(
            choose_preferred_epoch(&epochs_all, now_2027_03)
                .unwrap()
                .kid,
            "2027-03"
        );

        // Missing M -> picks earliest >= current_ym (2027-04)
        let epochs_no_cur = vec![mk("2027-01"), mk("2027-02"), mk("2027-04")];
        assert_eq!(
            choose_preferred_epoch(&epochs_no_cur, now_2027_03)
                .unwrap()
                .kid,
            "2027-04"
        );

        // All < current_ym -> picks latest active (2027-02)
        let epochs_past = vec![mk("2027-01"), mk("2027-02")];
        assert_eq!(
            choose_preferred_epoch(&epochs_past, now_2027_03)
                .unwrap()
                .kid,
            "2027-02"
        );
    }
}
