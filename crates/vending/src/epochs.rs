//! Monthly RSA-2048 epoch key management and RFC 9474 blind-signing engine.
//!
//! Each calendar month `YYYY-MM` has a single RSA-2048 keypair (`e = 65537`)
//! persisted at `{data_dir}/epochs/YYYY-MM.pem` (`0600` on Unix) and valid for
//! exactly 90 days from `YYYY-MM-01T00:00:00Z`.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use blind_rsa_signatures::{DefaultRng, KeyPair, Randomized, SecretKey, Sha384, PSS};
use nulldrop_license::load_keypair_from_pkcs8_der;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};
use zeroize::Zeroizing;

pub const EPOCH_CERT_DOMAIN: &[u8] = b"nulldrop/v1/epoch-cert\0";
pub const EPOCH_CERT_PREFIX: &str = "ndec1.";
pub const EPOCH_VALIDITY_SECS: i64 = 90 * 86_400; // 90 days
pub const EPOCH_PREGEN_LEAD_SECS: i64 = 7 * 86_400; // 7 days before month rollover
pub const RSA_2048_MODULUS_BYTES: usize = 256;
pub const RSA_2048_SPKI_DER_BYTES: usize = 294;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum EpochError {
    #[error("invalid epoch kid '{0}'")]
    InvalidKid(String),
    #[error("unknown or expired epoch '{0}'")]
    UnknownEpoch(String),
    #[error("invalid blinded message: {0}")]
    InvalidBlindedMessage(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochKeyCertPayload {
    pub v: u32,
    pub kid: String,
    pub expires_at: String,
    pub rsa_spki_b64: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EpochPublicView {
    pub kid: String,
    pub expires_at: String,
    pub rsa_spki_b64: String,
    pub spki_sha256: String,
    pub cert: String,
}

struct LoadedEpoch {
    kid: String,
    expires_at_unix: i64,
    expires_at_rfc3339: String,
    rsa_spki_b64: String,
    spki_sha256: String,
    cert: String,
    modulus_be: [u8; RSA_2048_MODULUS_BYTES],
    sk: SecretKey<Sha384, PSS, Randomized>,
}

impl LoadedEpoch {
    fn public_view(&self) -> EpochPublicView {
        EpochPublicView {
            kid: self.kid.clone(),
            expires_at: self.expires_at_rfc3339.clone(),
            rsa_spki_b64: self.rsa_spki_b64.clone(),
            spki_sha256: self.spki_sha256.clone(),
            cert: self.cert.clone(),
        }
    }
}

#[derive(Clone)]
pub struct EpochManager {
    epochs_dir: PathBuf,
    privkey_der: Arc<Zeroizing<Vec<u8>>>,
    epochs: Arc<RwLock<BTreeMap<String, Arc<LoadedEpoch>>>>,
    keygen_lock: Arc<Mutex<()>>,
}

/// Validate `YYYY-MM` and return `(year, month)`.
pub fn parse_kid(kid: &str) -> Result<(i32, Month), EpochError> {
    let bytes = kid.as_bytes();
    if bytes.len() != 7 || bytes[4] != b'-' {
        return Err(EpochError::InvalidKid(kid.to_string()));
    }
    if !bytes[0..4].iter().all(|b| b.is_ascii_digit())
        || !bytes[5..7].iter().all(|b| b.is_ascii_digit())
    {
        return Err(EpochError::InvalidKid(kid.to_string()));
    }
    let year: i32 = kid[0..4]
        .parse()
        .map_err(|_| EpochError::InvalidKid(kid.to_string()))?;
    let month_num: u8 = kid[5..7]
        .parse()
        .map_err(|_| EpochError::InvalidKid(kid.to_string()))?;
    if !(2020..=2100).contains(&year) {
        return Err(EpochError::InvalidKid(kid.to_string()));
    }
    let month = Month::try_from(month_num).map_err(|_| EpochError::InvalidKid(kid.to_string()))?;
    Ok((year, month))
}

pub fn format_kid(year: i32, month: Month) -> String {
    format!("{year:04}-{:02}", u8::from(month))
}

pub fn start_of_month_unix(year: i32, month: Month) -> Result<i64, EpochError> {
    let date = Date::from_calendar_date(year, month, 1)
        .map_err(|e| EpochError::Crypto(format!("invalid calendar date: {e}")))?;
    Ok(PrimitiveDateTime::new(date, Time::MIDNIGHT)
        .assume_utc()
        .unix_timestamp())
}

pub fn epoch_expires_at_unix(kid: &str) -> Result<i64, EpochError> {
    let (year, month) = parse_kid(kid)?;
    Ok(start_of_month_unix(year, month)?.saturating_add(EPOCH_VALIDITY_SECS))
}

pub fn next_year_month(year: i32, month: Month) -> (i32, Month) {
    if month == Month::December {
        (year + 1, Month::January)
    } else {
        (year, month.next())
    }
}

fn sign_epoch_cert(
    privkey_der: &[u8],
    kid: &str,
    expires_at_rfc3339: &str,
    rsa_spki_b64: &str,
) -> Result<String, EpochError> {
    let ed_kp = load_keypair_from_pkcs8_der(privkey_der)
        .map_err(|e| EpochError::Crypto(format!("failed to load Ed25519 privkey: {e}")))?;
    let payload = EpochKeyCertPayload {
        v: 1,
        kid: kid.to_string(),
        expires_at: expires_at_rfc3339.to_string(),
        rsa_spki_b64: rsa_spki_b64.to_string(),
    };
    let payload_json = serde_json::to_vec(&payload)
        .map_err(|e| EpochError::Crypto(format!("failed to serialize EpochKeyCert: {e}")))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);

    let mut signing_input =
        Vec::with_capacity(EPOCH_CERT_DOMAIN.len() + EPOCH_CERT_PREFIX.len() + payload_b64.len());
    signing_input.extend_from_slice(EPOCH_CERT_DOMAIN);
    signing_input.extend_from_slice(EPOCH_CERT_PREFIX.as_bytes());
    signing_input.extend_from_slice(payload_b64.as_bytes());

    let sig = ed_kp.sign(&signing_input);
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    Ok(format!("{EPOCH_CERT_PREFIX}{payload_b64}.{sig_b64}"))
}

fn build_loaded_epoch(
    kid: &str,
    sk: SecretKey<Sha384, PSS, Randomized>,
    privkey_der: &[u8],
) -> Result<LoadedEpoch, EpochError> {
    let pk = sk
        .public_key()
        .map_err(|e| EpochError::Crypto(format!("failed to derive RSA public key: {e}")))?;
    let spki_der = pk
        .to_der()
        .map_err(|e| EpochError::Crypto(format!("failed to encode RSA SPKI DER: {e}")))?;
    if spki_der.len() != RSA_2048_SPKI_DER_BYTES {
        return Err(EpochError::Crypto(format!(
            "unexpected RSA-2048 SPKI DER length: {} (expected {RSA_2048_SPKI_DER_BYTES})",
            spki_der.len()
        )));
    }
    let n_bytes = sk.components().n();
    if n_bytes.len() != RSA_2048_MODULUS_BYTES || (n_bytes[0] & 0x80) == 0 {
        return Err(EpochError::Crypto(
            "RSA key modulus is not exact 2048-bit".to_string(),
        ));
    }
    let mut modulus_be = [0u8; RSA_2048_MODULUS_BYTES];
    modulus_be.copy_from_slice(&n_bytes);

    let expires_at_unix = epoch_expires_at_unix(kid)?;
    let expires_at_rfc3339 = OffsetDateTime::from_unix_timestamp(expires_at_unix)
        .map_err(|e| EpochError::Crypto(format!("invalid epoch expiry timestamp: {e}")))?
        .format(&Rfc3339)
        .map_err(|e| EpochError::Crypto(format!("RFC3339 format error: {e}")))?;

    let rsa_spki_b64 = URL_SAFE_NO_PAD.encode(&spki_der);
    let spki_sha256 = hex::encode(Sha256::digest(&spki_der));
    let cert = sign_epoch_cert(privkey_der, kid, &expires_at_rfc3339, &rsa_spki_b64)?;

    Ok(LoadedEpoch {
        kid: kid.to_string(),
        expires_at_unix,
        expires_at_rfc3339,
        rsa_spki_b64,
        spki_sha256,
        cert,
        modulus_be,
        sk,
    })
}

fn write_owner_only(path: &Path, data: &[u8]) -> Result<(), EpochError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("epoch.pem");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!("{file_name}.tmp.{}.{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(EpochError::Io(e));
        }
    }
    if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(EpochError::Io(e));
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(EpochError::Io(e));
    }
    Ok(())
}

impl EpochManager {
    /// Open `{data_dir}/epochs/`, load any existing valid `YYYY-MM.pem` files,
    /// and ensure the current month (plus next month if within 7 days of rollover)
    /// exists on disk and in memory.
    pub fn open(
        data_dir: &Path,
        privkey_der: Arc<Zeroizing<Vec<u8>>>,
        now_unix: i64,
    ) -> Result<Self, EpochError> {
        let epochs_dir = data_dir.join("epochs");
        fs::create_dir_all(&epochs_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&epochs_dir, fs::Permissions::from_mode(0o700))?;
        }

        let mut map = BTreeMap::new();
        for entry in fs::read_dir(&epochs_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(kid) = file_name.strip_suffix(".pem") else {
                continue;
            };
            if parse_kid(kid).is_err() {
                continue;
            }
            let pem = Zeroizing::new(fs::read_to_string(&path)?);
            let sk = SecretKey::<Sha384, PSS, Randomized>::from_pem(&pem)
                .map_err(|e| EpochError::Crypto(format!("failed to parse {file_name}: {e}")))?;
            let loaded = build_loaded_epoch(kid, sk, privkey_der.as_slice())?;
            map.insert(kid.to_string(), Arc::new(loaded));
        }

        let mgr = Self {
            epochs_dir,
            privkey_der,
            epochs: Arc::new(RwLock::new(map)),
            keygen_lock: Arc::new(Mutex::new(())),
        };
        mgr.ensure_epochs_for_time(now_unix)?;
        Ok(mgr)
    }

    /// Ensure current month's epoch exists, and if within 7 days of month rollover,
    /// pre-generate next month's epoch as well.
    pub fn ensure_epochs_for_time(&self, now_unix: i64) -> Result<(), EpochError> {
        let dt = OffsetDateTime::from_unix_timestamp(now_unix)
            .map_err(|e| EpochError::Crypto(format!("invalid unix timestamp: {e}")))?;
        let cur_year = dt.year();
        let cur_month = dt.month();
        let cur_kid = format_kid(cur_year, cur_month);
        self.ensure_epoch(&cur_kid)?;

        let (next_year, next_month) = next_year_month(cur_year, cur_month);
        let next_start = start_of_month_unix(next_year, next_month)?;
        if now_unix >= next_start.saturating_sub(EPOCH_PREGEN_LEAD_SECS) {
            let next_kid = format_kid(next_year, next_month);
            self.ensure_epoch(&next_kid)?;
        }
        Ok(())
    }

    fn ensure_epoch(&self, kid: &str) -> Result<Arc<LoadedEpoch>, EpochError> {
        {
            let guard = self.epochs.read().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.get(kid) {
                return Ok(Arc::clone(existing));
            }
        }

        // Serialize epoch key generation/loading so concurrent requests at month
        // rollover cannot generate two keys and overwrite `{kid}.pem` on disk.
        let _keygen_guard = self.keygen_lock.lock().unwrap_or_else(|e| e.into_inner());
        {
            let guard = self.epochs.read().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.get(kid) {
                return Ok(Arc::clone(existing));
            }
        }

        let pem_path = self.epochs_dir.join(format!("{kid}.pem"));
        let sk = if pem_path.exists() {
            let pem = Zeroizing::new(fs::read_to_string(&pem_path)?);
            SecretKey::<Sha384, PSS, Randomized>::from_pem(&pem)
                .map_err(|e| EpochError::Crypto(format!("failed to parse epoch {kid}: {e}")))?
        } else {
            let kp = KeyPair::<Sha384, PSS, Randomized>::generate(&mut DefaultRng, 2048)
                .map_err(|e| EpochError::Crypto(format!("RSA-2048 keygen failed: {e}")))?;
            let pem = Zeroizing::new(
                kp.sk
                    .to_pem()
                    .map_err(|e| EpochError::Crypto(format!("RSA PEM encode failed: {e}")))?,
            );
            write_owner_only(&pem_path, pem.as_bytes())?;
            tracing::info!(kid = %kid, "generated monthly RSA-2048 epoch key");
            kp.sk
        };

        let loaded = Arc::new(build_loaded_epoch(kid, sk, self.privkey_der.as_slice())?);
        let mut guard = self.epochs.write().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .entry(kid.to_string())
            .or_insert_with(|| Arc::clone(&loaded));
        Ok(Arc::clone(entry))
    }

    /// Return all active (non-expired) epochs, ensuring current (and pre-generated next)
    /// epoch exist first.
    pub fn active_epochs(&self, now_unix: i64) -> Result<Vec<EpochPublicView>, EpochError> {
        self.ensure_epochs_for_time(now_unix)?;
        let guard = self.epochs.read().unwrap_or_else(|e| e.into_inner());
        let views = guard
            .values()
            .filter(|e| e.expires_at_unix > now_unix)
            .map(|e| e.public_view())
            .collect();
        Ok(views)
    }

    /// Get an active (non-expired) epoch by `kid`.
    fn get_active_epoch(&self, kid: &str, now_unix: i64) -> Result<Arc<LoadedEpoch>, EpochError> {
        parse_kid(kid)?;
        self.ensure_epochs_for_time(now_unix)?;
        let guard = self.epochs.read().unwrap_or_else(|e| e.into_inner());
        let Some(epoch) = guard.get(kid) else {
            return Err(EpochError::UnknownEpoch(kid.to_string()));
        };
        if epoch.expires_at_unix <= now_unix {
            return Err(EpochError::UnknownEpoch(kid.to_string()));
        }
        Ok(Arc::clone(epoch))
    }

    /// Return the signed `EpochKeyCert` string for an active epoch.
    pub fn get_epoch_cert(&self, kid: &str, now_unix: i64) -> Result<String, EpochError> {
        Ok(self.get_active_epoch(kid, now_unix)?.cert.clone())
    }

    /// Validate a batch of blinded messages BEFORE signing (rejects wrong length,
    /// all-zero, value `1`, `>= n`, and in-batch duplicates).
    pub fn validate_blinded_batch(
        &self,
        kid: &str,
        blinded_messages: &[Vec<u8>],
        now_unix: i64,
    ) -> Result<(), EpochError> {
        let epoch = self.get_active_epoch(kid, now_unix)?;
        validate_messages_against_modulus(blinded_messages, &epoch.modulus_be)
    }

    /// Validate and blind-sign a batch of 256-byte blinded messages using
    /// `KeyPair<Sha384, PSS, Randomized>` (`sLen = 48`).
    pub fn blind_sign_batch(
        &self,
        kid: &str,
        blinded_messages: &[Vec<u8>],
        now_unix: i64,
    ) -> Result<(String, Vec<Vec<u8>>), EpochError> {
        let epoch = self.get_active_epoch(kid, now_unix)?;
        validate_messages_against_modulus(blinded_messages, &epoch.modulus_be)?;

        let mut sigs = Vec::with_capacity(blinded_messages.len());
        for msg in blinded_messages {
            let blind_sig = epoch
                .sk
                .blind_sign(msg)
                .map_err(|e| EpochError::Crypto(format!("blind_sign failed: {e}")))?;
            sigs.push(blind_sig.0);
        }
        Ok((epoch.cert.clone(), sigs))
    }
}

/// Strictly validate blinded messages against the RSA-2048 modulus `n`:
/// - exact 256 bytes
/// - not all-zero (`0`)
/// - not value `1`
/// - strictly `< n`
/// - no duplicates within the batch
pub fn validate_messages_against_modulus(
    blinded_messages: &[Vec<u8>],
    modulus_be: &[u8; RSA_2048_MODULUS_BYTES],
) -> Result<(), EpochError> {
    if blinded_messages.is_empty() {
        return Err(EpochError::InvalidBlindedMessage(
            "blinded_messages must not be empty".to_string(),
        ));
    }
    let mut seen: HashSet<&[u8]> = HashSet::with_capacity(blinded_messages.len());
    for msg in blinded_messages {
        if msg.len() != RSA_2048_MODULUS_BYTES {
            return Err(EpochError::InvalidBlindedMessage(format!(
                "blinded message must be {RSA_2048_MODULUS_BYTES} bytes"
            )));
        }
        if msg.iter().all(|&b| b == 0) {
            return Err(EpochError::InvalidBlindedMessage(
                "blinded message must not be zero".to_string(),
            ));
        }
        if msg[..RSA_2048_MODULUS_BYTES - 1].iter().all(|&b| b == 0)
            && msg[RSA_2048_MODULUS_BYTES - 1] == 1
        {
            return Err(EpochError::InvalidBlindedMessage(
                "blinded message must not be 1".to_string(),
            ));
        }
        // Both are 256-byte big-endian unsigned integers, so slice comparison is exact.
        if msg.as_slice() >= modulus_be.as_slice() {
            return Err(EpochError::InvalidBlindedMessage(
                "blinded message must be < modulus".to_string(),
            ));
        }
        if !seen.insert(msg.as_slice()) {
            return Err(EpochError::InvalidBlindedMessage(
                "duplicate blinded message in batch".to_string(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_zero_one_ge_n_and_duplicates() {
        let mut n = [0xFFu8; RSA_2048_MODULUS_BYTES];
        n[255] = 0xFD; // odd

        let zero = vec![0u8; 256];
        assert!(validate_messages_against_modulus(&[zero], &n).is_err());

        let mut one = vec![0u8; 256];
        one[255] = 1;
        assert!(validate_messages_against_modulus(&[one], &n).is_err());

        let eq_n = n.to_vec();
        assert!(validate_messages_against_modulus(&[eq_n], &n).is_err());

        let mut gt_n = n.to_vec();
        gt_n[255] = 0xFE;
        assert!(validate_messages_against_modulus(&[gt_n], &n).is_err());

        let mut valid = vec![0u8; 256];
        valid[255] = 2;
        assert!(validate_messages_against_modulus(&[valid.clone()], &n).is_ok());
        assert!(validate_messages_against_modulus(&[valid.clone(), valid], &n).is_err());
    }

    #[test]
    fn kid_parsing_and_rollover_math() {
        assert_eq!(parse_kid("2027-01").unwrap(), (2027, Month::January));
        assert!(parse_kid("2027-00").is_err());
        assert!(parse_kid("2027-13").is_err());
        assert!(parse_kid("2027-1").is_err());
        assert_eq!(
            next_year_month(2027, Month::December),
            (2028, Month::January)
        );
        let start = start_of_month_unix(2027, Month::January).unwrap();
        assert_eq!(
            epoch_expires_at_unix("2027-01").unwrap(),
            start + 90 * 86_400
        );
    }
}
