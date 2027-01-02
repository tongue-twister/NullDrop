//! Configuration for the isolated NullDrop payment & license vending daemon.

use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

pub const DEFAULT_VENDING_BIND: &str = "127.0.0.1:8090";
pub const DEFAULT_VENDING_DATA_DIR: &str = "./vending-data";
pub const DEFAULT_ORDER_TTL_SECS: u64 = 86_400; // 24 hours
pub const MIN_ORDER_TTL_SECS: u64 = 60;
pub const MAX_ORDER_TTL_SECS: u64 = 604_800; // 7 days

#[derive(Debug, Error)]
pub enum VendingConfigError {
    #[error("invalid environment variable {var}: {reason}")]
    InvalidEnv { var: &'static str, reason: String },
    #[error("invalid vending configuration: {0}")]
    Invalid(String),
    #[error(
        "demo payment provider refuses non-loopback bind address ({0}); bind to 127.0.0.1 or [::1]"
    )]
    DemoRequiresLoopback(String),
    #[error("failed to read file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    BtcPay,
    Demo,
}

impl ProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProviderKind::BtcPay => "btcpay",
            ProviderKind::Demo => "demo",
        }
    }

    pub fn parse(s: &str) -> Result<Self, VendingConfigError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "btcpay" => Ok(ProviderKind::BtcPay),
            "demo" => Ok(ProviderKind::Demo),
            other => Err(VendingConfigError::Invalid(format!(
                "unsupported provider '{other}' (expected 'btcpay' or 'demo')"
            ))),
        }
    }
}

fn default_tier_credits() -> u32 {
    1
}

/// Upper bound on credits per tier so a `/mint` JSON request (~345 B per 256-byte
/// base64url blinded message) always fits comfortably inside `MAX_MINT_BODY_BYTES` (640 KiB).
pub const MAX_TIER_CREDITS: u32 = 1_600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentTier {
    pub id: String,
    pub label: String,
    pub price_cents: u64,
    pub currency: String,
    #[serde(default = "default_tier_credits")]
    pub credits: u32,
    pub max_drop_bytes: u64,
    pub max_ttl_secs: u64,
    pub valid_days: u64,
}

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

pub fn default_tiers() -> Vec<PaymentTier> {
    const GIB: u64 = 1024 * 1024 * 1024;
    // Each blind credit = 256 MiB (0.25 GiB): 4 credits = 1 GiB.
    vec![
        PaymentTier {
            id: "plus".to_string(),
            label: "Plus".to_string(),
            price_cents: 100,
            currency: "EUR".to_string(),
            credits: 20, // 5 GiB
            max_drop_bytes: exact_purb_wire_v2(5 * GIB),
            max_ttl_secs: 7 * 86_400,
            valid_days: 30,
        },
        PaymentTier {
            id: "pro".to_string(),
            label: "Pro".to_string(),
            price_cents: 300,
            currency: "EUR".to_string(),
            credits: 100, // 25 GiB
            max_drop_bytes: exact_purb_wire_v2(25 * GIB),
            max_ttl_secs: 30 * 86_400,
            valid_days: 30,
        },
        PaymentTier {
            id: "vault".to_string(),
            label: "Vault".to_string(),
            price_cents: 1000,
            currency: "EUR".to_string(),
            credits: 400, // 100 GiB
            max_drop_bytes: exact_purb_wire_v2(50 * GIB),
            max_ttl_secs: 90 * 86_400,
            valid_days: 30,
        },
        PaymentTier {
            id: "enterprise".to_string(),
            label: "Enterprise".to_string(),
            price_cents: 3000,
            currency: "EUR".to_string(),
            credits: 1_200, // 300 GiB
            max_drop_bytes: exact_purb_wire_v2(100 * GIB),
            max_ttl_secs: 90 * 86_400,
            valid_days: 60,
        },
    ]
}

#[derive(Clone)]
pub struct VendingConfig {
    pub bind: String,
    pub data_dir: PathBuf,
    pub privkey_path: PathBuf,
    pub provider: ProviderKind,
    pub public_url: String,
    pub tiers: Vec<PaymentTier>,
    pub order_ttl_secs: u64,
    pub trust_proxy: bool,
    pub btcpay_url: Option<String>,
    pub btcpay_store_id: Option<String>,
    pub btcpay_api_key: Option<Zeroizing<String>>,
    pub btcpay_webhook_secret: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for VendingConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VendingConfig")
            .field("bind", &self.bind)
            .field("data_dir", &self.data_dir)
            .field("privkey_path", &self.privkey_path)
            .field("provider", &self.provider)
            .field("public_url", &self.public_url)
            .field("tiers_count", &self.tiers.len())
            .field("order_ttl_secs", &self.order_ttl_secs)
            .field("trust_proxy", &self.trust_proxy)
            .field("btcpay_url", &self.btcpay_url)
            .field("btcpay_store_id", &self.btcpay_store_id)
            .field(
                "btcpay_api_key",
                &self.btcpay_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "btcpay_webhook_secret",
                &self.btcpay_webhook_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Default for VendingConfig {
    fn default() -> Self {
        Self {
            bind: DEFAULT_VENDING_BIND.to_string(),
            data_dir: PathBuf::from(DEFAULT_VENDING_DATA_DIR),
            privkey_path: PathBuf::from(DEFAULT_VENDING_DATA_DIR).join("privkey.pem"),
            provider: ProviderKind::BtcPay,
            public_url: "http://127.0.0.1:8080".to_string(),
            tiers: default_tiers(),
            order_ttl_secs: DEFAULT_ORDER_TTL_SECS,
            trust_proxy: false,
            btcpay_url: None,
            btcpay_store_id: None,
            btcpay_api_key: None,
            btcpay_webhook_secret: None,
        }
    }
}

fn parse_authority_host(authority: &str) -> Option<&str> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let (host, rest) = after_open.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        if !rest.is_empty() {
            let port_str = rest.strip_prefix(':')?;
            let port: u16 = port_str.parse().ok()?;
            if port == 0 {
                return None;
            }
        }
        return Some(host);
    }
    if authority.contains('[') || authority.contains(']') {
        return None;
    }
    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        Some(host)
    } else {
        Some(authority)
    }
}

pub fn is_valid_http_or_https_origin(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.contains('#')
        || trimmed.contains('?')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        return parse_authority_host(authority).is_some();
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        let Some(host) = parse_authority_host(authority) else {
            return false;
        };
        return matches!(
            host.to_ascii_lowercase().as_str(),
            "127.0.0.1" | "localhost" | "::1"
        );
    }
    false
}

pub fn load_tiers_file(path: &PathBuf) -> Result<Vec<PaymentTier>, VendingConfigError> {
    let raw = fs::read_to_string(path).map_err(|source| VendingConfigError::Io {
        path: path.clone(),
        source,
    })?;
    serde_json::from_str::<Vec<PaymentTier>>(&raw)
        .map_err(|e| VendingConfigError::Invalid(format!("invalid tiers JSON: {e}")))
}

impl VendingConfig {
    pub fn from_env() -> Result<Self, VendingConfigError> {
        let cfg = Self::from_env_unvalidated()?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_env_unvalidated() -> Result<Self, VendingConfigError> {
        let mut cfg = Self::default();

        if let Ok(v) = env::var("NULLDROP_VENDING_BIND") {
            if !v.trim().is_empty() {
                cfg.bind = v.trim().to_string();
            }
        }
        if let Ok(v) = env::var("NULLDROP_VENDING_DATA_DIR") {
            if !v.trim().is_empty() {
                cfg.data_dir = PathBuf::from(v.trim());
                cfg.privkey_path = cfg.data_dir.join("privkey.pem");
            }
        }
        if let Ok(v) = env::var("NULLDROP_VENDING_PRIVKEY") {
            if !v.trim().is_empty() {
                cfg.privkey_path = PathBuf::from(v.trim());
            }
        }
        if let Ok(v) = env::var("NULLDROP_VENDING_PROVIDER") {
            if !v.trim().is_empty() {
                cfg.provider = ProviderKind::parse(&v)?;
            }
        }
        if let Ok(v) = env::var("NULLDROP_VENDING_PUBLIC_URL") {
            if !v.trim().is_empty() {
                cfg.public_url = v.trim().trim_end_matches('/').to_string();
            }
        }
        if let Ok(v) = env::var("NULLDROP_VENDING_TIERS_FILE") {
            if !v.trim().is_empty() {
                cfg.tiers = load_tiers_file(&PathBuf::from(v.trim()))?;
            }
        }
        if let Ok(v) = env::var("NULLDROP_VENDING_ORDER_TTL_SECS") {
            if !v.trim().is_empty() {
                cfg.order_ttl_secs =
                    v.trim()
                        .parse::<u64>()
                        .map_err(|_| VendingConfigError::InvalidEnv {
                            var: "NULLDROP_VENDING_ORDER_TTL_SECS",
                            reason: "expected positive integer".to_string(),
                        })?;
            }
        }
        if let Ok(v) = env::var("NULLDROP_VENDING_TRUST_PROXY") {
            if !v.trim().is_empty() {
                cfg.trust_proxy = match v.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" => true,
                    "false" | "0" => false,
                    _ => {
                        return Err(VendingConfigError::InvalidEnv {
                            var: "NULLDROP_VENDING_TRUST_PROXY",
                            reason: "expected true or false".to_string(),
                        })
                    }
                };
            }
        }
        if let Ok(v) = env::var("NULLDROP_BTCPAY_URL") {
            if !v.trim().is_empty() {
                cfg.btcpay_url = Some(v.trim().trim_end_matches('/').to_string());
            }
        }
        if let Ok(v) = env::var("NULLDROP_BTCPAY_STORE_ID") {
            if !v.trim().is_empty() {
                cfg.btcpay_store_id = Some(v.trim().to_string());
            }
        }
        if let Ok(v) = env::var("NULLDROP_BTCPAY_API_KEY") {
            if !v.trim().is_empty() {
                cfg.btcpay_api_key = Some(Zeroizing::new(v.trim().to_string()));
            }
        }
        if let Ok(v) = env::var("NULLDROP_BTCPAY_WEBHOOK_SECRET") {
            if !v.trim().is_empty() {
                cfg.btcpay_webhook_secret = Some(Zeroizing::new(v.trim().to_string()));
            }
        }

        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), VendingConfigError> {
        let addr: SocketAddr = self.bind.parse().map_err(|_| {
            VendingConfigError::Invalid(format!(
                "NULLDROP_VENDING_BIND must be a valid host:port SocketAddr, got '{}'",
                self.bind
            ))
        })?;

        if self.provider == ProviderKind::Demo && !addr.ip().is_loopback() {
            return Err(VendingConfigError::DemoRequiresLoopback(self.bind.clone()));
        }

        if !is_valid_http_or_https_origin(&self.public_url) {
            return Err(VendingConfigError::Invalid(
                "NULLDROP_VENDING_PUBLIC_URL must be an https:// URL (or loopback http://)"
                    .to_string(),
            ));
        }

        if self.order_ttl_secs < MIN_ORDER_TTL_SECS || self.order_ttl_secs > MAX_ORDER_TTL_SECS {
            return Err(VendingConfigError::Invalid(format!(
                "NULLDROP_VENDING_ORDER_TTL_SECS must be between {MIN_ORDER_TTL_SECS} and {MAX_ORDER_TTL_SECS}"
            )));
        }

        if self.tiers.is_empty() {
            return Err(VendingConfigError::Invalid(
                "at least one payment tier must be configured".to_string(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for tier in &self.tiers {
            if tier.id.is_empty()
                || tier.id.len() > 32
                || !tier
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            {
                return Err(VendingConfigError::Invalid(format!(
                    "invalid tier id '{}' (must match ^[a-z0-9_-]{{1,32}}$)",
                    tier.id
                )));
            }
            if !seen.insert(tier.id.clone()) {
                return Err(VendingConfigError::Invalid(format!(
                    "duplicate tier id '{}'",
                    tier.id
                )));
            }
            if tier.label.trim().is_empty()
                || tier.currency.trim().len() != 3
                || !tier.currency.bytes().all(|b| b.is_ascii_alphabetic())
                || tier.price_cents == 0
                || tier.credits == 0
                || tier.credits > MAX_TIER_CREDITS
                || tier.max_drop_bytes == 0
                || tier.max_ttl_secs == 0
                || tier.valid_days == 0
            {
                return Err(VendingConfigError::Invalid(format!(
                    "invalid parameters for tier '{}'",
                    tier.id
                )));
            }
        }

        if self.provider == ProviderKind::BtcPay {
            let url = self.btcpay_url.as_deref().unwrap_or("");
            if !is_valid_http_or_https_origin(url) {
                return Err(VendingConfigError::Invalid(
                    "btcpay provider requires valid NULLDROP_BTCPAY_URL (https:// or loopback http://)"
                        .to_string(),
                ));
            }
            if self
                .btcpay_store_id
                .as_deref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                return Err(VendingConfigError::Invalid(
                    "btcpay provider requires NULLDROP_BTCPAY_STORE_ID".to_string(),
                ));
            }
            if self
                .btcpay_api_key
                .as_deref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                return Err(VendingConfigError::Invalid(
                    "btcpay provider requires NULLDROP_BTCPAY_API_KEY".to_string(),
                ));
            }
            if self
                .btcpay_webhook_secret
                .as_deref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                return Err(VendingConfigError::Invalid(
                    "btcpay provider requires NULLDROP_BTCPAY_WEBHOOK_SECRET".to_string(),
                ));
            }
        }

        Ok(())
    }

    pub fn load_privkey_der(&self) -> Result<Zeroizing<Vec<u8>>, VendingConfigError> {
        let raw = Zeroizing::new(fs::read(&self.privkey_path).map_err(|source| {
            VendingConfigError::Io {
                path: self.privkey_path.clone(),
                source,
            }
        })?);
        let der = if let Ok(text) = std::str::from_utf8(&raw) {
            if text.contains("-----BEGIN ") {
                nulldrop_license::pem_to_der(text)
                    .map_err(|e| VendingConfigError::Invalid(format!("invalid privkey PEM: {e}")))?
            } else {
                raw
            }
        } else {
            raw
        };
        // Validate keypair upfront so startup fails fast on corrupted keys.
        nulldrop_license::load_keypair_from_pkcs8_der(&der)
            .map_err(|e| VendingConfigError::Invalid(format!("invalid Ed25519 privkey: {e}")))?;
        Ok(der)
    }

    pub fn find_tier(&self, id: &str) -> Option<&PaymentTier> {
        self.tiers.iter().find(|t| t.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_tiers_include_exact_v2_purb_wire_headroom() {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * 1024 * 1024;

        assert_eq!(exact_purb_wire_v2(100 * MIB), 105_381_888);
        assert_eq!(exact_purb_wire_v2(5 * GIB), 5_402_263_552);
        assert_eq!(exact_purb_wire_v2(25 * GIB), 26_977_763_328);
        assert_eq!(exact_purb_wire_v2(50 * GIB), 53_955_526_656);
        assert_eq!(exact_purb_wire_v2(100 * GIB), 107_911_053_312);

        let tiers = default_tiers();
        let expected = [
            ("plus", 5 * GIB, 5_402_263_552u64),
            ("pro", 25 * GIB, 26_977_763_328u64),
            ("vault", 50 * GIB, 53_955_526_656u64),
            ("enterprise", 100 * GIB, 107_911_053_312u64),
        ];
        for (id, plaintext_gib, wire_cap) in expected {
            let tier = tiers.iter().find(|t| t.id == id).expect("tier exists");
            assert_eq!(tier.max_drop_bytes, wire_cap);
            assert!(tier.max_drop_bytes >= exact_purb_wire_v2(plaintext_gib));
        }
    }
}
