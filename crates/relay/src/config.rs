//! Relay configuration loaded from environment variables (docs/API.md §4.1).

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

pub const MAX_GRACE_SECS: u64 = 300;
pub const MAX_CLAIM_SECS_HARD_CAP: u64 = 604_800; // 7 days
pub const DEFAULT_MAX_CLAIM_SECS: u64 = 86_400; // 24 hours
pub const DEFAULT_UPLOAD_IDLE_SECS: u64 = 14_400; // 4 hours
pub const DEFAULT_UNCLAIMED_TTL_SECS: u64 = 172_800; // 48 hours
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 10_737_418_240; // 10 GiB
pub const DEFAULT_MAX_BATCH_CHUNKS: u32 = 64;
pub const MAX_BATCH_CHUNKS_HARD_CAP: u32 = 256;
pub const MAX_CHUNK_BYTES: usize = 65_592;
pub const DEFAULT_POW_TTL_SECS: u64 = 120;
pub const DEFAULT_LICENSED_MAX_TTL_SECS: u64 = 7_776_000; // 90 days
pub const MAX_LICENSED_MAX_TTL_SECS: u64 = 31_536_000; // 365 days
pub const DEFAULT_LICENSED_MAX_DROP_BYTES: u64 = 107_911_053_312; // exact v2 PURB wire for 100 GiB

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("NULLDROP_GRACE_SECS ({0}) exceeds maximum allowed 300 seconds")]
    GraceTooLarge(u64),
    #[error("invalid environment variable {var}: {reason}")]
    InvalidEnv { var: &'static str, reason: String },
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub bind: String,
    pub data_dir: PathBuf,
    pub grace_secs: u64,
    pub max_claim_secs: u64,
    pub upload_idle_secs: u64,
    pub unclaimed_ttl_secs: u64,
    pub max_drop_bytes: u64,
    pub max_total_bytes: u64,
    pub max_batch_chunks: u32,
    pub pow_difficulty: u8,
    pub pow_adaptive_threshold: u64,
    pub pow_max_difficulty: u8,
    pub pow_ttl_secs: u64,
    pub sweep_interval_secs: u64,
    pub trust_proxy: bool,
    pub disable_ip_rate_limit: bool,
    pub web_dir: Option<PathBuf>,
    pub cors_origins: Vec<String>,
    pub license_pubkey: Option<[u8; 32]>,
    pub require_license: bool,
    pub licensed_max_ttl_secs: u64,
    pub licensed_max_drop_bytes: u64,
    pub payment_url: Option<String>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8080".to_string(),
            data_dir: PathBuf::from("./data"),
            grace_secs: 300,
            max_claim_secs: DEFAULT_MAX_CLAIM_SECS,
            upload_idle_secs: DEFAULT_UPLOAD_IDLE_SECS,
            unclaimed_ttl_secs: DEFAULT_UNCLAIMED_TTL_SECS,
            max_drop_bytes: 104_857_600,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_batch_chunks: DEFAULT_MAX_BATCH_CHUNKS,
            pow_difficulty: 16,
            pow_adaptive_threshold: 30,
            pow_max_difficulty: 24,
            pow_ttl_secs: DEFAULT_POW_TTL_SECS,
            sweep_interval_secs: 10,
            trust_proxy: false,
            disable_ip_rate_limit: false,
            web_dir: None,
            cors_origins: Vec::new(),
            license_pubkey: None,
            require_license: false,
            licensed_max_ttl_secs: DEFAULT_LICENSED_MAX_TTL_SECS,
            licensed_max_drop_bytes: DEFAULT_LICENSED_MAX_DROP_BYTES,
            payment_url: None,
        }
    }
}

impl RelayConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let mut cfg = Self::default();

        if let Ok(v) = env::var("NULLDROP_BIND") {
            if !v.is_empty() {
                cfg.bind = v;
            }
        }
        if let Ok(v) = env::var("NULLDROP_DATA_DIR") {
            if !v.is_empty() {
                cfg.data_dir = PathBuf::from(v);
            }
        }
        if let Some(v) = parse_env_u64("NULLDROP_GRACE_SECS")? {
            cfg.grace_secs = v;
        }
        if let Some(v) = parse_env_u64("NULLDROP_MAX_CLAIM_SECS")? {
            cfg.max_claim_secs = v;
        }
        if let Some(v) = parse_env_u64("NULLDROP_UPLOAD_IDLE_SECS")? {
            cfg.upload_idle_secs = v;
        }
        if let Some(v) = parse_env_u64("NULLDROP_UNCLAIMED_TTL_SECS")? {
            cfg.unclaimed_ttl_secs = v;
        }
        if let Some(v) = parse_env_u64("NULLDROP_MAX_DROP_BYTES")? {
            cfg.max_drop_bytes = v;
        }
        if let Some(v) = parse_env_u64("NULLDROP_MAX_TOTAL_BYTES")? {
            cfg.max_total_bytes = v;
        }
        if let Some(v) = parse_env_u32("NULLDROP_MAX_BATCH_CHUNKS")? {
            cfg.max_batch_chunks = v;
        }
        if let Some(v) = parse_env_u8("NULLDROP_POW_DIFFICULTY")? {
            cfg.pow_difficulty = v;
        }
        if let Some(v) = parse_env_u64("NULLDROP_POW_ADAPTIVE_THRESHOLD")? {
            cfg.pow_adaptive_threshold = v;
        }
        if let Some(v) = parse_env_u8("NULLDROP_POW_MAX_DIFFICULTY")? {
            cfg.pow_max_difficulty = v;
        }
        if let Some(v) = parse_env_u64("NULLDROP_POW_TTL_SECS")? {
            cfg.pow_ttl_secs = v;
        }
        if let Some(v) = parse_env_u64("NULLDROP_SWEEP_INTERVAL_SECS")? {
            cfg.sweep_interval_secs = v;
        }
        if let Some(v) = parse_env_bool("NULLDROP_TRUST_PROXY")? {
            cfg.trust_proxy = v;
        }
        if let Some(v) = parse_env_bool("NULLDROP_DISABLE_IP_RATE_LIMIT")? {
            cfg.disable_ip_rate_limit = v;
        }
        if let Ok(v) = env::var("NULLDROP_WEB_DIR") {
            if !v.is_empty() {
                cfg.web_dir = Some(PathBuf::from(v));
            }
        }
        if let Ok(v) = env::var("NULLDROP_CORS_ORIGIN") {
            cfg.cors_origins = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Ok(v) = env::var("NULLDROP_LICENSE_PUBKEY") {
            if !v.trim().is_empty() {
                cfg.license_pubkey =
                    Some(
                        parse_license_pubkey_arg(&v).map_err(|e| ConfigError::InvalidEnv {
                            var: "NULLDROP_LICENSE_PUBKEY",
                            reason: e.to_string(),
                        })?,
                    );
            }
        }
        if let Some(v) = parse_env_bool("NULLDROP_REQUIRE_LICENSE")? {
            cfg.require_license = v;
        }
        if let Some(v) = parse_env_u64("NULLDROP_LICENSED_MAX_TTL_SECS")? {
            cfg.licensed_max_ttl_secs = v;
        }
        if let Some(v) = parse_env_u64("NULLDROP_LICENSED_MAX_DROP_BYTES")? {
            cfg.licensed_max_drop_bytes = v;
        }
        if let Ok(v) = env::var("NULLDROP_PAYMENT_URL") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                cfg.payment_url = Some(trimmed.trim_end_matches('/').to_string());
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.grace_secs == 0 {
            return Err(ConfigError::Invalid(
                "NULLDROP_GRACE_SECS must be >= 1".to_string(),
            ));
        }
        if self.grace_secs > MAX_GRACE_SECS {
            return Err(ConfigError::GraceTooLarge(self.grace_secs));
        }
        if self.max_claim_secs == 0 || self.max_claim_secs > MAX_CLAIM_SECS_HARD_CAP {
            return Err(ConfigError::Invalid(format!(
                "NULLDROP_MAX_CLAIM_SECS must be between 1 and {MAX_CLAIM_SECS_HARD_CAP}"
            )));
        }
        if self.upload_idle_secs == 0 {
            return Err(ConfigError::Invalid(
                "NULLDROP_UPLOAD_IDLE_SECS must be >= 1".to_string(),
            ));
        }
        if self.unclaimed_ttl_secs == 0 {
            return Err(ConfigError::Invalid(
                "NULLDROP_UNCLAIMED_TTL_SECS must be >= 1".to_string(),
            ));
        }
        if self.max_drop_bytes == 0 {
            return Err(ConfigError::Invalid(
                "NULLDROP_MAX_DROP_BYTES must be >= 1".to_string(),
            ));
        }
        if self.max_batch_chunks == 0 || self.max_batch_chunks > MAX_BATCH_CHUNKS_HARD_CAP {
            return Err(ConfigError::Invalid(format!(
                "NULLDROP_MAX_BATCH_CHUNKS must be between 1 and {MAX_BATCH_CHUNKS_HARD_CAP}"
            )));
        }
        if self.pow_adaptive_threshold == 0 {
            return Err(ConfigError::Invalid(
                "NULLDROP_POW_ADAPTIVE_THRESHOLD must be >= 1".to_string(),
            ));
        }
        if self.pow_max_difficulty < self.pow_difficulty {
            return Err(ConfigError::Invalid(
                "NULLDROP_POW_MAX_DIFFICULTY must be >= NULLDROP_POW_DIFFICULTY".to_string(),
            ));
        }
        if self.sweep_interval_secs == 0 {
            return Err(ConfigError::Invalid(
                "NULLDROP_SWEEP_INTERVAL_SECS must be >= 1".to_string(),
            ));
        }
        if self.pow_ttl_secs == 0 {
            return Err(ConfigError::Invalid(
                "NULLDROP_POW_TTL_SECS must be >= 1".to_string(),
            ));
        }
        for origin in &self.cors_origins {
            if origin == "*" {
                return Err(ConfigError::Invalid(
                    "NULLDROP_CORS_ORIGIN must not contain wildcard '*'".to_string(),
                ));
            }
        }
        if let Some(ref dir) = self.web_dir {
            if !dir.is_dir() {
                return Err(ConfigError::Invalid(format!(
                    "NULLDROP_WEB_DIR does not exist or is not a directory: {}",
                    dir.display()
                )));
            }
        }
        if self.require_license && self.license_pubkey.is_none() {
            return Err(ConfigError::Invalid(
                "NULLDROP_REQUIRE_LICENSE=true requires NULLDROP_LICENSE_PUBKEY".to_string(),
            ));
        }
        if self.license_pubkey == Some([0u8; 32]) {
            return Err(ConfigError::Invalid(
                "NULLDROP_LICENSE_PUBKEY must not be all-zero".to_string(),
            ));
        }
        if self.licensed_max_ttl_secs == 0 || self.licensed_max_ttl_secs > MAX_LICENSED_MAX_TTL_SECS
        {
            return Err(ConfigError::Invalid(format!(
                "NULLDROP_LICENSED_MAX_TTL_SECS must be between 1 and {MAX_LICENSED_MAX_TTL_SECS}"
            )));
        }
        if self.licensed_max_drop_bytes == 0 {
            return Err(ConfigError::Invalid(
                "NULLDROP_LICENSED_MAX_DROP_BYTES must be >= 1".to_string(),
            ));
        }
        if let Ok(token) = env::var("NULLDROP_ADMIN_TOKEN") {
            if !token.is_empty() {
                if token.len() < 32 {
                    return Err(ConfigError::Invalid(
                        "NULLDROP_ADMIN_TOKEN must be at least 32 characters (use `openssl rand -hex 32` to generate)"
                            .to_string(),
                    ));
                }
                if token.len() < 64 {
                    eprintln!(
                        "warning: NULLDROP_ADMIN_TOKEN is 32-63 chars. Recommended: 64 hex chars (32 bytes)."
                    );
                    tracing::warn!(event = "admin_token_short_warning");
                }
            }
        }
        if let Some(ref url) = self.payment_url {
            validate_payment_url(url)?;
        }
        Ok(())
    }
}

fn parse_payment_authority_host(authority: &str) -> Option<&str> {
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

/// Strictly validate `NULLDROP_PAYMENT_URL`: allows only a clean relative path
/// starting with `/` (not `//`, no `?`/`#`/`..`/whitespace/control chars), a
/// valid `https://` URL, or a loopback `http://` URL (dev/testing).
pub fn validate_payment_url(raw: &str) -> Result<(), ConfigError> {
    if raw.is_empty()
        || raw.contains('#')
        || raw.contains('?')
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ConfigError::Invalid(
            "NULLDROP_PAYMENT_URL contains forbidden characters".to_string(),
        ));
    }
    if raw.starts_with('/') {
        if raw.starts_with("//") || raw.len() < 2 || raw.contains("..") {
            return Err(ConfigError::Invalid(
                "NULLDROP_PAYMENT_URL relative path must start with single '/' (e.g. '/buy')"
                    .to_string(),
            ));
        }
        return Ok(());
    }
    if let Some(rest) = raw.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if parse_payment_authority_host(authority).is_none() {
            return Err(ConfigError::Invalid(
                "NULLDROP_PAYMENT_URL https:// URL must have a valid host".to_string(),
            ));
        }
        return Ok(());
    }
    if let Some(rest) = raw.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        let Some(host) = parse_payment_authority_host(authority) else {
            return Err(ConfigError::Invalid(
                "NULLDROP_PAYMENT_URL http:// URL must have a valid loopback host".to_string(),
            ));
        };
        if matches!(
            host.to_ascii_lowercase().as_str(),
            "127.0.0.1" | "localhost" | "::1"
        ) {
            return Ok(());
        }
        return Err(ConfigError::Invalid(
            "NULLDROP_PAYMENT_URL http:// is allowed only for loopback hosts".to_string(),
        ));
    }
    Err(ConfigError::Invalid(
        "NULLDROP_PAYMENT_URL must be a relative path ('/buy'), https:// URL, or loopback http:// URL"
            .to_string(),
    ))
}

/// Persistent operator license settings stored in `{data_dir}/relay.json`.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct RelayFileConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_pubkey: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_license: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub licensed_max_ttl_secs: Option<u64>,
}

/// Hot-reloadable runtime license configuration held in `AppState`.
#[derive(Debug, Clone)]
pub struct LicenseRuntimeConfig {
    pub license_pubkey: Option<[u8; 32]>,
    pub require_license: bool,
    pub licensed_max_ttl_secs: u64,
}

impl LicenseRuntimeConfig {
    pub fn from_relay_config(cfg: &RelayConfig) -> Self {
        Self {
            license_pubkey: cfg.license_pubkey,
            require_license: cfg.require_license,
            licensed_max_ttl_secs: cfg.licensed_max_ttl_secs,
        }
    }
}

/// CLI flag overrides applied on top of env vars and `{data_dir}/relay.json`.
#[derive(Debug, Default, Clone)]
pub struct RelayFlagOverrides {
    pub bind: Option<String>,
    pub max_drop_bytes: Option<u64>,
    pub max_total_bytes: Option<u64>,
    pub max_claim_secs: Option<u64>,
    pub unclaimed_ttl_secs: Option<u64>,
    pub max_batch_chunks: Option<u32>,
    pub license_pubkey: Option<String>,
    pub require_license: bool,
    pub licensed_max_ttl_secs: Option<u64>,
    pub payment_url: Option<String>,
}

pub fn relay_config_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("relay.json")
}

pub fn load_relay_file(data_dir: &Path) -> Result<RelayFileConfig, ConfigError> {
    let path = relay_config_file_path(data_dir);
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(RelayFileConfig::default()),
        Err(e) => {
            return Err(ConfigError::Invalid(format!(
                "failed to read {}: {e}",
                path.display()
            )));
        }
    };
    serde_json::from_str::<RelayFileConfig>(&raw)
        .map_err(|e| ConfigError::Invalid(format!("invalid {}: {e}", path.display())))
}

pub fn save_relay_file(data_dir: &Path, cfg: &RelayFileConfig) -> Result<(), ConfigError> {
    fs::create_dir_all(data_dir).map_err(|e| {
        ConfigError::Invalid(format!(
            "failed to create data dir {}: {e}",
            data_dir.display()
        ))
    })?;
    let bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|e| ConfigError::Invalid(format!("failed to serialize relay.json: {e}")))?;
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = data_dir.join(format!("relay.json.tmp.{}.{seq}", std::process::id()));
    let final_path = relay_config_file_path(data_dir);

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| ConfigError::Invalid(format!("failed to open {}: {e}", tmp_path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(ConfigError::Invalid(format!(
                "failed to set 0600 on {}: {e}",
                tmp_path.display()
            )));
        }
    }
    if let Err(e) = file.write_all(&bytes) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigError::Invalid(format!(
            "failed to write {}: {e}",
            tmp_path.display()
        )));
    }
    if let Err(e) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigError::Invalid(format!(
            "failed to sync {}: {e}",
            tmp_path.display()
        )));
    }
    drop(file);

    #[cfg(windows)]
    {
        let mut last_err: Option<std::io::Error> = None;
        for attempt in 1u64..=10 {
            if final_path.exists() {
                let _ = fs::remove_file(&final_path);
            }
            match fs::rename(&tmp_path, &final_path) {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && attempt < 10 => {
                    last_err = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(5 * attempt));
                }
                Err(e) => {
                    last_err = Some(e);
                    break;
                }
            }
        }
        if let Some(e) = last_err {
            let _ = fs::remove_file(&tmp_path);
            return Err(ConfigError::Invalid(format!(
                "failed to commit {}: {e}",
                final_path.display()
            )));
        }
    }
    #[cfg(not(windows))]
    {
        if let Err(e) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(ConfigError::Invalid(format!(
                "failed to commit {}: {e}",
                final_path.display()
            )));
        }
    }
    Ok(())
}

/// Loads relay configuration with precedence: flag > env > `{data_dir}/relay.json` > default.
pub fn load_config_with_file(
    data_dir: &Path,
    overrides: &RelayFlagOverrides,
) -> Result<RelayConfig, ConfigError> {
    let mut cfg = RelayConfig {
        data_dir: data_dir.to_path_buf(),
        ..RelayConfig::default()
    };

    // 1. File layer ({data_dir}/relay.json)
    let file_cfg = load_relay_file(data_dir)?;
    if let Some(ref pk_str) = file_cfg.license_pubkey {
        if !pk_str.trim().is_empty() {
            cfg.license_pubkey = Some(parse_license_pubkey_arg(pk_str)?);
        }
    }
    if let Some(req) = file_cfg.require_license {
        cfg.require_license = req;
    }
    if let Some(ttl) = file_cfg.licensed_max_ttl_secs {
        cfg.licensed_max_ttl_secs = ttl;
    }

    // 2. Environment layer (overrides file layer; warn on stderr when overriding relay.json)
    if let Ok(v) = env::var("NULLDROP_BIND") {
        if !v.is_empty() {
            cfg.bind = v;
        }
    }
    if let Some(v) = parse_env_u64("NULLDROP_GRACE_SECS")? {
        cfg.grace_secs = v;
    }
    if let Some(v) = parse_env_u64("NULLDROP_MAX_CLAIM_SECS")? {
        cfg.max_claim_secs = v;
    }
    if let Some(v) = parse_env_u64("NULLDROP_UPLOAD_IDLE_SECS")? {
        cfg.upload_idle_secs = v;
    }
    if let Some(v) = parse_env_u64("NULLDROP_UNCLAIMED_TTL_SECS")? {
        cfg.unclaimed_ttl_secs = v;
    }
    if let Some(v) = parse_env_u64("NULLDROP_MAX_DROP_BYTES")? {
        cfg.max_drop_bytes = v;
    }
    if let Some(v) = parse_env_u64("NULLDROP_MAX_TOTAL_BYTES")? {
        cfg.max_total_bytes = v;
    }
    if let Some(v) = parse_env_u32("NULLDROP_MAX_BATCH_CHUNKS")? {
        cfg.max_batch_chunks = v;
    }
    if let Some(v) = parse_env_u8("NULLDROP_POW_DIFFICULTY")? {
        cfg.pow_difficulty = v;
    }
    if let Some(v) = parse_env_u64("NULLDROP_POW_ADAPTIVE_THRESHOLD")? {
        cfg.pow_adaptive_threshold = v;
    }
    if let Some(v) = parse_env_u8("NULLDROP_POW_MAX_DIFFICULTY")? {
        cfg.pow_max_difficulty = v;
    }
    if let Some(v) = parse_env_u64("NULLDROP_POW_TTL_SECS")? {
        cfg.pow_ttl_secs = v;
    }
    if let Some(v) = parse_env_u64("NULLDROP_SWEEP_INTERVAL_SECS")? {
        cfg.sweep_interval_secs = v;
    }
    if let Some(v) = parse_env_bool("NULLDROP_TRUST_PROXY")? {
        cfg.trust_proxy = v;
    }
    if let Some(v) = parse_env_bool("NULLDROP_DISABLE_IP_RATE_LIMIT")? {
        cfg.disable_ip_rate_limit = v;
    }
    if let Ok(v) = env::var("NULLDROP_WEB_DIR") {
        if !v.is_empty() {
            cfg.web_dir = Some(PathBuf::from(v));
        }
    }
    if let Ok(v) = env::var("NULLDROP_CORS_ORIGIN") {
        cfg.cors_origins = v
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Ok(v) = env::var("NULLDROP_LICENSE_PUBKEY") {
        if !v.trim().is_empty() {
            if file_cfg.license_pubkey.is_some() {
                eprintln!("warning: NULLDROP_LICENSE_PUBKEY env overrides relay.json");
            }
            cfg.license_pubkey =
                Some(
                    parse_license_pubkey_arg(&v).map_err(|e| ConfigError::InvalidEnv {
                        var: "NULLDROP_LICENSE_PUBKEY",
                        reason: e.to_string(),
                    })?,
                );
        }
    }
    if let Some(v) = parse_env_bool("NULLDROP_REQUIRE_LICENSE")? {
        if file_cfg.require_license.is_some() {
            eprintln!("warning: NULLDROP_REQUIRE_LICENSE env overrides relay.json");
        }
        cfg.require_license = v;
    }
    if let Some(v) = parse_env_u64("NULLDROP_LICENSED_MAX_TTL_SECS")? {
        if file_cfg.licensed_max_ttl_secs.is_some() {
            eprintln!("warning: NULLDROP_LICENSED_MAX_TTL_SECS env overrides relay.json");
        }
        cfg.licensed_max_ttl_secs = v;
    }
    if let Some(v) = parse_env_u64("NULLDROP_LICENSED_MAX_DROP_BYTES")? {
        cfg.licensed_max_drop_bytes = v;
    }
    if let Ok(v) = env::var("NULLDROP_PAYMENT_URL") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            cfg.payment_url = Some(trimmed.trim_end_matches('/').to_string());
        }
    }

    // 3. CLI flag overrides (highest precedence)
    if let Some(ref b) = overrides.bind {
        cfg.bind = b.clone();
    }
    if let Some(v) = overrides.max_drop_bytes {
        cfg.max_drop_bytes = v;
    }
    if let Some(v) = overrides.max_total_bytes {
        cfg.max_total_bytes = v;
    }
    if let Some(v) = overrides.max_claim_secs {
        cfg.max_claim_secs = v;
    }
    if let Some(v) = overrides.unclaimed_ttl_secs {
        cfg.unclaimed_ttl_secs = v;
    }
    if let Some(v) = overrides.max_batch_chunks {
        cfg.max_batch_chunks = v;
    }
    if let Some(ref pk_arg) = overrides.license_pubkey {
        cfg.license_pubkey = Some(parse_license_pubkey_arg(pk_arg)?);
    }
    if overrides.require_license {
        cfg.require_license = true;
    }
    if let Some(v) = overrides.licensed_max_ttl_secs {
        cfg.licensed_max_ttl_secs = v;
    }
    if let Some(ref url) = overrides.payment_url {
        let trimmed = url.trim();
        if !trimmed.is_empty() {
            cfg.payment_url = Some(trimmed.trim_end_matches('/').to_string());
        }
    }

    cfg.validate()?;
    warn_if_privkey_mismatch(data_dir, cfg.license_pubkey);
    Ok(cfg)
}

/// Checks if `{data_dir}/privkey.pem` exists and warns if its public key does not
/// match the configured `license_pubkey`. Returns `true` if a mismatch was detected.
pub fn warn_if_privkey_mismatch(data_dir: &Path, configured_pubkey: Option<[u8; 32]>) -> bool {
    let priv_path = data_dir.join("privkey.pem");
    let raw = match fs::read(&priv_path) {
        Ok(b) => Zeroizing::new(b),
        Err(_) => return false,
    };
    let der = if raw.starts_with(b"-----BEGIN") {
        let Ok(s) = std::str::from_utf8(&raw) else {
            return false;
        };
        match nulldrop_license::pem_to_der(s) {
            Ok(d) => d,
            Err(_) => return false,
        }
    } else {
        raw
    };
    let Ok(kp) = nulldrop_license::load_keypair_from_pkcs8_der(&der) else {
        return false;
    };
    let actual_pk = ring::signature::KeyPair::public_key(&kp).as_ref();
    let matches = configured_pubkey.is_some_and(|pk| pk.as_slice() == actual_pk);
    if !matches {
        eprintln!(
            "warning: {} does not match configured license_pubkey",
            priv_path.display()
        );
        tracing::warn!(event = "keypair_mismatch_warning");
        return true;
    }
    false
}

/// Parse a license public key from either an unpadded base64url string,
/// a PEM SPKI string, or `@/path/to/file`.
pub fn parse_license_pubkey_arg(raw: &str) -> Result<[u8; 32], ConfigError> {
    let trimmed = raw.trim();
    let content = if let Some(path) = trimmed.strip_prefix('@') {
        if path.is_empty() {
            return Err(ConfigError::Invalid(
                "empty file path in license pubkey".to_string(),
            ));
        }
        std::fs::read_to_string(path).map_err(|e| {
            ConfigError::Invalid(format!("failed to read license pubkey file '{path}': {e}"))
        })?
    } else {
        trimmed.to_string()
    };
    nulldrop_license::decode_pubkey(&content)
        .map_err(|e| ConfigError::Invalid(format!("invalid license pubkey: {e}")))
}

fn parse_env_u64(var: &'static str) -> Result<Option<u64>, ConfigError> {
    match env::var(var) {
        Ok(val) if !val.is_empty() => {
            val.parse::<u64>()
                .map(Some)
                .map_err(|e| ConfigError::InvalidEnv {
                    var,
                    reason: e.to_string(),
                })
        }
        Ok(_) | Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(ConfigError::InvalidEnv {
            var,
            reason: "value is not valid UTF-8".to_string(),
        }),
    }
}

fn parse_env_u32(var: &'static str) -> Result<Option<u32>, ConfigError> {
    match env::var(var) {
        Ok(val) if !val.is_empty() => {
            val.parse::<u32>()
                .map(Some)
                .map_err(|e| ConfigError::InvalidEnv {
                    var,
                    reason: e.to_string(),
                })
        }
        Ok(_) | Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(ConfigError::InvalidEnv {
            var,
            reason: "value is not valid UTF-8".to_string(),
        }),
    }
}

fn parse_env_u8(var: &'static str) -> Result<Option<u8>, ConfigError> {
    match env::var(var) {
        Ok(val) if !val.is_empty() => {
            val.parse::<u8>()
                .map(Some)
                .map_err(|e| ConfigError::InvalidEnv {
                    var,
                    reason: e.to_string(),
                })
        }
        Ok(_) | Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(ConfigError::InvalidEnv {
            var,
            reason: "value is not valid UTF-8".to_string(),
        }),
    }
}

fn parse_env_bool(var: &'static str) -> Result<Option<bool>, ConfigError> {
    match env::var(var) {
        Ok(val) if !val.is_empty() => match val.to_ascii_lowercase().as_str() {
            "true" | "1" => Ok(Some(true)),
            "false" | "0" => Ok(Some(false)),
            _ => Err(ConfigError::InvalidEnv {
                var,
                reason: "expected true/false".to_string(),
            }),
        },
        Ok(_) | Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(ConfigError::InvalidEnv {
            var,
            reason: "value is not valid UTF-8".to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_payment_url_accepts_safe_forms() {
        assert!(validate_payment_url("/buy").is_ok());
        assert!(validate_payment_url("/payments/v1").is_ok());
        assert!(validate_payment_url("https://pay.nulldrop.com/buy").is_ok());
        assert!(validate_payment_url("http://127.0.0.1:8090/buy").is_ok());
        assert!(validate_payment_url("http://localhost:8090/buy").is_ok());
        assert!(validate_payment_url("http://[::1]:8090/buy").is_ok());
    }

    #[test]
    fn validate_payment_url_rejects_unsafe_forms() {
        for bad in [
            "",
            "/",
            "//evil.example/buy",
            "/buy/../admin",
            "/buy?foo=1",
            "/buy#frag",
            "javascript:alert(1)",
            "data:text/html,hi",
            "http://example.com/buy",
            "http://[::1].evil.com/buy",
            "http://localhost:99999/buy",
            "http://localhost:0/buy",
            "https://pay.nulldrop.com\\evil",
            "https://user:pass@example.com/buy",
            "https://example.com/buy\n",
        ] {
            assert!(
                validate_payment_url(bad).is_err(),
                "expected validate_payment_url({bad:?}) to fail"
            );
        }
    }

    #[test]
    fn load_config_with_file_loads_and_validates_payment_url_from_env_and_override() {
        let dir = tempfile::tempdir().expect("tempdir");

        // 1. CLI override takes precedence and normalizes trailing slash
        let overrides = RelayFlagOverrides {
            payment_url: Some("http://127.0.0.1:8090/buy/".to_string()),
            ..RelayFlagOverrides::default()
        };
        let cfg = load_config_with_file(dir.path(), &overrides).expect("valid override");
        assert_eq!(
            cfg.payment_url.as_deref(),
            Some("http://127.0.0.1:8090/buy")
        );

        // 2. Invalid payment_url override is rejected by validate_payment_url
        let bad_overrides = RelayFlagOverrides {
            payment_url: Some("javascript:alert(1)".to_string()),
            ..RelayFlagOverrides::default()
        };
        assert!(load_config_with_file(dir.path(), &bad_overrides).is_err());

        // 3. NULLDROP_PAYMENT_URL env var is loaded when CLI override is None
        //    (safe in unit test: restore immediately after)
        let prev = env::var("NULLDROP_PAYMENT_URL").ok();
        env::set_var("NULLDROP_PAYMENT_URL", "/buy/");
        let env_cfg = load_config_with_file(dir.path(), &RelayFlagOverrides::default());
        match prev {
            Some(v) => env::set_var("NULLDROP_PAYMENT_URL", v),
            None => env::remove_var("NULLDROP_PAYMENT_URL"),
        }
        assert_eq!(
            env_cfg.expect("env valid").payment_url.as_deref(),
            Some("/buy")
        );
    }
}
