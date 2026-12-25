//! Relay configuration loaded from environment variables (docs/API.md §4.1).

use std::env;
use std::path::PathBuf;

use thiserror::Error;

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
        Ok(())
    }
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
