//! CLI error types, exact exit codes, and non-oracle error formatting.

use nulldrop_crypto::FormatError;
use serde::Serialize;
use thiserror::Error;

pub const EXIT_OK: u8 = 0;
pub const EXIT_GENERAL: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
pub const EXIT_NETWORK: u8 = 3;
pub const EXIT_CRYPTO: u8 = 4;
pub const EXIT_STATE: u8 = 5;
pub const EXIT_LIMIT: u8 = 6;
pub const EXIT_SIGINT: u8 = 130;

pub const NON_ORACLE_CRYPTO_MSG: &str = "decryption failed: invalid key or corrupted stream";

#[derive(Debug, Error)]
pub enum CliError {
    #[error("{0}")]
    General(String),
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    Network(String),
    #[error("{0}")]
    Crypto(String),
    #[error("{code}: {message}")]
    Relay {
        status: u16,
        code: String,
        message: String,
    },
    #[error("interrupted")]
    Interrupted,
}

impl CliError {
    pub fn from_format_error(err: FormatError) -> Self {
        match err {
            FormatError::ChunkAuth | FormatError::LengthPrefixInvalid => {
                Self::Crypto(NON_ORACLE_CRYPTO_MSG.to_string())
            }
            FormatError::Io(io_err) => Self::General(format!("I/O error: {io_err}")),
            _ => Self::Crypto(NON_ORACLE_CRYPTO_MSG.to_string()),
        }
    }

    pub fn from_relay_status(status: u16, code: String, message: String) -> Self {
        Self::Relay {
            status,
            code: sanitize_untrusted_text(&code),
            message: sanitize_untrusted_text(&message),
        }
    }

    pub fn exit_code(&self) -> u8 {
        match self {
            Self::General(_) => EXIT_GENERAL,
            Self::Usage(_) => EXIT_USAGE,
            Self::Network(_) => EXIT_NETWORK,
            Self::Crypto(_) => EXIT_CRYPTO,
            Self::Interrupted => EXIT_SIGINT,
            Self::Relay { status, code, .. } => map_relay_exit_code(*status, code),
        }
    }

    pub fn error_code_str(&self) -> &str {
        match self {
            Self::General(_) => "GENERAL_ERROR",
            Self::Usage(_) => "USAGE_ERROR",
            Self::Network(_) => "NETWORK_ERROR",
            Self::Crypto(_) => "CRYPTO_ERROR",
            Self::Interrupted => "INTERRUPTED",
            Self::Relay { code, .. } => code.as_str(),
        }
    }

    pub fn user_message(&self) -> String {
        match self {
            Self::General(m) | Self::Usage(m) | Self::Network(m) | Self::Crypto(m) => m.clone(),
            Self::Interrupted => "interrupted by SIGINT".to_string(),
            Self::Relay { code, message, .. } => format!("{code}: {message}"),
        }
    }
}

pub fn sanitize_untrusted_text(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

pub fn map_relay_exit_code(status: u16, code: &str) -> u8 {
    match (status, code) {
        (400, _) | (401, _) | (403, _) => EXIT_USAGE,
        (404, _) | (410, _) | (409, _) => EXIT_STATE,
        (413, _) | (429, _) => EXIT_LIMIT,
        (500..=599, _) => EXIT_GENERAL,
        _ => EXIT_GENERAL,
    }
}

#[derive(Debug, Serialize)]
pub struct JsonErrorEnvelope<'a> {
    pub ok: bool,
    pub error: JsonErrorDetail<'a>,
}

#[derive(Debug, Serialize)]
pub struct JsonErrorDetail<'a> {
    pub code: &'a str,
    pub message: String,
}

pub fn format_json_error(err: &CliError) -> String {
    let env = JsonErrorEnvelope {
        ok: false,
        error: JsonErrorDetail {
            code: err.error_code_str(),
            message: err.user_message(),
        },
    };
    serde_json::to_string(&env).unwrap_or_else(|_| {
        r#"{"ok":false,"error":{"code":"GENERAL_ERROR","message":"error"}}"#.to_string()
    })
}
