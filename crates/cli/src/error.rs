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
    /// Multi-file batch finished with one or more per-file failures already reported.
    #[error("batch completed with errors")]
    BatchFailed(u8),
}

impl CliError {
    pub fn from_format_error(err: FormatError) -> Self {
        match err {
            FormatError::HeaderVersion => Self::Crypto(
                "This drop was created by a newer version of NullDrop. Update nulldrop to decrypt."
                    .to_string(),
            ),
            FormatError::MetadataTooLarge(_, _) => {
                Self::Crypto("drop metadata exceeds maximum allowed size".to_string())
            }
            FormatError::MetadataInvalidUtf8 => {
                Self::Crypto("drop metadata is not valid UTF-8".to_string())
            }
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
            Self::BatchFailed(code) => *code,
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
            Self::BatchFailed(_) => "BATCH_FAILED",
            Self::Relay { code, .. } => code.as_str(),
        }
    }

    pub fn user_message(&self) -> String {
        match self {
            Self::General(m) | Self::Usage(m) | Self::Network(m) | Self::Crypto(m) => m.clone(),
            Self::Interrupted => "interrupted by SIGINT".to_string(),
            Self::BatchFailed(_) => "one or more files failed to upload".to_string(),
            Self::Relay { code, message, .. } => format!("{code}: {message}"),
        }
    }

    pub fn hint(&self) -> Option<String> {
        match self {
            Self::Relay { code, message, .. } => relay_error_hint(code, message).map(str::to_string),
            Self::Usage(msg) => usage_error_hint(msg).map(str::to_string),
            Self::Network(_) => Some(
                "Relay unreachable. Check: is the relay running? Is --host correct? If --tor, is Tor running on 9050/9150?"
                    .to_string(),
            ),
            // Non-oracle: identical hint across all crypto/password failure modes,
            // except plaintext preamble version mismatch (HeaderVersion).
            Self::Crypto(msg) => {
                if msg.contains("newer version") {
                    Some(
                        "This stream uses a newer wire format. Update nulldrop to v2.0.0 or later and retry."
                            .to_string(),
                    )
                } else {
                    Some(
                        "If password-protected, verify the password and that the full link including #p1. is intact. If not, the URL may be truncated or the file corrupted."
                            .to_string(),
                    )
                }
            }
            Self::General(msg) => general_error_hint(msg).map(str::to_string),
            Self::Interrupted | Self::BatchFailed(_) => None,
        }
    }
}

fn relay_error_hint(code: &str, message: &str) -> Option<&'static str> {
    match code {
        "LICENSE_REQUIRED" => Some(
            "Pass --license @file, or use a free relay. Buy a license at nulldrop.com or ask the relay operator.",
        ),
        "LICENSE_INVALID" => Some(
            "The license blob is malformed or has an invalid signature. Check that you copied the entire ndl1.... string without truncation.",
        ),
        "LICENSE_EXPIRED" => Some(
            "The license validity window has ended. Request a new license from the operator.",
        ),
        "LICENSE_NOT_YET_VALID" => {
            Some("The license is not valid yet. Check your system clock.")
        }
        "LICENSE_USED" => {
            Some("Each license is single-use. Request a new one from the operator.")
        }
        "EPOCH_UNKNOWN" => Some(
            "The relay does not have this credit epoch key pinned yet. Ensure your .ndcredits passbook includes the # epoch_cert:<kid>:<cert> line.",
        ),
        "EPOCH_CERT_INVALID" => Some(
            "The epoch certificate signature or RSA key failed relay verification. Re-check the relay's license pubkey or mint fresh credits.",
        ),
        "CREDIT_INVALID" => Some(
            "A blind credit token was malformed or failed RSA-PSS signature verification.",
        ),
        "CREDIT_EXPIRED" => Some(
            "The credit's 90-day epoch validity window has ended. Buy fresh credits for the current epoch.",
        ),
        "CREDIT_USED" => Some(
            "Privacy warning: auto-skipping to another credit could link this upload to a prior drop. Halting without probing remaining credits. Open a fresh Tor circuit and remove the spent token from your .ndcredits wallet (or pass --fresh for a new drop).",
        ),
        "CREDIT_LIMIT_EXCEEDED" => Some(
            "Total attached credits exceed the relay's maximum licensed drop size.",
        ),
        "DROP_TOO_LARGE" => Some(
            "File exceeds the relay's per-drop size limit. Try: raise NULLDROP_MAX_DROP_BYTES on the relay, use a license with a higher limit, or send in smaller parts.",
        ),
        "CHUNK_TOO_LARGE" => {
            if message.to_ascii_lowercase().contains("count cap") {
                Some("Per-drop chunk count cap reached. Try: send fewer larger chunks, or use a license.")
            } else {
                Some("A single chunk exceeded 65592 bytes. This usually means a client bug — report it.")
            }
        }
        "RATE_LIMITED" => Some(
            "Too many requests from this IP. Wait the Retry-After duration, or route through Tor to change the exit node.",
        ),
        "STORAGE_FULL" => Some(
            "The relay's disk quota is full. Try again later, or use a different relay.",
        ),
        "DROP_NOT_FOUND" => Some(
            "The drop does not exist. It may have expired, been deleted, or the drop_id may be wrong.",
        ),
        "DROP_GONE" => Some(
            "The drop has already been claimed or expired. One-time links work exactly once.",
        ),
        "DROP_NOT_READY" => Some(
            "The sender's upload is not finished yet. Wait a few seconds and retry.",
        ),
        "POW_EXPIRED" => Some(
            "The proof-of-work challenge expired. The client auto-retries. Repeated failures may indicate a system clock skew.",
        ),
        "POW_INVALID" => Some(
            "The proof-of-work solution was rejected. Retry the command — if it persists, report it.",
        ),
        "ADMIN_AUTH_REQUIRED" => Some(
            "Admin endpoints need a Bearer token. Set NULLDROP_ADMIN_TOKEN on the relay and pass it via Authorization: Bearer <token>.",
        ),
        "ADMIN_NO_PRIVKEY" => Some(
            "No signing key configured. Run `nulldrop license keygen` or use the admin panel's Generate button.",
        ),
        "ADMIN_INVALID_CONFIG" => Some(
            "Invalid configuration value. Check the admin panel form fields or relay.json schema.",
        ),
        "ADMIN_ORIGIN_MISMATCH" => Some(
            "Origin header does not match Host. Behind a reverse proxy, make sure it forwards Host correctly.",
        ),
        _ => None,
    }
}

fn usage_error_hint(msg: &str) -> Option<&'static str> {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("decryption key in url fragment")
        || lower.contains("invalid decryption key")
        || lower.contains("malformed decryption key")
        || lower.contains("missing decryption key")
    {
        return Some(
            "The #fragment contains the decryption key. Share the complete URL including the #... part.",
        );
    }
    if lower.contains("unsupported link version") {
        return Some(
            "This link uses a newer fragment format (p<N>.). Update nulldrop, or ask the sender to re-share with the current format.",
        );
    }
    if lower.contains("non-tty") || lower.contains("cannot prompt") {
        return Some(
            "stdin is not a terminal. Use --password-file <path> or --password-stdin instead.",
        );
    }
    if lower.contains(".onion urls require tor") {
        return Some(
            "Add --tor (defaults to socks5h://127.0.0.1:9050) or --tor-proxy socks5h://...",
        );
    }
    if lower.contains("invalid --ttl") {
        return Some("TTL format: 30d, 90d, 2160h, 7776000s. Zero is not allowed.");
    }
    if lower.contains("invalid tor proxy") || lower.contains("tor proxy address") {
        return Some(
            "Only socks5h:// or bare host:port accepted. socks5:// (local DNS) is rejected.",
        );
    }
    if lower.contains("invalid public key") {
        return Some(
            "Pass a 43-character base64url Ed25519 public key or @/path/to/pubkey.txt (use --pubkey=<val> if it starts with '-').",
        );
    }
    None
}

fn general_error_hint(msg: &str) -> Option<&'static str> {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("already exists") {
        return Some(
            "Output file already exists. Use --force to overwrite, or -o <different-path>.",
        );
    }
    if lower.contains("changed since previous upload") {
        return Some(
            "Source file changed since the interrupted upload. Start a new drop with --fresh, or upload the original file.",
        );
    }
    None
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

pub fn format_json_error(err: &CliError) -> String {
    let env = JsonErrorEnvelope {
        ok: false,
        error: JsonErrorDetail {
            code: err.error_code_str(),
            message: err.user_message(),
            hint: err.hint(),
        },
    };
    serde_json::to_string(&env).unwrap_or_else(|_| {
        r#"{"ok":false,"error":{"code":"GENERAL_ERROR","message":"error"}}"#.to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_error_hint_is_identical_across_inner_messages() {
        let pw_err = CliError::Crypto("invalid password or corrupted link".to_string());
        let stream_err = CliError::Crypto(NON_ORACLE_CRYPTO_MSG.to_string());

        assert_eq!(pw_err.exit_code(), EXIT_CRYPTO);
        assert_eq!(stream_err.exit_code(), EXIT_CRYPTO);
        assert_eq!(pw_err.error_code_str(), "CRYPTO_ERROR");
        assert_eq!(stream_err.error_code_str(), "CRYPTO_ERROR");

        let pw_hint = pw_err.hint().expect("crypto hint must be present");
        let stream_hint = stream_err.hint().expect("crypto hint must be present");
        assert_eq!(pw_hint, stream_hint);
    }
}
