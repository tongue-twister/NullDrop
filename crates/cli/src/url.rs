//! Strict URL parsing, host resolution, DEK fragment validation, and
//! fragment-free API URL construction (docs/FORMAT.md §8, docs/THREAT_MODEL.md §5).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use zeroize::Zeroizing;

use crate::error::CliError;

pub const DEFAULT_HOST: &str = "http://127.0.0.1:8080";
pub const DROP_ID_ENCODED_LEN: usize = 22;
pub const DROP_ID_RAW_BYTES: usize = 16;
pub const DEK_RAW_BYTES: usize = 32;
pub const DEK_ENCODED_LEN: usize = 43;

pub struct ParsedShareUrl {
    pub host: String,
    pub drop_id: String,
    pub dek: Zeroizing<[u8; DEK_RAW_BYTES]>,
}

/// Resolves the relay base host for `send` and bare-ID `cancel`:
/// `--host` > `NULLDROP_HOST` > default `http://127.0.0.1:8080`.
pub fn resolve_host(cli_host: Option<&str>) -> Result<String, CliError> {
    let raw = if let Some(h) = cli_host {
        h.to_string()
    } else if let Ok(env_h) = std::env::var("NULLDROP_HOST") {
        if env_h.trim().is_empty() {
            DEFAULT_HOST.to_string()
        } else {
            env_h
        }
    } else {
        DEFAULT_HOST.to_string()
    };
    normalize_base_host(&raw)
}

/// Validates and normalizes a base host (`http://` or `https://`, no fragment,
/// trailing `/` stripped).
pub fn normalize_base_host(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    if trimmed.contains('#') {
        return Err(CliError::Usage(
            "relay host must not contain a URL fragment".to_string(),
        ));
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https://", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http://", r)
    } else {
        return Err(CliError::Usage(
            "relay host must start with http:// or https://".to_string(),
        ));
    };

    let authority = rest.trim_end_matches('/');
    if authority.is_empty() || authority.contains('/') || authority.contains('?') {
        return Err(CliError::Usage(
            "relay host must be scheme + authority only (no path or query)".to_string(),
        ));
    }
    if authority.chars().any(char::is_whitespace) {
        return Err(CliError::Usage(
            "relay host must not contain whitespace".to_string(),
        ));
    }

    Ok(format!("{scheme}{authority}"))
}

/// Returns `true` if `base_host` uses cleartext `http://` to a non-loopback host.
pub fn is_non_loopback_http(base_host: &str) -> bool {
    let Some(authority) = base_host.strip_prefix("http://") else {
        return false;
    };
    let host_only = extract_host_from_authority(authority);
    !matches!(
        host_only.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "[::1]"
    )
}

fn extract_host_from_authority(authority: &str) -> &str {
    if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            return &authority[..=end];
        }
        return authority;
    }
    match authority.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => authority,
    }
}

/// Strictly validates a 22-char canonical unpadded base64url drop_id decoding to 16 bytes.
pub fn validate_drop_id(id: &str) -> Result<String, CliError> {
    if id.len() != DROP_ID_ENCODED_LEN || id.contains('=') || id.chars().any(char::is_whitespace) {
        return Err(CliError::Usage("invalid drop_id".to_string()));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(id)
        .map_err(|_| CliError::Usage("invalid drop_id encoding".to_string()))?;
    if decoded.len() != DROP_ID_RAW_BYTES || URL_SAFE_NO_PAD.encode(&decoded) != id {
        return Err(CliError::Usage("invalid drop_id".to_string()));
    }
    Ok(id.to_string())
}

/// Strictly decodes an unpadded base64url fragment to exactly 32 bytes.
/// Never echoes the fragment in any error message.
pub fn decode_dek_fragment(fragment: &str) -> Result<Zeroizing<[u8; DEK_RAW_BYTES]>, CliError> {
    if fragment.is_empty() {
        return Err(CliError::Usage(
            "missing decryption key in URL fragment".to_string(),
        ));
    }
    if fragment.len() != DEK_ENCODED_LEN
        || fragment.contains('=')
        || fragment.chars().any(char::is_whitespace)
    {
        return Err(CliError::Usage(
            "invalid decryption key in URL fragment".to_string(),
        ));
    }
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(fragment)
            .map_err(|_| CliError::Usage("invalid decryption key in URL fragment".to_string()))?,
    );
    if decoded.len() != DEK_RAW_BYTES {
        return Err(CliError::Usage(
            "invalid decryption key in URL fragment".to_string(),
        ));
    }
    let canonical = Zeroizing::new(URL_SAFE_NO_PAD.encode(&*decoded));
    if canonical.as_str() != fragment {
        return Err(CliError::Usage(
            "invalid decryption key in URL fragment".to_string(),
        ));
    }
    let mut dek = Zeroizing::new([0u8; DEK_RAW_BYTES]);
    dek.copy_from_slice(&decoded);
    Ok(dek)
}

/// Parses a full NullDrop share URL `http(s)://<host>/d/<drop_id>#<base64url(DEK)>`.
/// Never echoes the fragment or full URL in errors.
pub fn parse_share_url(
    raw_url: &str,
    host_override: Option<&str>,
) -> Result<ParsedShareUrl, CliError> {
    let trimmed = Zeroizing::new(raw_url.trim().to_string());
    let (before_frag, frag) = trimmed
        .split_once('#')
        .ok_or_else(|| CliError::Usage("missing decryption key in URL fragment".to_string()))?;

    let dek = decode_dek_fragment(frag)?;
    let (url_host, drop_id) = split_host_and_drop_id(before_frag)?;
    let host = match host_override {
        Some(h) => normalize_base_host(h)?,
        None => url_host,
    };

    Ok(ParsedShareUrl { host, drop_id, dek })
}

/// Parses `nulldrop cancel <DROP_ID_OR_URL>`. Strips `#fragment` immediately.
pub fn parse_cancel_target(
    input: &str,
    cli_host: Option<&str>,
) -> Result<(String, String), CliError> {
    let trimmed = Zeroizing::new(input.trim().to_string());
    let without_frag = trimmed.split('#').next().unwrap_or("");
    if without_frag.starts_with("http://") || without_frag.starts_with("https://") {
        let (url_host, drop_id) = split_host_and_drop_id(without_frag)?;
        let host = match cli_host {
            Some(h) => normalize_base_host(h)?,
            None => url_host,
        };
        Ok((host, drop_id))
    } else {
        let drop_id = validate_drop_id(without_frag)?;
        let host = resolve_host(cli_host)?;
        Ok((host, drop_id))
    }
}

fn split_host_and_drop_id(url_no_frag: &str) -> Result<(String, String), CliError> {
    let (scheme, rest) = if let Some(r) = url_no_frag.strip_prefix("https://") {
        ("https://", r)
    } else if let Some(r) = url_no_frag.strip_prefix("http://") {
        ("http://", r)
    } else {
        return Err(CliError::Usage(
            "drop URL must start with http:// or https://".to_string(),
        ));
    };

    let (authority, path_part) = rest
        .split_once('/')
        .ok_or_else(|| CliError::Usage("invalid drop URL path".to_string()))?;
    let host = normalize_base_host(&format!("{scheme}{authority}"))?;

    let path_only = path_part.split('?').next().unwrap_or("");
    let drop_id_raw = path_only
        .strip_prefix("d/")
        .ok_or_else(|| CliError::Usage("invalid drop URL path (expected /d/<id>)".to_string()))?;
    let drop_id = validate_drop_id(drop_id_raw)?;
    Ok((host, drop_id))
}

/// Builds an API request URL from `(base_host, path)` guaranteed NEVER to
/// contain a `#` fragment.
pub fn build_api_url(base_host: &str, path: &str) -> Result<String, CliError> {
    let clean_host = normalize_base_host(base_host)?;
    let clean_path = path.split('#').next().unwrap_or("");
    if !clean_path.starts_with('/') {
        return Err(CliError::Usage("API path must start with '/'".to_string()));
    }
    let out = format!("{clean_host}{clean_path}");
    debug_assert!(!out.contains('#'));
    Ok(out)
}

/// Builds the sender share URL `https://<host>/d/<drop_id>#<base64url(DEK)>`.
pub fn build_share_url(base_host: &str, drop_id: &str, dek: &[u8; DEK_RAW_BYTES]) -> String {
    let host = base_host.trim_end_matches('/');
    let frag = Zeroizing::new(URL_SAFE_NO_PAD.encode(dek));
    format!("{host}/d/{drop_id}#{}", frag.as_str())
}

pub fn default_output_filename(drop_id: &str) -> String {
    let prefix = &drop_id[..drop_id.len().min(8)];
    format!("nulldrop-{prefix}.bin")
}
