//! Strict URL parsing, host resolution, DEK fragment validation, and
//! fragment-free API URL construction (docs/FORMAT.md §8, docs/THREAT_MODEL.md §5).

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nulldrop_crypto::password::{SALT_LEN as PW_SALT_LEN, WRAPPED_DEK_LEN};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CliError;

pub const DEFAULT_HOST: &str = "http://127.0.0.1:8080";
pub const DEFAULT_TOR_PROXY: &str = "socks5h://127.0.0.1:9050";
const TOR_PROBE_PORTS: [u16; 2] = [9050, 9150];
const TOR_PROBE_TIMEOUT: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorMode {
    Explicit(String),
    Auto,
    Direct,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorResolution {
    Explicit(String),
    Auto(Option<String>),
    Direct,
}
pub const DROP_ID_ENCODED_LEN: usize = 22;
pub const DROP_ID_RAW_BYTES: usize = 16;
pub const DEK_RAW_BYTES: usize = 32;
pub const DEK_ENCODED_LEN: usize = 43;
pub const PW_SALT_ENCODED_LEN: usize = 22;
pub const WRAPPED_DEK_ENCODED_LEN: usize = 64;
pub const MAX_FILENAME_BYTES: usize = 100;

pub enum FragmentKey {
    Unprotected(Zeroizing<[u8; DEK_RAW_BYTES]>),
    Protected {
        salt: [u8; PW_SALT_LEN],
        wrapped_dek: [u8; WRAPPED_DEK_LEN],
    },
}

pub struct ParsedShareUrl {
    pub host: String,
    pub drop_id: String,
    pub key: FragmentKey,
    pub filename: Option<String>,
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
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('\\')
        || authority.contains('%')
    {
        return Err(CliError::Usage(
            "relay host must be scheme + authority only (no path, query, backslash, or percent-encoding)"
                .to_string(),
        ));
    }
    if !authority.is_ascii() {
        return Err(CliError::Usage(
            "relay host must contain ASCII characters only (use punycode for IDNs)".to_string(),
        ));
    }
    if authority.contains('@') {
        return Err(CliError::Usage(
            "relay host must not contain userinfo ('@')".to_string(),
        ));
    }
    if authority
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CliError::Usage(
            "relay host must not contain whitespace or control characters".to_string(),
        ));
    }

    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((host_inner, port_rest)) = after_bracket.split_once(']') else {
            return Err(CliError::Usage(
                "invalid IPv6 relay host: missing closing ']'".to_string(),
            ));
        };
        if host_inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(CliError::Usage(
                "invalid IPv6 relay host inside brackets".to_string(),
            ));
        }
        if !port_rest.is_empty() {
            let Some(port_str) = port_rest.strip_prefix(':') else {
                return Err(CliError::Usage("invalid relay host port".to_string()));
            };
            validate_host_port(port_str)?;
        }
    } else if let Some((host_part, port_str)) = authority.rsplit_once(':') {
        if !is_valid_ascii_hostname(host_part) {
            return Err(CliError::Usage(
                "invalid relay host (use ASCII hostname or bracketed IPv6)".to_string(),
            ));
        }
        validate_host_port(port_str)?;
    } else if !is_valid_ascii_hostname(authority) {
        return Err(CliError::Usage(
            "invalid relay host (use ASCII hostname or bracketed IPv6)".to_string(),
        ));
    }

    Ok(format!("{scheme}{authority}"))
}

fn is_valid_ascii_hostname(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn validate_host_port(port_str: &str) -> Result<u16, CliError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CliError::Usage(
            "relay host port must be a valid port number (1..=65535)".to_string(),
        ));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        CliError::Usage("relay host port must be a valid port number (1..=65535)".to_string())
    })?;
    if port == 0 {
        return Err(CliError::Usage(
            "relay host port must be a valid port number (1..=65535)".to_string(),
        ));
    }
    Ok(port)
}

/// Returns `true` if `base_host` targets a `.onion` hostname (case-insensitive,
/// including trailing-dot FQDN form such as `example.onion.`).
pub fn is_onion_host(base_host: &str) -> bool {
    let authority = match base_host.split_once("://") {
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") =>
        {
            rest
        }
        _ => base_host,
    };
    let host_only = extract_host_from_authority(authority);
    let lower = host_only.trim_end_matches('.').to_ascii_lowercase();
    lower.ends_with(".onion") && lower.len() > ".onion".len()
}

/// Enforces the `.onion` Tor policy before any DNS lookup, TCP connect, or
/// cleartext warning.
pub fn check_onion_policy(base_host: &str, tor_active: bool) -> Result<(), CliError> {
    if !tor_active && is_onion_host(base_host) {
        return Err(CliError::Usage(
            "*.onion URLs require Tor (--tor)".to_string(),
        ));
    }
    Ok(())
}

/// Resolves the CLI-level Tor mode before target host inspection:
/// 1. `--tor-proxy <addr>` -> `Explicit`
/// 2. `NULLDROP_TOR_PROXY` -> `Explicit`
/// 3. `--tor` -> `Explicit(socks5h://127.0.0.1:9050)`
/// 4. `--no-tor` -> `Direct`
/// 5. Otherwise -> `Auto`
pub fn resolve_tor_mode(
    tor_flag: bool,
    tor_proxy_flag: Option<&str>,
    no_tor_flag: bool,
) -> Result<TorMode, CliError> {
    if let Some(proxy) = resolve_tor_proxy(tor_flag, tor_proxy_flag)? {
        return Ok(TorMode::Explicit(proxy));
    }
    if no_tor_flag {
        return Ok(TorMode::Direct);
    }
    Ok(TorMode::Auto)
}

/// Returns `true` if `base_host` targets a loopback address
/// (`127.0.0.1`, `localhost`, `::1`, `[::1]`).
pub fn is_loopback_host(base_host: &str) -> bool {
    let authority = match base_host.split_once("://") {
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") =>
        {
            rest
        }
        _ => base_host,
    };
    let host_only = extract_host_from_authority(authority);
    matches!(
        host_only.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "[::1]"
    )
}

/// Probes `127.0.0.1:9050` (system Tor) then `127.0.0.1:9150` (Tor Browser)
/// with a 200ms timeout per step, sending a SOCKS5 no-auth greeting
/// `[0x05, 0x01, 0x00]` and expecting `[0x05, 0x00]`.
pub fn detect_tor_proxy() -> Option<String> {
    for port in TOR_PROBE_PORTS {
        if probe_socks5_port(port) {
            return Some(format!("socks5h://127.0.0.1:{port}"));
        }
    }
    None
}

fn probe_socks5_port(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, TOR_PROBE_TIMEOUT) else {
        return false;
    };
    if stream.set_read_timeout(Some(TOR_PROBE_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(TOR_PROBE_TIMEOUT)).is_err()
    {
        return false;
    }
    if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return false;
    }
    let mut reply = [0u8; 2];
    if stream.read_exact(&mut reply).is_err() {
        return false;
    }
    reply == [0x05, 0x00]
}

/// Resolves the final Tor decision for a specific target `base_host`.
pub fn resolve_tor_for_host(mode: &TorMode, base_host: &str) -> Result<TorResolution, CliError> {
    match mode {
        TorMode::Explicit(proxy) => Ok(TorResolution::Explicit(proxy.clone())),
        TorMode::Direct => {
            check_onion_policy(base_host, false)?;
            Ok(TorResolution::Direct)
        }
        TorMode::Auto => {
            if is_loopback_host(base_host) {
                return Ok(TorResolution::Direct);
            }
            if is_onion_host(base_host) {
                return match detect_tor_proxy() {
                    Some(proxy) => Ok(TorResolution::Auto(Some(proxy))),
                    None => Err(CliError::Usage(
                        "*.onion URLs require Tor (--tor)".to_string(),
                    )),
                };
            }
            Ok(TorResolution::Auto(detect_tor_proxy()))
        }
    }
}

/// Resolves Tor proxy configuration:
/// `--tor-proxy` > `NULLDROP_TOR_PROXY` > default `socks5h://127.0.0.1:9050` (when `--tor` is set).
/// Passing `--tor-proxy` or setting a non-empty `NULLDROP_TOR_PROXY` implies Tor mode is active.
pub fn resolve_tor_proxy(
    tor_flag: bool,
    tor_proxy_flag: Option<&str>,
) -> Result<Option<String>, CliError> {
    let env_val = match std::env::var("NULLDROP_TOR_PROXY") {
        Ok(v) if !v.trim().is_empty() => Some(v),
        Ok(_) | Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(CliError::Usage(
                "NULLDROP_TOR_PROXY is not valid UTF-8".to_string(),
            ));
        }
    };
    resolve_tor_proxy_from(tor_flag, tor_proxy_flag, env_val.as_deref())
}

/// Pure helper for resolving Tor proxy settings (testable without mutating process env).
pub fn resolve_tor_proxy_from(
    tor_flag: bool,
    tor_proxy_flag: Option<&str>,
    env_tor_proxy: Option<&str>,
) -> Result<Option<String>, CliError> {
    if let Some(raw) = tor_proxy_flag {
        return Ok(Some(parse_tor_proxy_addr(raw)?));
    }
    if let Some(raw) = env_tor_proxy {
        if !raw.trim().is_empty() {
            return Ok(Some(parse_tor_proxy_addr(raw)?));
        }
    }
    if tor_flag {
        return Ok(Some(DEFAULT_TOR_PROXY.to_string()));
    }
    Ok(None)
}

/// Validates and normalizes a Tor proxy address.
/// Accepts `socks5h://host:port` or bare `host:port` (normalized to `socks5h://host:port`).
/// Rejects all other schemes (`socks5://`, `http://`, `https://`, `socks4://`, etc.)
/// with exit code 2 (`CliError::Usage`) without echoing raw untrusted input.
pub fn parse_tor_proxy_addr(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Usage(
            "Tor proxy address must not be empty".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CliError::Usage(
            "Tor proxy address contains invalid characters".to_string(),
        ));
    }

    let authority = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("socks5h") {
            return Err(CliError::Usage(
                "invalid Tor proxy scheme: only socks5h:// is accepted (socks5:// local DNS and other schemes are rejected)".to_string(),
            ));
        }
        rest
    } else {
        trimmed
    };

    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return Err(CliError::Usage(
            "invalid Tor proxy address: expected socks5h://host:port or host:port".to_string(),
        ));
    }

    let (host, port_str) = if authority.starts_with('[') {
        let Some((h, rest)) = authority.split_once(']') else {
            return Err(CliError::Usage(
                "invalid Tor proxy IPv6 address: missing closing ']'".to_string(),
            ));
        };
        let Some(p) = rest.strip_prefix(':') else {
            return Err(CliError::Usage(
                "invalid Tor proxy address: missing port (expected [host]:port)".to_string(),
            ));
        };
        (&h[1..], p)
    } else {
        let Some((h, p)) = authority.rsplit_once(':') else {
            return Err(CliError::Usage(
                "invalid Tor proxy address: missing port (expected host:port)".to_string(),
            ));
        };
        if h.contains(':') {
            return Err(CliError::Usage(
                "invalid Tor proxy IPv6 address: enclose IPv6 host in brackets ([::1]:9050)"
                    .to_string(),
            ));
        }
        (h, p)
    };

    if host.is_empty() {
        return Err(CliError::Usage(
            "invalid Tor proxy address: missing host".to_string(),
        ));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        CliError::Usage("invalid Tor proxy address: port must be 1..=65535".to_string())
    })?;
    if port == 0 {
        return Err(CliError::Usage(
            "invalid Tor proxy address: port must be 1..=65535".to_string(),
        ));
    }

    Ok(format!("socks5h://{authority}"))
}

/// Returns `true` if `base_host` uses cleartext `http://` to a non-loopback,
/// non-`.onion` host.
pub fn is_non_loopback_http(base_host: &str) -> bool {
    if is_onion_host(base_host) {
        return false;
    }
    let Some(authority) = base_host.strip_prefix("http://") else {
        return false;
    };
    let host_only = extract_host_from_authority(authority);
    let lower = host_only.to_ascii_lowercase();
    !matches!(lower.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

fn extract_host_from_authority(authority: &str) -> &str {
    // Defense-in-depth: strip any userinfo prefix and trailing empty/numeric port.
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, rest)| rest);
    if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            return &authority[..=end];
        }
        return authority;
    }
    match authority.rsplit_once(':') {
        Some((h, port)) if port.is_empty() || port.chars().all(|c| c.is_ascii_digit()) => h,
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

fn decode_canonical_fixed_b64<const N: usize>(
    encoded: &str,
    expected_len: usize,
) -> Result<[u8; N], CliError> {
    if encoded.len() != expected_len
        || encoded.contains('=')
        || encoded.chars().any(char::is_whitespace)
    {
        return Err(CliError::Usage(
            "invalid decryption key in URL fragment".to_string(),
        ));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| CliError::Usage("invalid decryption key in URL fragment".to_string()))?;
    if decoded.len() != N || URL_SAFE_NO_PAD.encode(&decoded) != encoded {
        return Err(CliError::Usage(
            "invalid decryption key in URL fragment".to_string(),
        ));
    }
    let arr: [u8; N] = decoded
        .try_into()
        .map_err(|_| CliError::Usage("invalid decryption key in URL fragment".to_string()))?;
    Ok(arr)
}

fn is_unknown_protected_version(fragment_part: &str) -> bool {
    let Some(rest) = fragment_part.strip_prefix('p') else {
        return false;
    };
    let Some((digits, _)) = rest.split_once('.') else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) && digits != "1"
}

/// Strictly parses the key portion of a URL fragment as either:
/// - Unprotected 43-char canonical base64url DEK (32 bytes), or
/// - Password-protected `p1.<salt(22)>.<wrapped_dek(64)>`.
///
/// Unknown `p<N>.` prefixes are rejected with `"unsupported link version"`.
/// Never echoes the fragment in any error message.
pub fn parse_fragment_key(fragment_part: &str) -> Result<FragmentKey, CliError> {
    if fragment_part.is_empty() {
        return Err(CliError::Usage(
            "missing decryption key in URL fragment".to_string(),
        ));
    }
    if let Some(rest) = fragment_part.strip_prefix("p1.") {
        let mut parts = rest.split('.');
        let Some(salt_b64) = parts.next() else {
            return Err(CliError::Usage(
                "invalid decryption key in URL fragment".to_string(),
            ));
        };
        let Some(wrapped_b64) = parts.next() else {
            return Err(CliError::Usage(
                "invalid decryption key in URL fragment".to_string(),
            ));
        };
        if parts.next().is_some() {
            return Err(CliError::Usage(
                "invalid decryption key in URL fragment".to_string(),
            ));
        }
        let salt = decode_canonical_fixed_b64::<PW_SALT_LEN>(salt_b64, PW_SALT_ENCODED_LEN)?;
        let wrapped_dek =
            decode_canonical_fixed_b64::<WRAPPED_DEK_LEN>(wrapped_b64, WRAPPED_DEK_ENCODED_LEN)?;
        return Ok(FragmentKey::Protected { salt, wrapped_dek });
    }
    if is_unknown_protected_version(fragment_part) {
        return Err(CliError::Usage("unsupported link version".to_string()));
    }
    Ok(FragmentKey::Unprotected(decode_dek_fragment(
        fragment_part,
    )?))
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Sanitizes an untrusted filename to a safe basename (<= 100 UTF-8 bytes),
/// preserving the original extension. Returns `None` if invalid or empty.
pub fn sanitize_filename(raw: &str) -> Option<String> {
    // Basename only: strip everything up to the last '/' or '\'.
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");

    // Strip all Unicode control characters (C0, DEL, C1 U+0080..=U+009F)
    // and Unicode bidirectional control characters (RLO/LRO/etc.).
    let mut name: String = base
        .chars()
        .filter(|&c| !c.is_control() && !is_bidi_control(c))
        .collect();

    // Trim leading/trailing whitespace and dots until stable.
    loop {
        let trimmed = name.trim().trim_matches('.').to_string();
        if trimmed == name {
            break;
        }
        name = trimmed;
    }

    if name.is_empty()
        || name.contains("..")
        || name
            .chars()
            .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return None;
    }

    // Reject Windows reserved device names (including trailing spaces on stem, e.g. "CON .txt").
    let stem = name.split('.').next().unwrap_or(&name).trim_end();
    if is_windows_reserved_name(stem) {
        return None;
    }

    if name.len() > MAX_FILENAME_BYTES {
        return None;
    }

    Some(name)
}

fn is_windows_reserved_name(stem: &str) -> bool {
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Encodes a filename basename for `&n=<base64url(filename)>`.
/// Returns `None` if invalid or > 100 UTF-8 bytes (caller omits `&n=`).
pub fn encode_filename_param(raw: &str) -> Option<String> {
    let safe = sanitize_filename(raw)?;
    if safe.is_empty() || safe.len() > MAX_FILENAME_BYTES {
        return None;
    }
    Some(URL_SAFE_NO_PAD.encode(safe.as_bytes()))
}

/// Decodes and sanitizes the `n` fragment parameter. Returns `None` on any error.
pub fn decode_filename_param(encoded: &str) -> Option<String> {
    if encoded.is_empty() || encoded.contains('=') || encoded.chars().any(char::is_whitespace) {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    if bytes.is_empty() || bytes.len() > MAX_FILENAME_BYTES {
        return None;
    }
    if URL_SAFE_NO_PAD.encode(&bytes) != encoded {
        return None;
    }
    let decoded = String::from_utf8(bytes).ok()?;
    sanitize_filename(&decoded)
}

/// Parses a full NullDrop share URL `http(s)://<host>/d/<drop_id>#<base64url(DEK)>[&n=<base64url(filename)>]`.
/// Never echoes the fragment or full URL in errors.
pub fn parse_share_url(
    raw_url: &str,
    host_override: Option<&str>,
) -> Result<ParsedShareUrl, CliError> {
    let trimmed = Zeroizing::new(raw_url.trim().to_string());
    let (before_frag, frag) = trimmed
        .split_once('#')
        .ok_or_else(|| CliError::Usage("missing decryption key in URL fragment".to_string()))?;

    let mut frag_parts = frag.split('&');
    let key_part = frag_parts.next().unwrap_or("");
    let key = parse_fragment_key(key_part)?;

    let mut filename: Option<String> = None;
    for part in frag_parts {
        if let Some(val) = part.strip_prefix("n=") {
            filename = decode_filename_param(val);
            break;
        }
    }

    let (url_host, drop_id) = split_host_and_drop_id(before_frag)?;
    let host = match host_override {
        Some(h) => normalize_base_host(h)?,
        None => url_host,
    };

    Ok(ParsedShareUrl {
        host,
        drop_id,
        key,
        filename,
    })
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

/// Builds the sender share URL
/// `https://<host>/d/<drop_id>#<base64url(DEK)>[&n=<base64url(filename)>]`.
pub fn build_share_url(
    base_host: &str,
    drop_id: &str,
    dek: &[u8; DEK_RAW_BYTES],
    filename: Option<&str>,
) -> String {
    let host = base_host.trim_end_matches('/');
    let frag = Zeroizing::new(URL_SAFE_NO_PAD.encode(dek));
    if let Some(encoded_name) = filename.and_then(encode_filename_param) {
        format!("{host}/d/{drop_id}#{}&n={encoded_name}", frag.as_str())
    } else {
        format!("{host}/d/{drop_id}#{}", frag.as_str())
    }
}

/// Builds a password-protected sender share URL
/// `https://<host>/d/<drop_id>#p1.<base64url(salt)>.<base64url(wrapped_dek)>[&n=<base64url(filename)>]`.
pub fn build_protected_share_url(
    base_host: &str,
    drop_id: &str,
    salt: &[u8; PW_SALT_LEN],
    wrapped_dek: &[u8; WRAPPED_DEK_LEN],
    filename: Option<&str>,
) -> String {
    let host = base_host.trim_end_matches('/');
    let salt_b64 = URL_SAFE_NO_PAD.encode(salt);
    let wrapped_b64 = URL_SAFE_NO_PAD.encode(wrapped_dek);
    if let Some(encoded_name) = filename.and_then(encode_filename_param) {
        format!("{host}/d/{drop_id}#p1.{salt_b64}.{wrapped_b64}&n={encoded_name}")
    } else {
        format!("{host}/d/{drop_id}#p1.{salt_b64}.{wrapped_b64}")
    }
}

pub fn default_output_filename(drop_id: &str) -> String {
    let prefix = &drop_id[..drop_id.len().min(8)];
    format!("nulldrop-{prefix}.bin")
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StreamMetadataJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleFileEntry {
    pub name: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BundleMetadataJson {
    pub kind: String,
    pub files: Vec<BundleFileEntry>,
}

pub enum ParsedV2Metadata {
    Single { filename: Option<String> },
    Bundle(Vec<BundleFileEntry>),
}

pub fn parse_v2_metadata(
    raw: &[u8],
    declared_len: Option<u64>,
) -> Result<ParsedV2Metadata, CliError> {
    if raw.is_empty() {
        return Ok(ParsedV2Metadata::Single { filename: None });
    }
    let val: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|_| CliError::Crypto("invalid drop metadata JSON".to_string()))?;
    let Some(obj) = val.as_object() else {
        return Err(CliError::Crypto("invalid drop metadata JSON".to_string()));
    };
    match obj.get("kind") {
        None => {
            let parsed: StreamMetadataJson = serde_json::from_value(val)
                .map_err(|_| CliError::Crypto("invalid drop metadata JSON".to_string()))?;
            Ok(ParsedV2Metadata::Single {
                filename: parsed.filename.as_deref().and_then(sanitize_filename),
            })
        }
        Some(serde_json::Value::String(k)) if k == "bundle" => {
            let Some(files_val) = obj.get("files").and_then(|v| v.as_array()) else {
                return Err(CliError::Crypto(
                    "invalid bundle metadata: missing files array".to_string(),
                ));
            };
            if files_val.is_empty() {
                return Err(CliError::Crypto(
                    "invalid bundle metadata: empty files array".to_string(),
                ));
            }
            let mut entries = Vec::with_capacity(files_val.len());
            let mut seen_lower: HashSet<String> = HashSet::with_capacity(files_val.len());
            let mut sum: u64 = 0;

            for item in files_val {
                let Some(entry_obj) = item.as_object() else {
                    return Err(CliError::Crypto(
                        "invalid bundle metadata: malformed file entry".to_string(),
                    ));
                };
                let Some(raw_name) = entry_obj.get("name").and_then(|v| v.as_str()) else {
                    return Err(CliError::Crypto(
                        "invalid bundle metadata: missing file name".to_string(),
                    ));
                };
                let Some(size) = entry_obj.get("size").and_then(|v| v.as_u64()) else {
                    return Err(CliError::Crypto(
                        "invalid bundle metadata: invalid file size".to_string(),
                    ));
                };
                let mime = match entry_obj.get("mime") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(serde_json::Value::String(m)) if !m.is_empty() => Some(m.clone()),
                    Some(serde_json::Value::String(_)) => None,
                    Some(_) => {
                        return Err(CliError::Crypto(
                            "invalid bundle metadata: invalid mime field".to_string(),
                        ));
                    }
                };

                if raw_name.contains('/') || raw_name.contains('\\') || raw_name.contains("..") {
                    return Err(CliError::Crypto(
                        "invalid bundle metadata: unsafe filename".to_string(),
                    ));
                }
                let Some(safe_name) = sanitize_filename(raw_name) else {
                    return Err(CliError::Crypto(
                        "invalid bundle metadata: unsafe filename".to_string(),
                    ));
                };
                if safe_name != raw_name {
                    return Err(CliError::Crypto(
                        "invalid bundle metadata: unsafe filename".to_string(),
                    ));
                }

                let lower = safe_name.to_lowercase();
                if !seen_lower.insert(lower) {
                    return Err(CliError::Crypto(
                        "invalid bundle metadata: duplicate filename".to_string(),
                    ));
                }

                sum = sum.checked_add(size).ok_or_else(|| {
                    CliError::Crypto("invalid bundle metadata: size overflow".to_string())
                })?;

                entries.push(BundleFileEntry {
                    name: safe_name,
                    size,
                    mime,
                });
            }

            if declared_len != Some(sum) {
                return Err(CliError::Crypto(
                    "invalid bundle metadata: size sum does not match stream length".to_string(),
                ));
            }

            Ok(ParsedV2Metadata::Bundle(entries))
        }
        Some(_) => Err(CliError::Crypto(
            "unsupported drop metadata kind".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_base_host_rejects_empty_port_userinfo_and_bad_ports() {
        for bad in [
            "http://example.onion:",
            "https://example.onion:",
            "http://user@example.onion",
            "http://user:pass@127.0.0.1:8080",
            "http://127.0.0.1:",
            "http://127.0.0.1:0",
            "http://127.0.0.1:abc",
            "http://127.0.0.1:99999",
            "http://[::1]:",
            "http://[::1]:0",
            "http://[::1]:abc",
            "http://example.%6fnion",
            "http://example.onion\\x",
            "http://example\u{3002}onion",
            "http://[example.onion]",
        ] {
            assert!(
                normalize_base_host(bad).is_err(),
                "expected normalize_base_host({bad:?}) to fail"
            );
        }

        // Defense-in-depth: is_onion_host still catches trailing colon / userinfo.
        assert!(is_onion_host("http://example.onion:"));
        assert!(is_onion_host("http://user@example.onion"));
        assert!(check_onion_policy("http://example.onion:", false).is_err());

        // Valid hosts remain accepted.
        assert_eq!(
            normalize_base_host("http://127.0.0.1:8080/").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            normalize_base_host("http://[::1]:8080").unwrap(),
            "http://[::1]:8080"
        );
        assert_eq!(
            normalize_base_host("https://nulldrop.com").unwrap(),
            "https://nulldrop.com"
        );
    }

    #[test]
    fn sanitize_filename_strips_c1_bidi_and_rejects_trailing_space_reserved_stem() {
        assert_eq!(
            sanitize_filename("report\u{202E}fdp.exe"),
            Some("reportfdp.exe".to_string())
        );
        assert_eq!(
            sanitize_filename("hello\u{0085}\u{009B}world.txt"),
            Some("helloworld.txt".to_string())
        );
        assert_eq!(
            sanitize_filename("a\u{061C}\u{200E}\u{200F}\u{2066}\u{2069}b.pdf"),
            Some("ab.pdf".to_string())
        );
        assert_eq!(sanitize_filename("CON .txt"), None);
        assert_eq!(sanitize_filename("nul   .pdf"), None);
        assert_eq!(sanitize_filename("lpt1\t.bin"), None);
    }
}
