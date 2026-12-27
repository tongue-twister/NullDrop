//! Synchronous HTTP client over `ureq` (rustls + webpki-roots only, no proxy env vars).

use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use ureq::{Agent, AgentBuilder};

use crate::error::CliError;
use crate::url::{build_api_url, TorResolution};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(60);
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const TOR_CONNECT_TIMEOUT: Duration = Duration::from_secs(45);
const TOR_READ_TIMEOUT: Duration = Duration::from_secs(120);
const TOR_WRITE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RETRIES: usize = 3;
const MAX_RETRY_AFTER_SECS: u64 = 60;
const BACKOFF_MS: [u64; 3] = [500, 1000, 2000];

#[derive(Debug, Deserialize)]
struct ApiEnvelope<T> {
    data: Option<T>,
    error: Option<ApiErrorBody>,
}

#[derive(Debug, Deserialize)]
struct ApiErrorBody {
    code: String,
    message: String,
    #[serde(default)]
    expected_index: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct PowChallengeResponse {
    pub nonce: String,
    pub difficulty: u8,
    #[serde(default)]
    pub max_drop_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
struct CreateDropBody<'a> {
    pow: PowSolutionBody<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    license: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct PowSolutionBody<'a> {
    nonce: &'a str,
    counter: u64,
}

#[derive(Debug, Deserialize)]
pub struct CreateDropResponse {
    pub drop_id: String,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub max_batch_chunks: Option<u32>,
    #[serde(default)]
    pub licensed: Option<bool>,
    #[serde(default)]
    pub tier: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PutChunkResponse {
    #[serde(skip)]
    pub expires_at: Option<String>,
}

#[derive(Debug)]
pub enum PutChunkOutcome {
    Ok(PutChunkResponse),
    OutOfOrder { expected_index: Option<u32> },
}

#[derive(Debug)]
pub enum PutChunkBatchOutcome {
    Ok(PutChunkResponse),
    OutOfOrder {
        expected_index: Option<u32>,
        retried: bool,
    },
    DropFinalized {
        expires_at: Option<String>,
        retried: bool,
    },
}

#[derive(Debug)]
pub struct GetChunkResponse {
    pub bytes: Vec<u8>,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct ClaimDropResponse {
    pub expires_at: String,
    pub chunk_count: u64,
    pub total_ciphertext_bytes: u64,
    #[serde(default)]
    pub max_batch_chunks: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct DeleteDropResponse {
    pub deleted: bool,
}

pub struct RelayHttpClient {
    agent: Agent,
    base_host: String,
    tor_proxy: Option<String>,
}

impl RelayHttpClient {
    pub fn new(base_host: String, resolution: TorResolution) -> Result<Self, CliError> {
        let tor_proxy = match resolution {
            TorResolution::Explicit(proxy) => Some(proxy),
            TorResolution::Direct => None,
            TorResolution::Auto(Some(proxy)) => {
                let display_addr = proxy.strip_prefix("socks5h://").unwrap_or(&proxy);
                eprintln!("Tor proxy detected at {display_addr}. Routing through Tor.");
                Some(proxy)
            }
            TorResolution::Auto(None) => {
                eprintln!(
                    "\u{26a0} Tor not detected. Direct connection (relay sees your IP).\n  Install Tor or pass --tor-proxy. Pass --no-tor to silence."
                );
                None
            }
        };

        let (connect_t, read_t, write_t) = if tor_proxy.is_some() {
            (TOR_CONNECT_TIMEOUT, TOR_READ_TIMEOUT, TOR_WRITE_TIMEOUT)
        } else {
            (CONNECT_TIMEOUT, READ_TIMEOUT, WRITE_TIMEOUT)
        };
        let mut builder = AgentBuilder::new()
            .timeout_connect(connect_t)
            .timeout_read(read_t)
            .timeout_write(write_t)
            .redirects(0)
            .try_proxy_from_env(false);
        if let Some(ref proxy_url) = tor_proxy {
            // `tor_proxy` is already validated and normalized to `socks5h://<authority>`.
            // ureq 2.12's `Proxy::new` does not recognize the `socks5h://` spelling,
            // but maps `socks://` to `Proto::SOCKS5`, which passes hostnames via
            // `socks::TargetAddr::Domain` (ATYP=0x03, remote DNS over the proxy).
            let authority = proxy_url
                .strip_prefix("socks5h://")
                .ok_or_else(|| CliError::Usage("invalid Tor proxy scheme".to_string()))?;
            let ureq_proxy_url = format!("socks://{authority}");
            let proxy = ureq::Proxy::new(&ureq_proxy_url)
                .map_err(|_| CliError::Usage("invalid Tor proxy address".to_string()))?;
            builder = builder.proxy(proxy);
        }
        let agent = builder.build();
        Ok(Self {
            agent,
            base_host,
            tor_proxy,
        })
    }

    pub fn is_tor_active(&self) -> bool {
        self.tor_proxy.is_some()
    }

    fn format_transport_error(&self, err: &ureq::Transport) -> CliError {
        if let Some(ref proxy) = self.tor_proxy {
            CliError::Network(format!("Tor proxy unreachable ({proxy}): {}", err.kind()))
        } else {
            CliError::Network(format!("HTTP transport error: {}", err.kind()))
        }
    }

    pub fn post_pow_challenge(
        &self,
        interrupted: &AtomicBool,
    ) -> Result<PowChallengeResponse, CliError> {
        let url = build_api_url(&self.base_host, "/v1/pow/challenge")?;
        self.request_json_with_retry(
            || self.agent.post(&url).call().map_err(Box::new),
            false,
            interrupted,
        )
    }

    pub fn post_drops(
        &self,
        nonce: &str,
        counter: u64,
        ttl_secs: Option<u64>,
        license: Option<&str>,
        interrupted: &AtomicBool,
    ) -> Result<CreateDropResponse, CliError> {
        let url = build_api_url(&self.base_host, "/v1/drops")?;
        let body_str = serde_json::to_string(&CreateDropBody {
            pow: PowSolutionBody { nonce, counter },
            ttl_secs,
            license,
        })
        .map_err(|e| CliError::General(format!("failed to serialize request: {e}")))?;

        self.request_json_with_retry(
            || {
                self.agent
                    .post(&url)
                    .set("Content-Type", "application/json")
                    .send_string(&body_str)
                    .map_err(Box::new)
            },
            false,
            interrupted,
        )
    }

    pub fn put_chunk(
        &self,
        drop_id: &str,
        index: u32,
        bytes: &[u8],
        is_final: bool,
        interrupted: &AtomicBool,
    ) -> Result<PutChunkOutcome, CliError> {
        let suffix = if is_final { "?final=true" } else { "" };
        let path = format!("/v1/drops/{drop_id}/chunks/{index}{suffix}");
        let url = build_api_url(&self.base_host, &path)?;

        let mut attempt = 0usize;
        loop {
            if interrupted.load(Ordering::SeqCst) {
                return Err(CliError::Interrupted);
            }
            match self
                .agent
                .put(&url)
                .set("Content-Type", "application/octet-stream")
                .send_bytes(bytes)
            {
                Ok(resp) => {
                    if (300..=399).contains(&resp.status()) {
                        return Err(CliError::Network(format!(
                            "unexpected HTTP redirect ({})",
                            resp.status()
                        )));
                    }
                    let header_expires_at = resp
                        .header("X-Drop-Expires-At")
                        .map(|v| v.trim().to_string())
                        .filter(|v| !v.is_empty());
                    let body = resp
                        .into_string()
                        .map_err(|e| CliError::Network(format!("failed to read response: {e}")))?;
                    let env: ApiEnvelope<PutChunkResponse> =
                        serde_json::from_str(&body).map_err(|_| {
                            CliError::General("relay returned malformed JSON response".to_string())
                        })?;
                    let mut data = env.data.ok_or_else(|| {
                        CliError::General("relay returned empty data envelope".to_string())
                    })?;
                    data.expires_at = header_expires_at;
                    return Ok(PutChunkOutcome::Ok(data));
                }
                Err(ureq::Error::Status(status, resp)) => {
                    let retry_after = parse_retry_after(&resp);
                    let (code, message, expected_index) = parse_error_envelope(status, resp);
                    if status == 409 && code == "CHUNK_OUT_OF_ORDER" {
                        return Ok(PutChunkOutcome::OutOfOrder { expected_index });
                    }
                    if status == 429 && attempt < MAX_RETRIES {
                        let wait = retry_after.unwrap_or(1).min(MAX_RETRY_AFTER_SECS);
                        sleep_interruptible(Duration::from_secs(wait), interrupted)?;
                        attempt += 1;
                        continue;
                    }
                    if (500..=599).contains(&status) && attempt < MAX_RETRIES {
                        sleep_interruptible(
                            Duration::from_millis(BACKOFF_MS[attempt]),
                            interrupted,
                        )?;
                        attempt += 1;
                        continue;
                    }
                    return Err(CliError::from_relay_status(status, code, message));
                }
                Err(ureq::Error::Transport(t)) => {
                    let proxy_failed = matches!(t.kind(), ureq::ErrorKind::ProxyConnect);
                    if !proxy_failed && attempt < MAX_RETRIES && !interrupted.load(Ordering::SeqCst)
                    {
                        sleep_interruptible(
                            Duration::from_millis(BACKOFF_MS[attempt]),
                            interrupted,
                        )?;
                        attempt += 1;
                        continue;
                    }
                    if interrupted.load(Ordering::SeqCst) {
                        return Err(CliError::Interrupted);
                    }
                    return Err(self.format_transport_error(&t));
                }
            }
        }
    }

    pub fn batch_put_chunks(
        &self,
        drop_id: &str,
        start: u32,
        count: u32,
        bytes: &[u8],
        is_final: bool,
        interrupted: &AtomicBool,
    ) -> Result<PutChunkBatchOutcome, CliError> {
        let final_param = if is_final { "&final=true" } else { "" };
        let path = format!("/v1/drops/{drop_id}/chunks?start={start}&count={count}{final_param}");
        let url = build_api_url(&self.base_host, &path)?;

        let mut attempt = 0usize;
        loop {
            if interrupted.load(Ordering::SeqCst) {
                return Err(CliError::Interrupted);
            }
            match self
                .agent
                .put(&url)
                .set("Content-Type", "application/octet-stream")
                .send_bytes(bytes)
            {
                Ok(resp) => {
                    if (300..=399).contains(&resp.status()) {
                        return Err(CliError::Network(format!(
                            "unexpected HTTP redirect ({})",
                            resp.status()
                        )));
                    }
                    let header_expires_at = resp
                        .header("X-Drop-Expires-At")
                        .map(|v| v.trim().to_string())
                        .filter(|v| !v.is_empty());
                    let body = resp
                        .into_string()
                        .map_err(|e| CliError::Network(format!("failed to read response: {e}")))?;
                    let env: ApiEnvelope<PutChunkResponse> =
                        serde_json::from_str(&body).map_err(|_| {
                            CliError::General("relay returned malformed JSON response".to_string())
                        })?;
                    let mut data = env.data.ok_or_else(|| {
                        CliError::General("relay returned empty data envelope".to_string())
                    })?;
                    data.expires_at = header_expires_at;
                    return Ok(PutChunkBatchOutcome::Ok(data));
                }
                Err(ureq::Error::Status(status, resp)) => {
                    let retry_after = parse_retry_after(&resp);
                    let header_expires_at = resp
                        .header("X-Drop-Expires-At")
                        .map(|v| v.trim().to_string())
                        .filter(|v| !v.is_empty());
                    let (code, message, expected_index) = parse_error_envelope(status, resp);
                    let retried = attempt > 0;
                    if status == 409 && code == "CHUNK_OUT_OF_ORDER" {
                        return Ok(PutChunkBatchOutcome::OutOfOrder {
                            expected_index,
                            retried,
                        });
                    }
                    if status == 409 && code == "DROP_FINALIZED" {
                        return Ok(PutChunkBatchOutcome::DropFinalized {
                            expires_at: header_expires_at,
                            retried,
                        });
                    }
                    if status == 429 && attempt < MAX_RETRIES {
                        let wait = retry_after.unwrap_or(1).min(MAX_RETRY_AFTER_SECS);
                        sleep_interruptible(Duration::from_secs(wait), interrupted)?;
                        attempt += 1;
                        continue;
                    }
                    if (500..=599).contains(&status) && attempt < MAX_RETRIES {
                        sleep_interruptible(
                            Duration::from_millis(BACKOFF_MS[attempt]),
                            interrupted,
                        )?;
                        attempt += 1;
                        continue;
                    }
                    return Err(CliError::from_relay_status(status, code, message));
                }
                Err(ureq::Error::Transport(t)) => {
                    let proxy_failed = matches!(t.kind(), ureq::ErrorKind::ProxyConnect);
                    if !proxy_failed && attempt < MAX_RETRIES && !interrupted.load(Ordering::SeqCst)
                    {
                        sleep_interruptible(
                            Duration::from_millis(BACKOFF_MS[attempt]),
                            interrupted,
                        )?;
                        attempt += 1;
                        continue;
                    }
                    if interrupted.load(Ordering::SeqCst) {
                        return Err(CliError::Interrupted);
                    }
                    return Err(self.format_transport_error(&t));
                }
            }
        }
    }

    pub fn post_claim(
        &self,
        drop_id: &str,
        interrupted: &AtomicBool,
    ) -> Result<ClaimDropResponse, CliError> {
        let path = format!("/v1/drops/{drop_id}/claim");
        let url = build_api_url(&self.base_host, &path)?;
        self.request_json_with_retry(
            || self.agent.post(&url).call().map_err(Box::new),
            false,
            interrupted,
        )
    }

    pub fn get_chunk(
        &self,
        drop_id: &str,
        index: u32,
        interrupted: &AtomicBool,
    ) -> Result<GetChunkResponse, CliError> {
        let path = format!("/v1/drops/{drop_id}/chunks/{index}");
        let url = build_api_url(&self.base_host, &path)?;

        let mut attempt = 0usize;
        loop {
            if interrupted.load(Ordering::SeqCst) {
                return Err(CliError::Interrupted);
            }
            match self.agent.get(&url).call() {
                Ok(resp) => {
                    if (300..=399).contains(&resp.status()) {
                        return Err(CliError::Network(format!(
                            "unexpected HTTP redirect ({})",
                            resp.status()
                        )));
                    }
                    let expires_at = parse_drop_expires_at(&resp);
                    let mut buf = Vec::new();
                    let mut reader = resp.into_reader().take(65_592 + 1);
                    reader
                        .read_to_end(&mut buf)
                        .map_err(|e| CliError::Network(format!("failed to read chunk: {e}")))?;
                    return Ok(GetChunkResponse {
                        bytes: buf,
                        expires_at,
                    });
                }
                Err(ureq::Error::Status(status, resp)) => {
                    let retry_after = parse_retry_after(&resp);
                    let (code, message, _) = parse_error_envelope(status, resp);
                    if status == 429 && attempt < MAX_RETRIES {
                        let wait = retry_after.unwrap_or(1).min(MAX_RETRY_AFTER_SECS);
                        sleep_interruptible(Duration::from_secs(wait), interrupted)?;
                        attempt += 1;
                        continue;
                    }
                    if (500..=599).contains(&status) && attempt < MAX_RETRIES {
                        sleep_interruptible(
                            Duration::from_millis(BACKOFF_MS[attempt]),
                            interrupted,
                        )?;
                        attempt += 1;
                        continue;
                    }
                    return Err(CliError::from_relay_status(status, code, message));
                }
                Err(ureq::Error::Transport(t)) => {
                    let proxy_failed = matches!(t.kind(), ureq::ErrorKind::ProxyConnect);
                    if !proxy_failed && attempt < MAX_RETRIES && !interrupted.load(Ordering::SeqCst)
                    {
                        sleep_interruptible(
                            Duration::from_millis(BACKOFF_MS[attempt]),
                            interrupted,
                        )?;
                        attempt += 1;
                        continue;
                    }
                    if interrupted.load(Ordering::SeqCst) {
                        return Err(CliError::Interrupted);
                    }
                    return Err(self.format_transport_error(&t));
                }
            }
        }
    }

    pub fn batch_get_chunks(
        &self,
        drop_id: &str,
        start: u32,
        count: u32,
        interrupted: &AtomicBool,
    ) -> Result<GetChunkResponse, CliError> {
        let path = format!("/v1/drops/{drop_id}/chunks?start={start}&count={count}");
        let url = build_api_url(&self.base_host, &path)?;
        let max_body = (count as usize)
            .saturating_mul(4 + 65_592)
            .saturating_add(4);

        let mut attempt = 0usize;
        loop {
            if interrupted.load(Ordering::SeqCst) {
                return Err(CliError::Interrupted);
            }
            match self.agent.get(&url).call() {
                Ok(resp) => {
                    if (300..=399).contains(&resp.status()) {
                        return Err(CliError::Network(format!(
                            "unexpected HTTP redirect ({})",
                            resp.status()
                        )));
                    }
                    let expires_at = parse_drop_expires_at(&resp);
                    let mut buf = Vec::new();
                    let mut reader = resp.into_reader().take((max_body as u64) + 1);
                    reader
                        .read_to_end(&mut buf)
                        .map_err(|e| CliError::Network(format!("failed to read batch: {e}")))?;
                    if buf.len() > max_body {
                        return Err(CliError::General(
                            "relay returned oversized batch response".to_string(),
                        ));
                    }
                    return Ok(GetChunkResponse {
                        bytes: buf,
                        expires_at,
                    });
                }
                Err(ureq::Error::Status(status, resp)) => {
                    let retry_after = parse_retry_after(&resp);
                    let (code, message, _) = parse_error_envelope(status, resp);
                    if status == 429 && attempt < MAX_RETRIES {
                        let wait = retry_after.unwrap_or(1).min(MAX_RETRY_AFTER_SECS);
                        sleep_interruptible(Duration::from_secs(wait), interrupted)?;
                        attempt += 1;
                        continue;
                    }
                    if (500..=599).contains(&status) && attempt < MAX_RETRIES {
                        sleep_interruptible(
                            Duration::from_millis(BACKOFF_MS[attempt]),
                            interrupted,
                        )?;
                        attempt += 1;
                        continue;
                    }
                    return Err(CliError::from_relay_status(status, code, message));
                }
                Err(ureq::Error::Transport(t)) => {
                    let proxy_failed = matches!(t.kind(), ureq::ErrorKind::ProxyConnect);
                    if !proxy_failed && attempt < MAX_RETRIES && !interrupted.load(Ordering::SeqCst)
                    {
                        sleep_interruptible(
                            Duration::from_millis(BACKOFF_MS[attempt]),
                            interrupted,
                        )?;
                        attempt += 1;
                        continue;
                    }
                    if interrupted.load(Ordering::SeqCst) {
                        return Err(CliError::Interrupted);
                    }
                    return Err(self.format_transport_error(&t));
                }
            }
        }
    }

    pub fn delete_drop(
        &self,
        drop_id: &str,
        interrupted: &AtomicBool,
    ) -> Result<DeleteDropResponse, CliError> {
        let path = format!("/v1/drops/{drop_id}");
        let url = build_api_url(&self.base_host, &path)?;
        self.request_json_with_retry(
            || self.agent.delete(&url).call().map_err(Box::new),
            false,
            interrupted,
        )
    }

    fn request_json_with_retry<T, F>(
        &self,
        mut send_fn: F,
        retry_transient_transport_and_5xx: bool,
        interrupted: &AtomicBool,
    ) -> Result<T, CliError>
    where
        T: DeserializeOwned,
        F: FnMut() -> Result<ureq::Response, Box<ureq::Error>>,
    {
        let mut attempt = 0usize;
        loop {
            if interrupted.load(Ordering::SeqCst) {
                return Err(CliError::Interrupted);
            }
            match send_fn().map_err(|e| *e) {
                Ok(resp) => {
                    if (300..=399).contains(&resp.status()) {
                        return Err(CliError::Network(format!(
                            "unexpected HTTP redirect ({})",
                            resp.status()
                        )));
                    }
                    let body = resp
                        .into_string()
                        .map_err(|e| CliError::Network(format!("failed to read response: {e}")))?;
                    let env: ApiEnvelope<T> = serde_json::from_str(&body).map_err(|_| {
                        CliError::General("relay returned malformed JSON response".to_string())
                    })?;
                    return env.data.ok_or_else(|| {
                        CliError::General("relay returned empty data envelope".to_string())
                    });
                }
                Err(ureq::Error::Status(status, resp)) => {
                    let retry_after = parse_retry_after(&resp);
                    let (code, message, _) = parse_error_envelope(status, resp);
                    if status == 429 && attempt < MAX_RETRIES {
                        let wait = retry_after.unwrap_or(1).min(MAX_RETRY_AFTER_SECS);
                        sleep_interruptible(Duration::from_secs(wait), interrupted)?;
                        attempt += 1;
                        continue;
                    }
                    if retry_transient_transport_and_5xx
                        && (500..=599).contains(&status)
                        && attempt < MAX_RETRIES
                    {
                        sleep_interruptible(
                            Duration::from_millis(BACKOFF_MS[attempt]),
                            interrupted,
                        )?;
                        attempt += 1;
                        continue;
                    }
                    return Err(CliError::from_relay_status(status, code, message));
                }
                Err(ureq::Error::Transport(t)) => {
                    let proxy_failed = matches!(t.kind(), ureq::ErrorKind::ProxyConnect);
                    if !proxy_failed
                        && retry_transient_transport_and_5xx
                        && attempt < MAX_RETRIES
                        && !interrupted.load(Ordering::SeqCst)
                    {
                        sleep_interruptible(
                            Duration::from_millis(BACKOFF_MS[attempt]),
                            interrupted,
                        )?;
                        attempt += 1;
                        continue;
                    }
                    if interrupted.load(Ordering::SeqCst) {
                        return Err(CliError::Interrupted);
                    }
                    return Err(self.format_transport_error(&t));
                }
            }
        }
    }
}

fn parse_retry_after(resp: &ureq::Response) -> Option<u64> {
    resp.header("Retry-After")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
}

fn parse_drop_expires_at(resp: &ureq::Response) -> Option<i64> {
    resp.header("X-Drop-Expires-At")
        .and_then(|v| OffsetDateTime::parse(v.trim(), &Rfc3339).ok())
        .map(|dt| dt.unix_timestamp())
}

fn parse_error_envelope(status: u16, resp: ureq::Response) -> (String, String, Option<u32>) {
    if let Ok(body) = resp.into_string() {
        if let Ok(env) = serde_json::from_str::<ApiEnvelope<serde_json::Value>>(&body) {
            if let Some(err) = env.error {
                return (
                    crate::error::sanitize_untrusted_text(&err.code),
                    crate::error::sanitize_untrusted_text(&err.message),
                    err.expected_index,
                );
            }
        }
    }
    let fallback_code = if status >= 500 {
        "INTERNAL_ERROR"
    } else {
        "BAD_REQUEST"
    };
    (fallback_code.to_string(), format!("HTTP {status}"), None)
}

fn sleep_interruptible(dur: Duration, interrupted: &AtomicBool) -> Result<(), CliError> {
    let step = Duration::from_millis(100);
    let mut remaining = dur;
    while !remaining.is_zero() {
        if interrupted.load(Ordering::SeqCst) {
            return Err(CliError::Interrupted);
        }
        let nap = remaining.min(step);
        thread::sleep(nap);
        remaining = remaining.saturating_sub(nap);
    }
    Ok(())
}
