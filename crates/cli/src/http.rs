//! Synchronous HTTP client over `ureq` (rustls + webpki-roots only, no proxy env vars).

use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use ureq::{Agent, AgentBuilder};

use crate::error::CliError;
use crate::url::build_api_url;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(60);
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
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
}

#[derive(Debug, Deserialize)]
pub struct PowChallengeResponse {
    pub nonce: String,
    pub difficulty: u8,
}

#[derive(Debug, Serialize)]
struct CreateDropBody<'a> {
    pow: PowSolutionBody<'a>,
}

#[derive(Debug, Serialize)]
struct PowSolutionBody<'a> {
    nonce: &'a str,
    counter: u64,
}

#[derive(Debug, Deserialize)]
pub struct CreateDropResponse {
    pub drop_id: String,
}

#[derive(Debug, Deserialize)]
pub struct PutChunkResponse {}

#[derive(Debug, Deserialize)]
pub struct ClaimDropResponse {
    pub expires_at: String,
    pub chunk_count: u64,
    pub total_ciphertext_bytes: u64,
}

#[derive(Debug, Deserialize)]
pub struct DeleteDropResponse {
    pub deleted: bool,
}

pub struct RelayHttpClient {
    agent: Agent,
    base_host: String,
}

impl RelayHttpClient {
    pub fn new(base_host: String) -> Self {
        let agent = AgentBuilder::new()
            .timeout_connect(CONNECT_TIMEOUT)
            .timeout_read(READ_TIMEOUT)
            .timeout_write(WRITE_TIMEOUT)
            .redirects(0)
            .try_proxy_from_env(false)
            .build();
        Self { agent, base_host }
    }

    pub fn post_pow_challenge(
        &self,
        interrupted: &AtomicBool,
    ) -> Result<PowChallengeResponse, CliError> {
        let url = build_api_url(&self.base_host, "/v1/pow/challenge")?;
        self.request_json_with_retry(|| self.agent.post(&url).call(), false, interrupted)
    }

    pub fn post_drops(
        &self,
        nonce: &str,
        counter: u64,
        interrupted: &AtomicBool,
    ) -> Result<CreateDropResponse, CliError> {
        let url = build_api_url(&self.base_host, "/v1/drops")?;
        let body_str = serde_json::to_string(&CreateDropBody {
            pow: PowSolutionBody { nonce, counter },
        })
        .map_err(|e| CliError::General(format!("failed to serialize request: {e}")))?;

        self.request_json_with_retry(
            || {
                self.agent
                    .post(&url)
                    .set("Content-Type", "application/json")
                    .send_string(&body_str)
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
    ) -> Result<PutChunkResponse, CliError> {
        let suffix = if is_final { "?final=true" } else { "" };
        let path = format!("/v1/drops/{drop_id}/chunks/{index}{suffix}");
        let url = build_api_url(&self.base_host, &path)?;

        self.request_json_with_retry(
            || {
                self.agent
                    .put(&url)
                    .set("Content-Type", "application/octet-stream")
                    .send_bytes(bytes)
            },
            true,
            interrupted,
        )
    }

    pub fn post_claim(
        &self,
        drop_id: &str,
        interrupted: &AtomicBool,
    ) -> Result<ClaimDropResponse, CliError> {
        let path = format!("/v1/drops/{drop_id}/claim");
        let url = build_api_url(&self.base_host, &path)?;
        self.request_json_with_retry(|| self.agent.post(&url).call(), false, interrupted)
    }

    pub fn get_chunk(
        &self,
        drop_id: &str,
        index: u32,
        interrupted: &AtomicBool,
    ) -> Result<Vec<u8>, CliError> {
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
                    let mut buf = Vec::new();
                    let mut reader = resp.into_reader().take(65_592 + 1);
                    reader
                        .read_to_end(&mut buf)
                        .map_err(|e| CliError::Network(format!("failed to read chunk: {e}")))?;
                    return Ok(buf);
                }
                Err(ureq::Error::Status(status, resp)) => {
                    let retry_after = parse_retry_after(&resp);
                    let (code, message) = parse_error_envelope(status, resp);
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
                    if attempt < MAX_RETRIES && !interrupted.load(Ordering::SeqCst) {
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
                    return Err(CliError::Network(format!(
                        "HTTP transport error: {}",
                        t.kind()
                    )));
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
        self.request_json_with_retry(|| self.agent.delete(&url).call(), false, interrupted)
    }

    fn request_json_with_retry<T, F>(
        &self,
        mut send_fn: F,
        retry_transient_transport_and_5xx: bool,
        interrupted: &AtomicBool,
    ) -> Result<T, CliError>
    where
        T: DeserializeOwned,
        F: FnMut() -> Result<ureq::Response, ureq::Error>,
    {
        let mut attempt = 0usize;
        loop {
            if interrupted.load(Ordering::SeqCst) {
                return Err(CliError::Interrupted);
            }
            match send_fn() {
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
                    let (code, message) = parse_error_envelope(status, resp);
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
                    if retry_transient_transport_and_5xx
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
                    return Err(CliError::Network(format!(
                        "HTTP transport error: {}",
                        t.kind()
                    )));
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

fn parse_error_envelope(status: u16, resp: ureq::Response) -> (String, String) {
    if let Ok(body) = resp.into_string() {
        if let Ok(env) = serde_json::from_str::<ApiEnvelope<serde_json::Value>>(&body) {
            if let Some(err) = env.error {
                return (
                    crate::error::sanitize_untrusted_text(&err.code),
                    crate::error::sanitize_untrusted_text(&err.message),
                );
            }
        }
    }
    let fallback_code = if status >= 500 {
        "INTERNAL_ERROR"
    } else {
        "BAD_REQUEST"
    };
    (fallback_code.to_string(), format!("HTTP {status}"))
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
