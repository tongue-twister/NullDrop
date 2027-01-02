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
use crate::url::{build_api_url, normalize_base_host, TorResolution};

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
#[allow(dead_code)]
pub struct CapabilitiesResponse {
    pub require_license: bool,
    pub free_max_ttl_secs: u64,
    pub licensed_max_ttl_secs: u64,
    pub max_drop_bytes: u64,
    pub max_total_bytes: u64,
    pub max_batch_chunks: u32,
    #[serde(default)]
    pub credits_enabled: bool,
    #[serde(default = "default_credit_unit_bytes")]
    pub credit_unit_bytes: u64,
    #[serde(default)]
    pub max_credits_per_drop: u32,
    #[serde(default = "default_credit_ttl_long_multiplier")]
    pub credit_ttl_long_multiplier: u32,
}

fn default_credit_unit_bytes() -> u64 {
    1_073_741_824
}

fn default_credit_ttl_long_multiplier() -> u32 {
    2
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct RelayEpochKeyView {
    pub kid: String,
    pub spki_sha256: String,
    pub expires_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreditEpochsResponse {
    pub epochs: Vec<RelayEpochKeyView>,
}

#[derive(Debug, Serialize)]
struct AttachCreditsBody<'a> {
    credits: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    epoch_cert: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
pub struct AttachCreditsResponse {
    pub credits_attached: u32,
    pub max_drop_bytes: u64,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    credits: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    epoch_cert: Option<&'a str>,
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

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct VendingTierView {
    pub id: String,
    pub label: String,
    pub price_cents: u64,
    pub currency: String,
    #[serde(default = "default_vending_tier_credits")]
    pub credits: u32,
    pub max_drop_bytes: u64,
    pub max_ttl_secs: u64,
    pub valid_days: u64,
}

fn default_vending_tier_credits() -> u32 {
    1
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct VendingTiersResponse {
    pub tiers: Vec<VendingTierView>,
    pub provider: String,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct VendingEpochView {
    pub kid: String,
    pub expires_at: String,
    pub rsa_spki_b64: String,
    pub spki_sha256: String,
    pub cert: String,
}

#[derive(Debug, Deserialize)]
pub struct VendingEpochsResponse {
    pub epochs: Vec<VendingEpochView>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct VendingCheckoutResponse {
    pub invoice_id: String,
    pub claim_secret: String,
    pub checkout_url: String,
    pub expires_at: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct VendingOrderResponse {
    pub invoice_id: String,
    pub tier: String,
    #[serde(default = "default_vending_tier_credits")]
    pub units: u32,
    pub status: String,
    pub expires_at: String,
}

#[derive(Debug, Deserialize)]
pub struct VendingMintResponse {
    pub kid: String,
    pub epoch_cert: String,
    pub blind_signatures: Vec<String>,
}

pub fn normalize_vending_base_host(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    if trimmed.contains('#') || trimmed.contains('?') {
        return Err(CliError::Usage(
            "vending URL must not contain a query string or fragment".to_string(),
        ));
    }
    let no_slash = trimmed.trim_end_matches('/');
    let stripped = no_slash.strip_suffix("/buy").unwrap_or(no_slash);
    normalize_base_host(stripped)
}

fn build_ureq_agent(resolution: TorResolution) -> Result<(Agent, Option<String>), CliError> {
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
        let authority = proxy_url
            .strip_prefix("socks5h://")
            .ok_or_else(|| CliError::Usage("invalid Tor proxy scheme".to_string()))?;
        let ureq_proxy_url = format!("socks://{authority}");
        let proxy = ureq::Proxy::new(&ureq_proxy_url)
            .map_err(|_| CliError::Usage("invalid Tor proxy address".to_string()))?;
        builder = builder.proxy(proxy);
    }
    Ok((builder.build(), tor_proxy))
}

pub struct RelayHttpClient {
    agent: Agent,
    base_host: String,
    tor_proxy: Option<String>,
}

impl RelayHttpClient {
    pub fn new(base_host: String, resolution: TorResolution) -> Result<Self, CliError> {
        let (agent, tor_proxy) = build_ureq_agent(resolution)?;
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

    pub fn get_capabilities(
        &self,
        interrupted: &AtomicBool,
    ) -> Result<CapabilitiesResponse, CliError> {
        let url = build_api_url(&self.base_host, "/v1/capabilities")?;
        self.request_json_with_retry(
            || self.agent.get(&url).call().map_err(Box::new),
            true,
            interrupted,
        )
    }

    pub fn get_credit_epochs(
        &self,
        interrupted: &AtomicBool,
    ) -> Result<CreditEpochsResponse, CliError> {
        let url = build_api_url(&self.base_host, "/v1/credits/epochs")?;
        self.request_json_with_retry(
            || self.agent.get(&url).call().map_err(Box::new),
            true,
            interrupted,
        )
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

    #[allow(clippy::too_many_arguments)]
    pub fn post_drops(
        &self,
        nonce: &str,
        counter: u64,
        ttl_secs: Option<u64>,
        license: Option<&str>,
        credits: Option<&[String]>,
        epoch_cert: Option<&str>,
        interrupted: &AtomicBool,
    ) -> Result<CreateDropResponse, CliError> {
        let url = build_api_url(&self.base_host, "/v1/drops")?;
        let body_str = serde_json::to_string(&CreateDropBody {
            pow: PowSolutionBody { nonce, counter },
            ttl_secs,
            license,
            credits,
            epoch_cert,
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

    pub fn post_drop_credits(
        &self,
        drop_id: &str,
        credits: &[String],
        epoch_cert: Option<&str>,
        interrupted: &AtomicBool,
    ) -> Result<AttachCreditsResponse, CliError> {
        let path = format!("/v1/drops/{drop_id}/credits");
        let url = build_api_url(&self.base_host, &path)?;
        let body_str = serde_json::to_string(&AttachCreditsBody {
            credits,
            epoch_cert,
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
            true,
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
        send_fn: F,
        retry_transient_transport_and_5xx: bool,
        interrupted: &AtomicBool,
    ) -> Result<T, CliError>
    where
        T: DeserializeOwned,
        F: FnMut() -> Result<ureq::Response, Box<ureq::Error>>,
    {
        request_json_with_retry_impl(
            self.tor_proxy.as_deref(),
            send_fn,
            retry_transient_transport_and_5xx,
            interrupted,
        )
    }
}

pub struct VendingHttpClient {
    agent: Agent,
    base_host: String,
    tor_proxy: Option<String>,
}

#[derive(Debug, Serialize)]
struct CheckoutBody<'a> {
    tier: &'a str,
}

#[derive(Debug, Serialize)]
struct MintBody<'a> {
    kid: &'a str,
    blinded_messages: &'a [String],
}

fn validate_invoice_id(invoice_id: &str) -> Result<(), CliError> {
    if invoice_id.is_empty()
        || invoice_id.len() > 128
        || invoice_id.contains(['/', '\\', '?', '#'])
        || invoice_id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CliError::Usage("invalid invoice_id".to_string()));
    }
    Ok(())
}

impl VendingHttpClient {
    pub fn new(base_host: String, resolution: TorResolution) -> Result<Self, CliError> {
        let (agent, tor_proxy) = build_ureq_agent(resolution)?;
        Ok(Self {
            agent,
            base_host,
            tor_proxy,
        })
    }

    pub fn get_tiers(&self, interrupted: &AtomicBool) -> Result<VendingTiersResponse, CliError> {
        let url = build_api_url(&self.base_host, "/buy/tiers")?;
        request_json_with_retry_impl(
            self.tor_proxy.as_deref(),
            || self.agent.get(&url).call().map_err(Box::new),
            true,
            interrupted,
        )
    }

    pub fn get_epochs(&self, interrupted: &AtomicBool) -> Result<VendingEpochsResponse, CliError> {
        let url = build_api_url(&self.base_host, "/buy/epochs")?;
        request_json_with_retry_impl(
            self.tor_proxy.as_deref(),
            || self.agent.get(&url).call().map_err(Box::new),
            true,
            interrupted,
        )
    }

    pub fn post_checkout(
        &self,
        tier: &str,
        interrupted: &AtomicBool,
    ) -> Result<VendingCheckoutResponse, CliError> {
        let url = build_api_url(&self.base_host, "/buy/checkout")?;
        let body_str = serde_json::to_string(&CheckoutBody { tier })
            .map_err(|e| CliError::General(format!("failed to serialize request: {e}")))?;
        request_json_with_retry_impl(
            self.tor_proxy.as_deref(),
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

    pub fn get_order(
        &self,
        invoice_id: &str,
        claim_secret: &str,
        interrupted: &AtomicBool,
    ) -> Result<VendingOrderResponse, CliError> {
        validate_invoice_id(invoice_id)?;
        let path = format!("/buy/orders/{invoice_id}");
        let url = build_api_url(&self.base_host, &path)?;
        let auth = zeroize::Zeroizing::new(format!("Bearer {claim_secret}"));
        request_json_with_retry_impl(
            self.tor_proxy.as_deref(),
            || {
                self.agent
                    .get(&url)
                    .set("Authorization", &auth)
                    .call()
                    .map_err(Box::new)
            },
            true,
            interrupted,
        )
    }

    pub fn post_mint(
        &self,
        invoice_id: &str,
        claim_secret: &str,
        kid: &str,
        blinded_messages: &[String],
        interrupted: &AtomicBool,
    ) -> Result<VendingMintResponse, CliError> {
        validate_invoice_id(invoice_id)?;
        let path = format!("/buy/orders/{invoice_id}/mint");
        let url = build_api_url(&self.base_host, &path)?;
        let auth = zeroize::Zeroizing::new(format!("Bearer {claim_secret}"));
        let body_str = serde_json::to_string(&MintBody {
            kid,
            blinded_messages,
        })
        .map_err(|e| CliError::General(format!("failed to serialize request: {e}")))?;
        request_json_with_retry_impl(
            self.tor_proxy.as_deref(),
            || {
                self.agent
                    .post(&url)
                    .set("Authorization", &auth)
                    .set("Content-Type", "application/json")
                    .send_string(&body_str)
                    .map_err(Box::new)
            },
            true,
            interrupted,
        )
    }
}

fn request_json_with_retry_impl<T, F>(
    tor_proxy: Option<&str>,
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
                    CliError::General("server returned malformed JSON response".to_string())
                })?;
                return env.data.ok_or_else(|| {
                    CliError::General("server returned empty data envelope".to_string())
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
                    sleep_interruptible(Duration::from_millis(BACKOFF_MS[attempt]), interrupted)?;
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
                    sleep_interruptible(Duration::from_millis(BACKOFF_MS[attempt]), interrupted)?;
                    attempt += 1;
                    continue;
                }
                if interrupted.load(Ordering::SeqCst) {
                    return Err(CliError::Interrupted);
                }
                return Err(if let Some(proxy) = tor_proxy {
                    CliError::Network(format!("Tor proxy unreachable ({proxy}): {}", t.kind()))
                } else {
                    CliError::Network(format!("HTTP transport error: {}", t.kind()))
                });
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
