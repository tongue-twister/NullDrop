//! Axum HTTP router and endpoint handlers (docs/API.md §3).
//!
//! Logging allowlist: event type, log_id, byte count, timestamp, status code.
//! Never log raw drop_id, db_key, peer IP, or chunk bytes.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use axum::Router;
use nulldrop_license::{
    decode_id_bytes, id_hash_hex, parse_rfc3339_unix, verify_blob, LicenseError,
};
use serde::{Deserialize, Serialize};

use crate::clock::{format_rfc3339, Clock};
use crate::config::{LicenseRuntimeConfig, RelayConfig, MAX_CHUNK_BYTES};
use crate::credits::{
    exact_purb_wire_v2, max_credits_for_drop_cap, max_units_for_drop_cap, parse_credit_token,
    ttl_multiplier_for_secs, verify_credit_signature, verify_epoch_cert, ParsedCredit,
    VerifiedCredit, VerifiedEpochKey, CREDIT_TTL_LONG_MULTIPLIER, CREDIT_UNIT_BYTES,
    MAX_CREDITS_PER_REQUEST,
};
use crate::error::{ApiError, EmptyMeta, Envelope, ErrorBody};
use crate::ids::parse_drop_id;
use crate::ratelimit::{BucketKind, RateLimiter};
use crate::store::{LicenseBurn, Store, SweepReport};

const MAX_CREDITS_BODY_BYTES: usize = 48 * 1024;
const CREDITS_BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct AppState {
    pub store: Arc<Store>,
    pub clock: Arc<dyn Clock>,
    pub rate_limiter: Arc<RateLimiter>,
    pub config: Arc<RelayConfig>,
    pub license_config: Arc<RwLock<LicenseRuntimeConfig>>,
    pub admin_config_lock: Arc<tokio::sync::Mutex<()>>,
    pub started_at: i64,
}

impl AppState {
    pub fn new(config: RelayConfig, clock: Arc<dyn Clock>) -> Result<Self, ApiError> {
        let store = Arc::new(Store::open(config.clone())?);
        let rate_limiter = Arc::new(RateLimiter::new_with_disabled(
            config.disable_ip_rate_limit,
        )?);
        let license_config = Arc::new(RwLock::new(LicenseRuntimeConfig::from_relay_config(
            &config,
        )));
        let admin_config_lock = Arc::new(tokio::sync::Mutex::new(()));
        let started_at = clock.now_secs();
        Ok(Self {
            store,
            clock,
            rate_limiter,
            config: Arc::new(config),
            license_config,
            admin_config_lock,
            started_at,
        })
    }

    pub fn sweep_expired(&self, now_secs: i64) -> Result<SweepReport, ApiError> {
        let report = self.store.sweep_expired(now_secs)?;
        self.rate_limiter.evict_idle(now_secs);
        Ok(report)
    }
}

pub fn build_router(state: AppState) -> Router {
    let web_source = state
        .config
        .web_dir
        .clone()
        .map(|dir| Arc::new(crate::web::FsSource::new(dir)) as Arc<dyn crate::web::WebSource>);
    build_router_with_web(state, web_source)
}

pub fn build_router_with_web(
    state: AppState,
    web_source: Option<Arc<dyn crate::web::WebSource>>,
) -> Router {
    let mut router = Router::new()
        .route(
            "/v1/status",
            get(get_status).fallback(method_not_allowed_fallback),
        )
        .route(
            "/v1/capabilities",
            get(get_capabilities).fallback(method_not_allowed_fallback),
        )
        .route(
            "/v1/credits/epochs",
            get(get_credit_epochs).fallback(method_not_allowed_fallback),
        )
        .route(
            "/v1/pow/challenge",
            post(post_pow_challenge).fallback(method_not_allowed_fallback),
        )
        .route(
            "/v1/drops",
            post(post_drops).fallback(method_not_allowed_fallback),
        )
        .route(
            "/v1/drops/:id/credits",
            post(post_drop_credits).fallback(method_not_allowed_fallback),
        )
        .route(
            "/v1/drops/:id/chunks",
            put(put_chunk_batch)
                .get(get_chunk_batch)
                .fallback(method_not_allowed_fallback),
        )
        .route(
            "/v1/drops/:id/chunks/:index",
            put(put_chunk)
                .get(get_chunk)
                .fallback(method_not_allowed_fallback),
        )
        .route(
            "/v1/drops/:id/claim",
            post(post_claim).fallback(method_not_allowed_fallback),
        )
        .route(
            "/v1/drops/:id",
            axum::routing::delete(delete_drop).fallback(method_not_allowed_fallback),
        )
        .nest("/admin", crate::admin::admin_router(state.clone()));

    if let Some(source) = web_source {
        let src_root = Arc::clone(&source);
        let src_drop = Arc::clone(&source);
        let src_assets = source;
        router = router
            .route(
                "/",
                any(move |req| crate::web::serve_spa_index(Arc::clone(&src_root), req)),
            )
            .route(
                "/d/:id",
                any(move |req| crate::web::serve_spa_index(Arc::clone(&src_drop), req)),
            )
            .route(
                "/assets/*path",
                any(move |req| crate::web::serve_web_asset(Arc::clone(&src_assets), req)),
            );
    }

    router
        .fallback(not_found_fallback)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::web::cors_and_cache_middleware,
        ))
        .with_state(state)
}

async fn not_found_fallback() -> ApiError {
    ApiError::DropNotFound
}

pub(crate) async fn method_not_allowed_fallback() -> Response {
    let body = Envelope::<serde_json::Value> {
        data: None,
        error: Some(ErrorBody {
            code: "BAD_REQUEST",
            message: "method not allowed".to_string(),
            expected_index: None,
        }),
        meta: EmptyMeta {},
    };
    (StatusCode::METHOD_NOT_ALLOWED, axum::Json(body)).into_response()
}

#[derive(Debug, Serialize)]
struct CapabilitiesResponse {
    require_license: bool,
    free_max_ttl_secs: u64,
    licensed_max_ttl_secs: u64,
    max_drop_bytes: u64,
    max_total_bytes: u64,
    max_batch_chunks: u32,
    admin_enabled: bool,
    admin_auth_required: bool,
    payment_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    payment_url: Option<String>,
    credits_enabled: bool,
    credit_unit_bytes: u64,
    max_credits_per_drop: u32,
    credit_ttl_long_multiplier: u32,
}

#[derive(Debug, Serialize)]
struct RelayEpochKeyView {
    kid: String,
    spki_sha256: String,
    expires_at: String,
}

#[derive(Debug, Serialize)]
struct CreditEpochsResponse {
    epochs: Vec<RelayEpochKeyView>,
}

#[derive(Debug, Serialize)]
struct PublicStatusResponse {
    version: &'static str,
    uptime_secs: u64,
    credits_enabled: bool,
    active_epochs: Vec<RelayEpochKeyView>,
}

#[derive(Debug, Deserialize)]
struct AttachCreditsRequest {
    credits: Vec<String>,
    #[serde(default)]
    epoch_cert: Option<String>,
}

#[derive(Debug, Serialize)]
struct AttachCreditsResponse {
    credits_attached: u32,
    max_drop_bytes: u64,
}

#[derive(Debug, Serialize)]
struct PowChallengeResponse {
    nonce: String,
    difficulty: u8,
    expires_at: String,
    max_drop_bytes: u64,
}

#[derive(Debug, Deserialize)]
struct CreateDropRequest {
    pow: PowSolution,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    license: Option<String>,
    #[serde(default)]
    credits: Option<Vec<String>>,
    #[serde(default)]
    epoch_cert: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PowSolution {
    nonce: String,
    counter: u64,
}

#[derive(Debug, Serialize)]
struct CreateDropResponse {
    drop_id: String,
    upload_url: String,
    expires_at: String,
    max_batch_chunks: u32,
    licensed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    tier: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PutChunkQuery {
    #[serde(rename = "final", default)]
    is_final: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct PutChunkBatchQuery {
    start: u32,
    count: u32,
    #[serde(rename = "final", default)]
    is_final: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct GetChunkBatchQuery {
    start: u32,
    count: u32,
}

#[derive(Debug, Serialize)]
struct PutChunkResponse {
    index: u32,
    bytes: usize,
    finalized: bool,
}

#[derive(Debug, Serialize)]
struct PutChunkBatchResponse {
    start: u32,
    count: u32,
    bytes: usize,
    finalized: bool,
}

#[derive(Debug, Serialize)]
struct ClaimResponse {
    download_url: String,
    expires_at: String,
    chunk_count: u64,
    total_ciphertext_bytes: u64,
    max_batch_chunks: u32,
}

#[derive(Debug, Serialize)]
struct DeleteResponse {
    deleted: bool,
}

pub(crate) fn extract_peer_ip(
    headers: &HeaderMap,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    trust_proxy: bool,
) -> IpAddr {
    if trust_proxy {
        if let Some(xff) = headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
        {
            if let Some(last) = xff.rsplit(',').next() {
                if let Ok(ip) = last.trim().parse::<IpAddr>() {
                    return ip;
                }
            }
        }
    }
    connect_info
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

async fn get_capabilities(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect_info: Option<ConnectInfo<SocketAddr>>,
) -> Response {
    let (require_license, licensed_max_ttl_secs, has_pubkey) = {
        let cfg = state
            .license_config
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let has_pk = cfg.license_pubkey.is_some();
        let max_ttl = if has_pk {
            cfg.licensed_max_ttl_secs
        } else {
            state.config.unclaimed_ttl_secs
        };
        (cfg.require_license, max_ttl, has_pk)
    };
    let payment_enabled = has_pubkey && state.config.payment_url.is_some();
    let payment_url = if payment_enabled {
        state.config.payment_url.clone()
    } else {
        None
    };
    let (admin_enabled, admin_auth_required) =
        crate::admin::is_admin_enabled_for_request(&state, &headers, connect_info);
    Envelope::ok(CapabilitiesResponse {
        require_license,
        free_max_ttl_secs: state.config.unclaimed_ttl_secs,
        licensed_max_ttl_secs,
        max_drop_bytes: state.config.max_drop_bytes,
        max_total_bytes: state.config.max_total_bytes,
        max_batch_chunks: state.config.max_batch_chunks,
        admin_enabled,
        admin_auth_required,
        payment_enabled,
        payment_url,
        credits_enabled: has_pubkey,
        credit_unit_bytes: CREDIT_UNIT_BYTES,
        max_credits_per_drop: max_credits_for_drop_cap(state.config.licensed_max_drop_bytes),
        credit_ttl_long_multiplier: CREDIT_TTL_LONG_MULTIPLIER,
    })
    .into_response()
}

async fn get_status(
    State(state): State<AppState>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let peer_ip = extract_peer_ip(&headers, connect_info, state.config.trust_proxy);
    if let Err(err) = state.rate_limiter.check(BucketKind::Control, peer_ip, now) {
        tracing::info!(event = "rate_limited", ts = now, status = 429u16);
        return Err(err);
    }

    let credits_enabled = state
        .license_config
        .read()
        .map(|cfg| cfg.license_pubkey.is_some())
        .unwrap_or(false);
    let store = Arc::clone(&state.store);
    let rows = tokio::task::spawn_blocking(move || store.list_epoch_keys())
        .await
        .map_err(|_| ApiError::Internal)??;
    let active_epochs = rows
        .into_iter()
        .filter(|k| k.expires_at > now)
        .map(|k| RelayEpochKeyView {
            kid: k.kid,
            spki_sha256: k.spki_sha256,
            expires_at: format_rfc3339(k.expires_at).unwrap_or_default(),
        })
        .collect();
    let uptime_secs = u64::try_from((now - state.started_at).max(0)).unwrap_or(0);

    Ok(Envelope::ok(PublicStatusResponse {
        version: env!("CARGO_PKG_VERSION"),
        uptime_secs,
        credits_enabled,
        active_epochs,
    })
    .into_response())
}

async fn get_credit_epochs(State(state): State<AppState>) -> Result<Response, ApiError> {
    let store = Arc::clone(&state.store);
    let rows = tokio::task::spawn_blocking(move || store.list_epoch_keys())
        .await
        .map_err(|_| ApiError::Internal)??;
    let epochs = rows
        .into_iter()
        .map(|k| RelayEpochKeyView {
            kid: k.kid,
            spki_sha256: k.spki_sha256,
            expires_at: format_rfc3339(k.expires_at).unwrap_or_default(),
        })
        .collect();
    Ok(Envelope::ok(CreditEpochsResponse { epochs }).into_response())
}

/// Verify an optional `EpochKeyCert` and a batch of `ndc1.` credit tokens
/// completely BEFORE any DB write (Rule 10).
async fn verify_credits_batch(
    state: &AppState,
    credit_tokens: &[String],
    epoch_cert: Option<&str>,
    pubkey: [u8; 32],
    now: i64,
) -> Result<(Vec<VerifiedCredit>, Option<VerifiedEpochKey>), ApiError> {
    if credit_tokens.is_empty() || credit_tokens.len() > MAX_CREDITS_PER_REQUEST {
        return Err(ApiError::BadRequest(format!(
            "credits must contain between 1 and {MAX_CREDITS_PER_REQUEST} tokens"
        )));
    }

    let verified_cert = match epoch_cert {
        Some(cert) => Some(verify_epoch_cert(cert, &pubkey, now)?),
        None => None,
    };

    let mut parsed_list: Vec<ParsedCredit> = Vec::with_capacity(credit_tokens.len());
    let mut needed_kids: HashSet<String> = HashSet::new();
    for tok in credit_tokens {
        let parsed = parse_credit_token(tok)?;
        needed_kids.insert(parsed.kid.clone());
        parsed_list.push(parsed);
    }

    // Resolve RSA PKCS#1 keys (read-only DB lookup for any kid not supplied by epoch_cert).
    let mut key_map: HashMap<String, Vec<u8>> = HashMap::new();
    if let Some(ref ek) = verified_cert {
        key_map.insert(ek.kid.clone(), ek.pkcs1_der.clone());
    }
    let missing_kids: Vec<String> = needed_kids
        .into_iter()
        .filter(|k| !key_map.contains_key(k))
        .collect();
    if !missing_kids.is_empty() {
        let store = Arc::clone(&state.store);
        let fetched =
            tokio::task::spawn_blocking(move || -> Result<HashMap<String, Vec<u8>>, ApiError> {
                let mut m = HashMap::new();
                for kid in missing_kids {
                    if let Some(pinned) = store.get_epoch_key(&kid)? {
                        m.insert(kid, pinned.pkcs1_der);
                    }
                }
                Ok(m)
            })
            .await
            .map_err(|_| ApiError::Internal)??;
        key_map.extend(fetched);
    }

    // Verify ALL RSA-PSS-SHA384 signatures BEFORE any DB write, and reject in-batch duplicates.
    let mut verified_credits: Vec<VerifiedCredit> = Vec::with_capacity(parsed_list.len());
    let mut seen_nullifiers: HashSet<String> = HashSet::with_capacity(parsed_list.len());
    for parsed in &parsed_list {
        let Some(pkcs1_der) = key_map.get(&parsed.kid) else {
            return Err(ApiError::EpochUnknown);
        };
        let verified = verify_credit_signature(parsed, pkcs1_der, now)?;
        if !seen_nullifiers.insert(verified.nullifier.clone()) {
            return Err(ApiError::BadRequest(
                "duplicate credit token in request".to_string(),
            ));
        }
        verified_credits.push(verified);
    }

    Ok((verified_credits, verified_cert))
}

async fn post_drop_credits(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    path: Result<Path<String>, PathRejection>,
    body: Body,
) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let peer_ip = extract_peer_ip(&headers, connect_info, state.config.trust_proxy);
    if let Err(err) = state.rate_limiter.check(BucketKind::Credits, peer_ip, now) {
        tracing::info!(event = "rate_limited", ts = now, status = 429u16);
        return Err(err);
    }

    let Path(raw_id) =
        path.map_err(|_| ApiError::BadRequest("invalid path parameter".to_string()))?;
    let drop_key = parse_drop_id(&raw_id)?;

    let raw = tokio::time::timeout(
        CREDITS_BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, MAX_CREDITS_BODY_BYTES),
    )
    .await
    .map_err(|_| ApiError::BadRequest("request body read timed out".to_string()))?
    .map_err(|_| ApiError::BadRequest("request body exceeds 48 KiB limit".to_string()))?;

    let req: AttachCreditsRequest = serde_json::from_slice(&raw)
        .map_err(|_| ApiError::BadRequest("malformed JSON body".to_string()))?;

    let cfg_pubkey = {
        let lic_cfg = state
            .license_config
            .read()
            .map_err(|_| ApiError::Internal)?;
        lic_cfg.license_pubkey
    };
    let Some(pubkey) = cfg_pubkey else {
        return Err(ApiError::CreditInvalid(
            "relay has no license pubkey configured".to_string(),
        ));
    };

    let (verified_credits, verified_cert) =
        verify_credits_batch(&state, &req.credits, req.epoch_cert.as_deref(), pubkey, now).await?;

    let log_id = drop_key.log_id.clone();
    let store = Arc::clone(&state.store);
    let outcome = tokio::task::spawn_blocking(move || {
        store.attach_credits(&drop_key, &verified_credits, verified_cert.as_ref(), now)
    })
    .await
    .map_err(|_| ApiError::Internal)??;

    tracing::info!(
        event = "drop_credits_attached",
        log_id = %log_id,
        bytes = outcome.max_drop_bytes,
        ts = now,
        status = 200u16
    );

    Ok(Envelope::ok(AttachCreditsResponse {
        credits_attached: outcome.credits_attached,
        max_drop_bytes: outcome.max_drop_bytes,
    })
    .into_response())
}

async fn post_pow_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect_info: Option<ConnectInfo<SocketAddr>>,
) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let peer_ip = extract_peer_ip(&headers, connect_info, state.config.trust_proxy);
    if let Err(err) = state
        .rate_limiter
        .check(BucketKind::Challenge, peer_ip, now)
    {
        tracing::info!(event = "rate_limited", ts = now, status = 429u16);
        return Err(err);
    }

    let store = Arc::clone(&state.store);
    let record = tokio::task::spawn_blocking(move || store.issue_pow_challenge(now))
        .await
        .map_err(|_| ApiError::Internal)??;

    let expires_at = format_rfc3339(record.expires_at).ok_or(ApiError::Internal)?;
    tracing::info!(event = "pow_challenge_issued", ts = now, status = 200u16);

    Ok(Envelope::ok(PowChallengeResponse {
        nonce: record.nonce,
        difficulty: record.difficulty,
        expires_at,
        max_drop_bytes: state.config.max_drop_bytes,
    })
    .into_response())
}

async fn post_drops(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    body: Body,
) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let peer_ip = extract_peer_ip(&headers, connect_info, state.config.trust_proxy);
    if let Err(err) = state.rate_limiter.check(BucketKind::Control, peer_ip, now) {
        tracing::info!(event = "rate_limited", ts = now, status = 429u16);
        return Err(err);
    }

    let raw = tokio::time::timeout(
        CREDITS_BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, MAX_CREDITS_BODY_BYTES),
    )
    .await
    .map_err(|_| ApiError::BadRequest("request body read timed out".to_string()))?
    .map_err(|_| ApiError::BadRequest("invalid request body".to_string()))?;
    let req: CreateDropRequest = serde_json::from_slice(&raw).map_err(|err| {
        if err.is_syntax() || err.is_eof() {
            ApiError::BadRequest("malformed JSON body".to_string())
        } else {
            ApiError::PowInvalid("malformed pow request body".to_string())
        }
    })?;

    if req.ttl_secs == Some(0) {
        return Err(ApiError::BadRequest("ttl_secs must be >= 1".to_string()));
    }

    if req.license.is_some() && req.credits.is_some() {
        return Err(ApiError::BadRequest(
            "cannot mix license and credits in the same drop".to_string(),
        ));
    }

    let (cfg_pubkey, cfg_require_license, cfg_licensed_max_ttl) = {
        let lic_cfg = state
            .license_config
            .read()
            .map_err(|_| ApiError::Internal)?;
        (
            lic_cfg.license_pubkey,
            lic_cfg.require_license,
            lic_cfg.licensed_max_ttl_secs,
        )
    };

    if let Some(ref credit_tokens) = req.credits {
        let Some(pubkey) = cfg_pubkey else {
            return Err(ApiError::CreditInvalid(
                "relay has no license pubkey configured".to_string(),
            ));
        };

        let effective_ttl = req
            .ttl_secs
            .unwrap_or(state.config.unclaimed_ttl_secs)
            .min(cfg_licensed_max_ttl);
        let ttl_multiplier = ttl_multiplier_for_secs(effective_ttl);
        if credit_tokens.len() < ttl_multiplier as usize {
            return Err(ApiError::BadRequest(format!(
                "requested retention requires at least {ttl_multiplier} credits"
            )));
        }

        let (verified_credits, verified_cert) = verify_credits_batch(
            &state,
            credit_tokens,
            req.epoch_cert.as_deref(),
            pubkey,
            now,
        )
        .await?;

        let credits_count =
            u32::try_from(verified_credits.len()).map_err(|_| ApiError::Internal)?;
        let max_credits_for_ttl = max_units_for_drop_cap(state.config.licensed_max_drop_bytes)
            .saturating_mul(ttl_multiplier);
        if credits_count > max_credits_for_ttl {
            return Err(ApiError::CreditLimitExceeded);
        }
        let effective_units = u64::from(credits_count / ttl_multiplier);
        let effective_max_drop_bytes = exact_purb_wire_v2(
            effective_units
                .checked_mul(CREDIT_UNIT_BYTES)
                .ok_or(ApiError::CreditLimitExceeded)?,
        );
        if effective_max_drop_bytes > state.config.licensed_max_drop_bytes {
            return Err(ApiError::CreditLimitExceeded);
        }

        let store = Arc::clone(&state.store);
        let created = tokio::task::spawn_blocking(move || {
            store.create_drop_with_credits(
                &req.pow.nonce,
                req.pow.counter,
                now,
                effective_max_drop_bytes,
                effective_ttl,
                ttl_multiplier,
                &verified_credits,
                verified_cert.as_ref(),
            )
        })
        .await
        .map_err(|_| ApiError::Internal)??;

        tracing::info!(
            event = "drop_created",
            log_id = %created.log_id,
            bytes = 0u64,
            ts = now,
            status = 200u16,
            licensed = true
        );

        let upload_url = format!("/v1/drops/{}", created.raw_drop_id);
        let expires_at_secs =
            now.saturating_add(i64::try_from(effective_ttl).map_err(|_| ApiError::Internal)?);
        let expires_at = format_rfc3339(expires_at_secs).ok_or(ApiError::Internal)?;
        return Ok(Envelope::ok(CreateDropResponse {
            drop_id: created.raw_drop_id,
            upload_url,
            expires_at,
            max_batch_chunks: state.config.max_batch_chunks,
            licensed: true,
            tier: Some("credits".to_string()),
        })
        .into_response());
    }

    let (effective_max_drop_bytes, effective_unclaimed_ttl, licensed, tier, license_burn) =
        if let Some(ref license_blob) = req.license {
            let Some(pubkey) = cfg_pubkey else {
                tracing::info!(
                    event = "license_rejected",
                    reason = "invalid",
                    ts = now,
                    status = 403u16
                );
                return Err(ApiError::LicenseInvalid(
                    "relay has no license pubkey configured".to_string(),
                ));
            };
            let now_u64 = u64::try_from(now).unwrap_or(0);
            let payload = verify_blob(license_blob, &pubkey, now_u64).map_err(|err| {
                let (reason, api_err) = match err {
                    LicenseError::Expired => ("expired", ApiError::LicenseExpired),
                    LicenseError::NotYetValid => ("not_yet_valid", ApiError::LicenseNotYetValid),
                    LicenseError::InvalidSignature => (
                        "invalid",
                        ApiError::LicenseInvalid("invalid license signature".to_string()),
                    ),
                    LicenseError::Malformed(s) | LicenseError::BadPayload(s) => {
                        ("invalid", ApiError::LicenseInvalid(s))
                    }
                    other => ("invalid", ApiError::LicenseInvalid(other.to_string())),
                };
                tracing::info!(
                    event = "license_rejected",
                    reason = reason,
                    ts = now,
                    status = 403u16
                );
                api_err
            })?;

            let id_bytes = decode_id_bytes(&payload.id).map_err(|_| {
                tracing::info!(
                    event = "license_rejected",
                    reason = "invalid",
                    ts = now,
                    status = 403u16
                );
                ApiError::LicenseInvalid("invalid license id".to_string())
            })?;
            let lic_expires_unix = parse_rfc3339_unix(&payload.expires_at).map_err(|_| {
                tracing::info!(
                    event = "license_rejected",
                    reason = "invalid",
                    ts = now,
                    status = 403u16
                );
                ApiError::LicenseInvalid("invalid license expires_at".to_string())
            })?;

            let max_ttl = payload.max_ttl_secs.min(cfg_licensed_max_ttl);
            let effective_ttl = req.ttl_secs.unwrap_or(max_ttl).min(max_ttl);
            let burn = LicenseBurn {
                id_hash_hex: id_hash_hex(&id_bytes),
                expires_at: lic_expires_unix,
            };
            (
                payload.max_drop_bytes,
                effective_ttl,
                true,
                Some(payload.tier),
                Some(burn),
            )
        } else if cfg_require_license {
            tracing::info!(
                event = "license_rejected",
                reason = "required",
                ts = now,
                status = 401u16
            );
            return Err(ApiError::LicenseRequired);
        } else {
            let free_max = state.config.unclaimed_ttl_secs;
            let effective_ttl = req.ttl_secs.unwrap_or(free_max).min(free_max);
            (
                state.config.max_drop_bytes,
                effective_ttl,
                false,
                None,
                None,
            )
        };

    let store = Arc::clone(&state.store);
    let created = tokio::task::spawn_blocking(move || {
        store.create_drop_with_limits(
            &req.pow.nonce,
            req.pow.counter,
            now,
            effective_max_drop_bytes,
            effective_unclaimed_ttl,
            license_burn.as_ref(),
        )
    })
    .await
    .map_err(|_| ApiError::Internal)?
    .map_err(|err| {
        if matches!(err, ApiError::LicenseUsed) {
            tracing::info!(
                event = "license_rejected",
                reason = "used",
                ts = now,
                status = 403u16
            );
        }
        err
    })?;

    tracing::info!(
        event = "drop_created",
        log_id = %created.log_id,
        bytes = 0u64,
        ts = now,
        status = 200u16,
        licensed = licensed
    );

    let upload_url = format!("/v1/drops/{}", created.raw_drop_id);
    let expires_at_secs =
        now.saturating_add(i64::try_from(effective_unclaimed_ttl).map_err(|_| ApiError::Internal)?);
    let expires_at = format_rfc3339(expires_at_secs).ok_or(ApiError::Internal)?;
    Ok(Envelope::ok(CreateDropResponse {
        drop_id: created.raw_drop_id,
        upload_url,
        expires_at,
        max_batch_chunks: state.config.max_batch_chunks,
        licensed,
        tier,
    })
    .into_response())
}

async fn put_chunk(
    State(state): State<AppState>,
    path: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<PutChunkQuery>, axum::extract::rejection::QueryRejection>,
    body: Body,
) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let Path((raw_id, index_str)) =
        path.map_err(|_| ApiError::BadRequest("invalid path parameter".to_string()))?;
    let drop_key = parse_drop_id(&raw_id)?;
    let index = index_str
        .parse::<u32>()
        .map_err(|_| ApiError::BadRequest("invalid chunk index".to_string()))?;
    let finalize = query
        .map_err(|_| ApiError::BadRequest("invalid query parameters".to_string()))?
        .0
        .is_final
        .unwrap_or(false);

    // Pre-check drop existence, uploading state, and contiguous index BEFORE buffering body (H-1).
    {
        let store = Arc::clone(&state.store);
        let check_key = drop_key.clone();
        tokio::task::spawn_blocking(move || store.check_uploading(&check_key, index, now))
            .await
            .map_err(|_| ApiError::Internal)??;
    }

    let bytes = tokio::time::timeout(
        BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, MAX_CHUNK_BYTES),
    )
    .await
    .map_err(|_| ApiError::BadRequest("request body read timed out".to_string()))?
    .map_err(|_| ApiError::ChunkTooLarge)?;
    if bytes.is_empty() || bytes.len() > MAX_CHUNK_BYTES {
        return Err(ApiError::ChunkTooLarge);
    }

    let byte_len = bytes.len();
    let log_id = drop_key.log_id.clone();
    let store = Arc::clone(&state.store);
    let expires_at_secs = tokio::task::spawn_blocking(move || {
        store.put_chunk(&drop_key, index, &bytes, finalize, now)
    })
    .await
    .map_err(|_| ApiError::Internal)??;

    tracing::debug!(
        event = "chunk_uploaded",
        log_id = %log_id,
        bytes = byte_len as u64,
        ts = now,
        status = 200u16
    );

    let mut resp = Envelope::ok(PutChunkResponse {
        index,
        bytes: byte_len,
        finalized: finalize,
    })
    .into_response();
    if finalize {
        if let Some(expires_rfc3339) = format_rfc3339(expires_at_secs) {
            if let Ok(val) = HeaderValue::from_str(&expires_rfc3339) {
                resp.headers_mut().insert(
                    axum::http::HeaderName::from_static("x-drop-expires-at"),
                    val,
                );
            }
        }
    }
    Ok(resp)
}

async fn put_chunk_batch(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<PutChunkBatchQuery>, axum::extract::rejection::QueryRejection>,
    body: Body,
) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let Path(raw_id) =
        path.map_err(|_| ApiError::BadRequest("invalid path parameter".to_string()))?;
    let drop_key = parse_drop_id(&raw_id)?;
    let q = query
        .map_err(|_| ApiError::BadRequest("invalid query parameters".to_string()))?
        .0;
    let start = q.start;
    let count = q.count;
    let finalize = q.is_final.unwrap_or(false);

    if count == 0 || count > state.config.max_batch_chunks {
        return Err(ApiError::BadRequest(format!(
            "batch count must be between 1 and {}",
            state.config.max_batch_chunks
        )));
    }

    // Pre-check drop existence, uploading state, and contiguous index BEFORE buffering body (H-1).
    {
        let store = Arc::clone(&state.store);
        let check_key = drop_key.clone();
        tokio::task::spawn_blocking(move || store.check_uploading(&check_key, start, now))
            .await
            .map_err(|_| ApiError::Internal)??;
    }

    let max_body_bytes = (count as usize).saturating_mul(4 + MAX_CHUNK_BYTES);
    let raw = tokio::time::timeout(
        BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, max_body_bytes),
    )
    .await
    .map_err(|_| ApiError::BadRequest("request body read timed out".to_string()))?
    .map_err(|_| ApiError::ChunkTooLarge)?;

    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(count as usize);
    let mut cursor = 0usize;
    for _ in 0..count {
        if raw.len().saturating_sub(cursor) < 4 {
            return Err(ApiError::BadRequest(
                "truncated chunk length prefix in batch".to_string(),
            ));
        }
        let len = u32::from_be_bytes([
            raw[cursor],
            raw[cursor + 1],
            raw[cursor + 2],
            raw[cursor + 3],
        ]) as usize;
        cursor += 4;
        if len == 0 || len > MAX_CHUNK_BYTES {
            return Err(ApiError::ChunkTooLarge);
        }
        if raw.len().saturating_sub(cursor) < len {
            return Err(ApiError::BadRequest(
                "truncated chunk payload in batch".to_string(),
            ));
        }
        ranges.push((cursor, cursor + len));
        cursor += len;
    }
    if cursor != raw.len() {
        return Err(ApiError::BadRequest(
            "batch body length does not match declared chunks".to_string(),
        ));
    }

    let log_id = drop_key.log_id.clone();
    let store = Arc::clone(&state.store);
    let (total_bytes, expires_at_secs) = tokio::task::spawn_blocking(move || {
        let slices: Vec<&[u8]> = ranges.iter().map(|&(s, e)| &raw[s..e]).collect();
        store.put_chunk_batch(&drop_key, start, &slices, finalize, now)
    })
    .await
    .map_err(|_| ApiError::Internal)??;

    tracing::debug!(
        event = "chunk_batch_uploaded",
        log_id = %log_id,
        bytes = total_bytes as u64,
        ts = now,
        status = 200u16
    );

    let mut resp = Envelope::ok(PutChunkBatchResponse {
        start,
        count,
        bytes: total_bytes,
        finalized: finalize,
    })
    .into_response();
    if finalize {
        if let Some(expires_rfc3339) = format_rfc3339(expires_at_secs) {
            if let Ok(val) = HeaderValue::from_str(&expires_rfc3339) {
                resp.headers_mut().insert(
                    axum::http::HeaderName::from_static("x-drop-expires-at"),
                    val,
                );
            }
        }
    }
    Ok(resp)
}

async fn post_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let peer_ip = extract_peer_ip(&headers, connect_info, state.config.trust_proxy);
    if let Err(err) = state.rate_limiter.check(BucketKind::Control, peer_ip, now) {
        tracing::info!(event = "rate_limited", ts = now, status = 429u16);
        return Err(err);
    }

    let Path(raw_id) =
        path.map_err(|_| ApiError::BadRequest("invalid path parameter".to_string()))?;
    let drop_key = parse_drop_id(&raw_id)?;
    let log_id = drop_key.log_id.clone();
    let store = Arc::clone(&state.store);
    let outcome = tokio::task::spawn_blocking(move || store.claim_drop(&drop_key, now))
        .await
        .map_err(|_| ApiError::Internal)??;

    let expires_at = format_rfc3339(outcome.expires_at).ok_or(ApiError::Internal)?;
    tracing::info!(
        event = "drop_claimed",
        log_id = %log_id,
        bytes = outcome.total_ciphertext_bytes,
        ts = now,
        status = 200u16
    );

    Ok(Envelope::ok(ClaimResponse {
        download_url: format!("/v1/drops/{raw_id}/chunks"),
        expires_at,
        chunk_count: outcome.chunk_count,
        total_ciphertext_bytes: outcome.total_ciphertext_bytes,
        max_batch_chunks: state.config.max_batch_chunks,
    })
    .into_response())
}

async fn get_chunk(
    State(state): State<AppState>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let Path((raw_id, index_str)) =
        path.map_err(|_| ApiError::BadRequest("invalid path parameter".to_string()))?;
    let drop_key = parse_drop_id(&raw_id)?;
    let index = index_str
        .parse::<u32>()
        .map_err(|_| ApiError::BadRequest("invalid chunk index".to_string()))?;

    let log_id = drop_key.log_id.clone();
    let store = Arc::clone(&state.store);
    let chunk = tokio::task::spawn_blocking(move || store.get_chunk(&drop_key, index, now))
        .await
        .map_err(|_| ApiError::Internal)??;

    let byte_len = chunk.bytes.len() as u64;
    let expires_rfc3339 = format_rfc3339(chunk.expires_at).ok_or(ApiError::Internal)?;
    tracing::debug!(
        event = "chunk_downloaded",
        log_id = %log_id,
        bytes = byte_len,
        ts = now,
        status = 200u16
    );

    let mut resp = (StatusCode::OK, chunk.bytes).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(val) = HeaderValue::from_str(&expires_rfc3339) {
        resp.headers_mut().insert(
            axum::http::HeaderName::from_static("x-drop-expires-at"),
            val,
        );
    }
    Ok(resp)
}

async fn get_chunk_batch(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<GetChunkBatchQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let Path(raw_id) =
        path.map_err(|_| ApiError::BadRequest("invalid path parameter".to_string()))?;
    let drop_key = parse_drop_id(&raw_id)?;
    let q = query
        .map_err(|_| ApiError::BadRequest("invalid query parameters".to_string()))?
        .0;
    let start = q.start;
    let count = q.count;

    if count == 0 || count > state.config.max_batch_chunks {
        return Err(ApiError::BadRequest(format!(
            "batch count must be between 1 and {}",
            state.config.max_batch_chunks
        )));
    }

    let log_id = drop_key.log_id.clone();
    let store = Arc::clone(&state.store);
    let batch =
        tokio::task::spawn_blocking(move || store.get_chunk_batch(&drop_key, start, count, now))
            .await
            .map_err(|_| ApiError::Internal)??;

    let byte_len = batch.bytes.len() as u64;
    let expires_rfc3339 = format_rfc3339(batch.expires_at).ok_or(ApiError::Internal)?;
    tracing::debug!(
        event = "chunk_batch_downloaded",
        log_id = %log_id,
        bytes = byte_len,
        ts = now,
        status = 200u16
    );

    let mut resp = (StatusCode::OK, batch.bytes).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(val) = HeaderValue::from_str(&expires_rfc3339) {
        resp.headers_mut().insert(
            axum::http::HeaderName::from_static("x-drop-expires-at"),
            val,
        );
    }
    Ok(resp)
}

async fn delete_drop(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let peer_ip = extract_peer_ip(&headers, connect_info, state.config.trust_proxy);
    if let Err(err) = state.rate_limiter.check(BucketKind::Control, peer_ip, now) {
        tracing::info!(event = "rate_limited", ts = now, status = 429u16);
        return Err(err);
    }

    let Path(raw_id) =
        path.map_err(|_| ApiError::BadRequest("invalid path parameter".to_string()))?;
    let drop_key = parse_drop_id(&raw_id)?;
    let log_id = drop_key.log_id.clone();
    let store = Arc::clone(&state.store);
    let bytes = tokio::task::spawn_blocking(move || store.delete_drop(&drop_key, now))
        .await
        .map_err(|_| ApiError::Internal)??;

    tracing::info!(
        event = "drop_deleted",
        log_id = %log_id,
        bytes = bytes,
        ts = now,
        status = 200u16
    );

    Ok(Envelope::ok(DeleteResponse { deleted: true }).into_response())
}
