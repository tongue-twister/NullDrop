//! Operator Admin HTTP API (`/admin/*`) with fail-closed auth and CSRF Origin checks
//! (docs/API.md §8, AGENTS.md rule 11).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, Method};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nulldrop_license::{
    der_to_pem, generate_keypair, generate_license_id, load_keypair_from_pkcs8_der, pem_to_der,
    sign_blob, LicensePayload,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::clock::format_rfc3339;
use crate::config::{load_relay_file, save_relay_file, MAX_LICENSED_MAX_TTL_SECS};
use crate::error::{ApiError, Envelope};
use crate::handlers::{extract_peer_ip, method_not_allowed_fallback, AppState};
use crate::ratelimit::BucketKind;

const MAX_ADMIN_BODY_BYTES: usize = 4 * 1024;
const DEFAULT_DROPS_LIMIT: usize = 100;
const MAX_DROPS_LIMIT: usize = 1000;
static PRIVKEY_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn admin_router(state: AppState) -> Router<AppState> {
    Router::new()
        .route(
            "/status",
            get(admin_status).fallback(method_not_allowed_fallback),
        )
        .route(
            "/keygen",
            post(admin_keygen).fallback(method_not_allowed_fallback),
        )
        .route(
            "/issue",
            post(admin_issue).fallback(method_not_allowed_fallback),
        )
        .route(
            "/config",
            post(admin_config).fallback(method_not_allowed_fallback),
        )
        .route(
            "/drops",
            get(admin_drops).fallback(method_not_allowed_fallback),
        )
        .route(
            "/drops/:db_key",
            delete(admin_delete_drop).fallback(method_not_allowed_fallback),
        )
        .route(
            "/epochs/:kid",
            delete(admin_delete_epoch).fallback(method_not_allowed_fallback),
        )
        .route_layer(middleware::from_fn_with_state(state, admin_auth_middleware))
}

fn has_proxy_headers(headers: &HeaderMap) -> bool {
    headers.contains_key("x-forwarded-for")
        || headers.contains_key("forwarded")
        || headers.contains_key("x-real-ip")
        || headers.contains_key("via")
        || headers.contains_key("x-forwarded-proto")
        || headers.contains_key("x-forwarded-host")
        || headers.contains_key("cf-connecting-ip")
        || headers.contains_key("true-client-ip")
}

/// Computes `(admin_enabled, admin_auth_required)` for `GET /v1/capabilities`.
pub fn is_admin_enabled_for_request(
    state: &AppState,
    headers: &HeaderMap,
    connect_info: Option<ConnectInfo<SocketAddr>>,
) -> (bool, bool) {
    let token_set = std::env::var("NULLDROP_ADMIN_TOKEN")
        .ok()
        .is_some_and(|v| !v.is_empty());
    if token_set {
        return (true, true);
    }
    let is_loopback = connect_info.is_some_and(|ci| ci.0.ip().is_loopback());
    let enabled = is_loopback && !state.config.trust_proxy && !has_proxy_headers(headers);
    (enabled, false)
}

fn extract_origin_host_port(origin: &str) -> Option<&str> {
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))?;
    let authority = rest.split('/').next()?;
    if authority.is_empty() {
        return None;
    }
    Some(authority)
}

fn origin_matches_host(origin_val: &str, host_val: Option<&str>) -> bool {
    let Some(host) = host_val.map(str::trim).filter(|h| !h.is_empty()) else {
        return false;
    };
    let Some(origin_host) = extract_origin_host_port(origin_val.trim()) else {
        return false;
    };
    origin_host.eq_ignore_ascii_case(host)
}

fn verify_bearer(headers: &HeaderMap, expected: &str) -> bool {
    let Some(auth) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(provided) = auth.strip_prefix("Bearer ") else {
        return false;
    };
    let a = provided.as_bytes();
    let b = expected.as_bytes();
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let mut vals = headers.get_all(axum::http::header::CONTENT_TYPE).iter();
    let Some(first) = vals.next() else {
        return false;
    };
    if vals.next().is_some() {
        return false;
    }
    let Ok(ct) = first.to_str() else {
        return false;
    };
    let trimmed = ct.trim();
    let prefix = "application/json";
    if trimmed.len() < prefix.len() || !trimmed[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return false;
    }
    let rest = &trimmed[prefix.len()..];
    rest.is_empty() || rest.starts_with(';') || rest.starts_with(' ') || rest.starts_with('\t')
}

pub async fn admin_auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let now = state.clock.now_secs();
    let connect_info = req.extensions().get::<ConnectInfo<SocketAddr>>().copied();
    let is_loopback = connect_info.is_some_and(|ci| ci.0.ip().is_loopback());
    let peer_ip = extract_peer_ip(req.headers(), connect_info, state.config.trust_proxy);

    // 1. CSRF Origin / Host / Sec-Fetch-Site checks on all /admin/* routes (L-4).
    if req
        .headers()
        .get_all(axum::http::header::ORIGIN)
        .iter()
        .count()
        > 1
        || req
            .headers()
            .get_all(axum::http::header::HOST)
            .iter()
            .count()
            > 1
    {
        tracing::info!(event = "admin_origin_mismatch", ts = now, status = 403u16);
        return ApiError::AdminOriginMismatch.into_response();
    }

    for sfs in req.headers().get_all("sec-fetch-site") {
        if sfs
            .to_str()
            .is_ok_and(|v| v.trim().eq_ignore_ascii_case("cross-site"))
        {
            tracing::info!(event = "admin_origin_mismatch", ts = now, status = 403u16);
            return ApiError::AdminOriginMismatch.into_response();
        }
    }

    if let Some(origin_hdr) = req.headers().get(axum::http::header::ORIGIN) {
        let origin_str = origin_hdr.to_str().unwrap_or("");
        let host_str = req
            .headers()
            .get(axum::http::header::HOST)
            .and_then(|v| v.to_str().ok());
        if !origin_matches_host(origin_str, host_str) {
            tracing::info!(event = "admin_origin_mismatch", ts = now, status = 403u16);
            return ApiError::AdminOriginMismatch.into_response();
        }
    }

    // 2. Rate-limit non-loopback requests before auth (M-2).
    if !is_loopback {
        if let Err(err) = state.rate_limiter.check(BucketKind::Control, peer_ip, now) {
            tracing::info!(event = "rate_limited", ts = now, status = 429u16);
            return err.into_response();
        }
    }

    // 3. Auth: Bearer token if NULLDROP_ADMIN_TOKEN is set; otherwise strict loopback-only.
    let admin_token = std::env::var("NULLDROP_ADMIN_TOKEN")
        .ok()
        .filter(|v| !v.is_empty());

    if let Some(expected) = admin_token {
        if !verify_bearer(req.headers(), &expected) {
            if is_loopback {
                if let Err(err) = state.rate_limiter.check(BucketKind::Control, peer_ip, now) {
                    tracing::info!(event = "rate_limited", ts = now, status = 429u16);
                    return err.into_response();
                }
            }
            tracing::info!(event = "admin_auth_failed", ts = now, status = 401u16);
            return ApiError::AdminAuthRequired.into_response();
        }
    } else {
        let trust_proxy = state.config.trust_proxy;
        let proxy_hdrs = has_proxy_headers(req.headers());
        if !is_loopback || trust_proxy || proxy_hdrs {
            if is_loopback {
                if let Err(err) = state.rate_limiter.check(BucketKind::Control, peer_ip, now) {
                    tracing::info!(event = "rate_limited", ts = now, status = 429u16);
                    return err.into_response();
                }
            }
            tracing::info!(event = "admin_auth_failed", ts = now, status = 403u16);
            return ApiError::AdminForbidden(
                "Admin access requires NULLDROP_ADMIN_TOKEN when behind a proxy or from non-loopback source".to_string(),
            )
            .into_response();
        }
    }

    // 4. Require Content-Type: application/json on POST /admin/* routes (L-4).
    if req.method() == Method::POST && !is_json_content_type(req.headers()) {
        return ApiError::BadRequest("Content-Type must be application/json".to_string())
            .into_response();
    }

    next.run(req).await
}

#[derive(Debug, Serialize)]
struct AdminStatusResponse {
    uptime_secs: u64,
    port: u16,
    license_config: AdminLicenseConfigView,
    drops: AdminDropsCounts,
    storage: AdminStorageView,
    build: AdminBuildView,
}

#[derive(Debug, Serialize)]
struct AdminLicenseConfigView {
    configured: bool,
    require_license: bool,
    licensed_max_ttl_secs: u64,
    pubkey: Option<String>,
}

#[derive(Debug, Serialize)]
struct AdminDropsCounts {
    total: u64,
    ready: u64,
    claimed: u64,
    uploading: u64,
}

#[derive(Debug, Serialize)]
struct AdminStorageView {
    used_bytes: u64,
    max_bytes: u64,
}

#[derive(Debug, Serialize)]
struct AdminBuildView {
    version: &'static str,
}

async fn admin_status(State(state): State<AppState>) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let uptime_secs = u64::try_from((now - state.started_at).max(0)).unwrap_or(0);
    let port = state
        .config
        .bind
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(8080);

    let lic_view = {
        let cfg = state
            .license_config
            .read()
            .map_err(|_| ApiError::Internal)?;
        AdminLicenseConfigView {
            configured: cfg.license_pubkey.is_some(),
            require_license: cfg.require_license,
            licensed_max_ttl_secs: cfg.licensed_max_ttl_secs,
            pubkey: cfg.license_pubkey.map(|pk| URL_SAFE_NO_PAD.encode(pk)),
        }
    };

    let store = Arc::clone(&state.store);
    let stats = tokio::task::spawn_blocking(move || store.stats(now))
        .await
        .map_err(|_| ApiError::Internal)??;

    let total = stats.drops_ready + stats.drops_claimed + stats.drops_uploading;
    Ok(Envelope::ok(AdminStatusResponse {
        uptime_secs,
        port,
        license_config: lic_view,
        drops: AdminDropsCounts {
            total,
            ready: stats.drops_ready,
            claimed: stats.drops_claimed,
            uploading: stats.drops_uploading,
        },
        storage: AdminStorageView {
            used_bytes: stats.total_ciphertext_bytes,
            max_bytes: state.config.max_total_bytes,
        },
        build: AdminBuildView {
            version: env!("CARGO_PKG_VERSION"),
        },
    })
    .into_response())
}

#[derive(Debug, Serialize)]
struct AdminKeygenResponse {
    pubkey: String,
}

fn write_owner_only(path: &Path, data: &[u8]) -> Result<(), ApiError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("privkey.pem");
    let seq = PRIVKEY_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!("{file_name}.tmp-{}-{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path).map_err(|_| ApiError::Internal)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .is_err()
        {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(ApiError::Internal);
        }
    }
    if file.write_all(data).is_err() || file.sync_all().is_err() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(ApiError::Internal);
    }
    drop(file);
    if fs::rename(&tmp_path, path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(ApiError::Internal);
    }
    Ok(())
}

async fn admin_keygen(State(state): State<AppState>, body: Body) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let _raw = axum::body::to_bytes(body, MAX_ADMIN_BODY_BYTES)
        .await
        .map_err(|_| ApiError::BadRequest("request body too large".to_string()))?;

    let _admin_guard = state.admin_config_lock.lock().await;

    let data_dir = state.config.data_dir.clone();
    let (pubkey_bytes, pubkey_b64) =
        tokio::task::spawn_blocking(move || -> Result<([u8; 32], String), ApiError> {
            fs::create_dir_all(&data_dir).map_err(|_| ApiError::Internal)?;
            let priv_path = data_dir.join("privkey.pem");
            if priv_path.exists() {
                let base_bak = data_dir.join(format!("privkey.pem.bak-{now}"));
                let bak_path = if !base_bak.exists() {
                    base_bak
                } else {
                    let mut found = None;
                    for i in 1..=100u32 {
                        let candidate = data_dir.join(format!("privkey.pem.bak-{now}.{i}"));
                        if !candidate.exists() {
                            found = Some(candidate);
                            break;
                        }
                    }
                    found.ok_or(ApiError::Internal)?
                };
                fs::rename(&priv_path, &bak_path).map_err(|_| ApiError::Internal)?;
            }

            let (pkcs8_der, pubkey) = generate_keypair().map_err(|_| ApiError::Internal)?;
            let pem = der_to_pem("PRIVATE KEY", &pkcs8_der);
            write_owner_only(&priv_path, pem.as_bytes())?;

            let pub_b64 = URL_SAFE_NO_PAD.encode(pubkey);
            let mut file_cfg = load_relay_file(&data_dir).unwrap_or_default();
            file_cfg.license_pubkey = Some(pub_b64.clone());
            save_relay_file(&data_dir, &file_cfg).map_err(|_| ApiError::Internal)?;

            Ok((pubkey, pub_b64))
        })
        .await
        .map_err(|_| ApiError::Internal)??;

    {
        let mut cfg = state
            .license_config
            .write()
            .map_err(|_| ApiError::Internal)?;
        cfg.license_pubkey = Some(pubkey_bytes);
    }

    tracing::info!(event = "admin_keygen", ts = now, status = 200u16);
    Ok(Envelope::ok(AdminKeygenResponse { pubkey: pubkey_b64 }).into_response())
}

#[derive(Debug, Deserialize)]
struct AdminIssueRequest {
    tier: String,
    max_ttl_secs: u64,
    max_drop_bytes: u64,
    valid_days: u64,
    max_uses: u32,
}

#[derive(Debug, Serialize)]
struct AdminIssueResponse {
    blob: String,
    payload: LicensePayload,
}

async fn admin_issue(State(state): State<AppState>, body: Body) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let raw = axum::body::to_bytes(body, MAX_ADMIN_BODY_BYTES)
        .await
        .map_err(|_| ApiError::BadRequest("invalid request body".to_string()))?;
    let req: AdminIssueRequest = serde_json::from_slice(&raw)
        .map_err(|_| ApiError::BadRequest("malformed JSON body".to_string()))?;

    if req.max_uses != 1 {
        return Err(ApiError::BadRequest("max_uses must be 1".to_string()));
    }
    if !(1..=3650).contains(&req.valid_days) {
        return Err(ApiError::BadRequest(
            "valid_days must be between 1 and 3650".to_string(),
        ));
    }
    if req.tier.trim().is_empty() || req.tier.len() > 32 {
        return Err(ApiError::BadRequest(
            "tier must be 1..=32 characters".to_string(),
        ));
    }
    if req.max_ttl_secs == 0 {
        return Err(ApiError::BadRequest(
            "max_ttl_secs must be >= 1".to_string(),
        ));
    }
    if req.max_drop_bytes == 0 {
        return Err(ApiError::BadRequest(
            "max_drop_bytes must be >= 1".to_string(),
        ));
    }

    let licensed_max_ttl = {
        let cfg = state
            .license_config
            .read()
            .map_err(|_| ApiError::Internal)?;
        cfg.licensed_max_ttl_secs
    };
    if req.max_ttl_secs > licensed_max_ttl {
        return Err(ApiError::BadRequest(
            "max_ttl exceeds relay's licensed max".to_string(),
        ));
    }

    let data_dir = state.config.data_dir.clone();
    let tier = req.tier.clone();
    let max_ttl_secs = req.max_ttl_secs;
    let max_drop_bytes = req.max_drop_bytes;
    let valid_days = req.valid_days;
    let max_uses = req.max_uses;

    let (blob, payload) =
        tokio::task::spawn_blocking(move || -> Result<(String, LicensePayload), ApiError> {
            let priv_path = data_dir.join("privkey.pem");
            let raw_key = match fs::read(&priv_path) {
                Ok(b) => Zeroizing::new(b),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(ApiError::AdminNoPrivkey);
                }
                Err(_) => return Err(ApiError::Internal),
            };
            let der = if raw_key.starts_with(b"-----BEGIN") {
                let pem_str = std::str::from_utf8(&raw_key).map_err(|_| ApiError::Internal)?;
                pem_to_der(pem_str).map_err(|_| ApiError::Internal)?
            } else {
                raw_key
            };
            let keypair = load_keypair_from_pkcs8_der(&der).map_err(|_| ApiError::Internal)?;
            let id = generate_license_id().map_err(|_| ApiError::Internal)?;

            let not_before_dt =
                OffsetDateTime::from_unix_timestamp(now).map_err(|_| ApiError::Internal)?;
            let valid_secs = i64::try_from(valid_days)
                .ok()
                .and_then(|d| d.checked_mul(86_400))
                .ok_or(ApiError::Internal)?;
            let expires_dt = OffsetDateTime::from_unix_timestamp(now.saturating_add(valid_secs))
                .map_err(|_| ApiError::Internal)?;

            let payload = LicensePayload {
                v: 1,
                id,
                tier,
                max_ttl_secs,
                max_drop_bytes,
                max_uses,
                not_before: not_before_dt
                    .format(&Rfc3339)
                    .map_err(|_| ApiError::Internal)?,
                expires_at: expires_dt
                    .format(&Rfc3339)
                    .map_err(|_| ApiError::Internal)?,
            };
            let blob = sign_blob(&payload, &keypair).map_err(|_| ApiError::Internal)?;
            Ok((blob, payload))
        })
        .await
        .map_err(|_| ApiError::Internal)??;

    tracing::info!(
        event = "admin_issue_license",
        ts = now,
        tier = %payload.tier,
        ttl_secs = payload.max_ttl_secs,
        max_bytes = payload.max_drop_bytes,
        valid_days = valid_days,
        status = 200u16
    );

    Ok(Envelope::ok(AdminIssueResponse { blob, payload }).into_response())
}

#[derive(Debug, Deserialize)]
struct AdminConfigRequest {
    require_license: Option<bool>,
    licensed_max_ttl_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
struct AdminConfigResponse {
    require_license: bool,
    licensed_max_ttl_secs: u64,
}

async fn admin_config(State(state): State<AppState>, body: Body) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let raw = axum::body::to_bytes(body, MAX_ADMIN_BODY_BYTES)
        .await
        .map_err(|_| ApiError::BadRequest("invalid request body".to_string()))?;
    let req: AdminConfigRequest = serde_json::from_slice(&raw)
        .map_err(|_| ApiError::BadRequest("malformed JSON body".to_string()))?;

    let _admin_guard = state.admin_config_lock.lock().await;

    let (new_require, new_ttl, has_pubkey) = {
        let cfg = state
            .license_config
            .read()
            .map_err(|_| ApiError::Internal)?;
        let nr = req.require_license.unwrap_or(cfg.require_license);
        let nt = req
            .licensed_max_ttl_secs
            .unwrap_or(cfg.licensed_max_ttl_secs);
        (nr, nt, cfg.license_pubkey.is_some())
    };

    if new_require && !has_pubkey {
        return Err(ApiError::AdminInvalidConfig(
            "require_license=true requires license_pubkey to be configured".to_string(),
        ));
    }
    if new_ttl == 0 || new_ttl > MAX_LICENSED_MAX_TTL_SECS {
        return Err(ApiError::AdminInvalidConfig(format!(
            "licensed_max_ttl_secs must be between 1 and {MAX_LICENSED_MAX_TTL_SECS}"
        )));
    }

    let data_dir = state.config.data_dir.clone();
    let req_opt = req.require_license;
    let ttl_opt = req.licensed_max_ttl_secs;
    tokio::task::spawn_blocking(move || -> Result<(), ApiError> {
        let mut file_cfg = load_relay_file(&data_dir).unwrap_or_default();
        if let Some(r) = req_opt {
            file_cfg.require_license = Some(r);
        }
        if let Some(t) = ttl_opt {
            file_cfg.licensed_max_ttl_secs = Some(t);
        }
        save_relay_file(&data_dir, &file_cfg).map_err(|_| ApiError::Internal)
    })
    .await
    .map_err(|_| ApiError::Internal)??;

    {
        let mut cfg = state
            .license_config
            .write()
            .map_err(|_| ApiError::Internal)?;
        cfg.require_license = new_require;
        cfg.licensed_max_ttl_secs = new_ttl;
    }

    let fields_changed = match (
        req.require_license.is_some(),
        req.licensed_max_ttl_secs.is_some(),
    ) {
        (true, true) => "both",
        (true, false) => "require_license",
        (false, true) => "licensed_max_ttl_secs",
        (false, false) => "none",
    };
    tracing::info!(
        event = "admin_config_update",
        ts = now,
        fields_changed = fields_changed,
        status = 200u16
    );

    Ok(Envelope::ok(AdminConfigResponse {
        require_license: new_require,
        licensed_max_ttl_secs: new_ttl,
    })
    .into_response())
}

#[derive(Debug, Deserialize)]
struct DropsQuery {
    limit: Option<usize>,
}

#[derive(Debug, Serialize)]
struct AdminDropItem {
    db_key: String,
    state: String,
    chunk_count: u32,
    total_bytes: u64,
    expires_at: String,
    claimed_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct AdminDropsResponse {
    drops: Vec<AdminDropItem>,
}

async fn admin_drops(
    State(state): State<AppState>,
    Query(query): Query<DropsQuery>,
) -> Result<Response, ApiError> {
    let limit = query
        .limit
        .unwrap_or(DEFAULT_DROPS_LIMIT)
        .clamp(1, MAX_DROPS_LIMIT);
    let store = Arc::clone(&state.store);
    let rows = tokio::task::spawn_blocking(move || store.list_drops(limit))
        .await
        .map_err(|_| ApiError::Internal)??;

    let drops = rows
        .into_iter()
        .map(|r| AdminDropItem {
            db_key: r.db_key,
            state: r.state,
            chunk_count: r.chunk_count,
            total_bytes: r.total_bytes,
            expires_at: format_rfc3339(r.expires_at).unwrap_or_default(),
            claimed_at: r.claimed_at.and_then(format_rfc3339),
        })
        .collect();

    Ok(Envelope::ok(AdminDropsResponse { drops }).into_response())
}

#[derive(Debug, Serialize)]
struct AdminDeleteResponse {
    deleted: bool,
}

async fn admin_delete_drop(
    State(state): State<AppState>,
    AxumPath(db_key): AxumPath<String>,
) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    let log_id: String = db_key.chars().take(16).collect();
    let store = Arc::clone(&state.store);
    tokio::task::spawn_blocking(move || store.delete_drop_by_db_key(&db_key))
        .await
        .map_err(|_| ApiError::Internal)??;

    tracing::info!(
        event = "admin_drop_delete",
        ts = now,
        log_id = %log_id,
        status = 200u16
    );
    Ok(Envelope::ok(AdminDeleteResponse { deleted: true }).into_response())
}

async fn admin_delete_epoch(
    State(state): State<AppState>,
    AxumPath(kid): AxumPath<String>,
) -> Result<Response, ApiError> {
    let now = state.clock.now_secs();
    crate::credits::parse_kid(&kid)
        .map_err(|_| ApiError::BadRequest("invalid epoch kid (expected YYYY-MM)".to_string()))?;

    let store = Arc::clone(&state.store);
    let kid_for_db = kid.clone();
    let deleted = tokio::task::spawn_blocking(move || store.delete_epoch_key(&kid_for_db))
        .await
        .map_err(|_| ApiError::Internal)??;
    if !deleted {
        return Err(ApiError::DropNotFound);
    }

    tracing::info!(
        event = "admin_epoch_reset",
        ts = now,
        kid = %kid,
        status = 200u16
    );
    Ok(Envelope::ok(AdminDeleteResponse { deleted: true }).into_response())
}
