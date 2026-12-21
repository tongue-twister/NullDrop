//! Optional static web client serving, CORS middleware, and security headers
//! (docs/API.md §6).

use std::path::PathBuf;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_EXPOSE_HEADERS, CACHE_CONTROL, REFERRER_POLICY, VARY, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tower_http::services::{ServeDir, ServeFile};

use crate::error::ApiError;
use crate::handlers::{method_not_allowed_fallback, AppState};

pub const CSP_HEADER_VALUE: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; connect-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'";

static X_ROBOTS_TAG: HeaderName = HeaderName::from_static("x-robots-tag");
static COOP_HEADER: HeaderName = HeaderName::from_static("cross-origin-opener-policy");
static CSP_HEADER: HeaderName = HeaderName::from_static("content-security-policy");

/// Applies web security headers (`docs/API.md §6.3`) to a response.
pub fn apply_web_security_headers(resp: &mut Response, no_store: bool) {
    let headers = resp.headers_mut();
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        X_ROBOTS_TAG.clone(),
        HeaderValue::from_static("noindex, nofollow"),
    );
    headers.insert(COOP_HEADER.clone(), HeaderValue::from_static("same-origin"));
    headers.insert(
        CSP_HEADER.clone(),
        HeaderValue::from_static(CSP_HEADER_VALUE),
    );
    if no_store {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

/// Outer middleware handling `OPTIONS` preflight (bypassing rate limit and PoW),
/// exact-origin CORS headers (including on errors), and `Cache-Control: no-store`
/// on all `/v1/*` API responses.
pub async fn cors_and_cache_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let is_api = req.uri().path().starts_with("/v1/");
    let cors_active = !state.config.cors_origins.is_empty();
    let matched_origin = req
        .headers()
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .and_then(|origin| {
            state
                .config
                .cors_origins
                .iter()
                .find(|allowed| allowed.as_str() == origin)
                .cloned()
        });

    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if cors_active {
            resp.headers_mut()
                .insert(VARY, HeaderValue::from_static("Origin"));
        }
        if let Some(origin) = matched_origin {
            apply_cors_headers(&mut resp, &origin);
        }
        return resp;
    }

    let mut resp = next.run(req).await;
    if is_api {
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if cors_active {
        resp.headers_mut()
            .insert(VARY, HeaderValue::from_static("Origin"));
    }
    if let Some(origin) = matched_origin {
        apply_cors_headers(&mut resp, &origin);
    }
    resp
}

fn apply_cors_headers(resp: &mut Response, exact_origin: &str) {
    let Ok(origin_val) = HeaderValue::from_str(exact_origin) else {
        return;
    };
    let headers = resp.headers_mut();
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin_val);
    headers.insert(VARY, HeaderValue::from_static("Origin"));
    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type"),
    );
    headers.insert(
        ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("Retry-After"),
    );
}

/// Rejects path traversal attempts including percent-encoded `..`, slashes,
/// backslashes, and double-encoding (`%25`).
pub fn has_path_traversal(raw_path: &str) -> bool {
    let lower = raw_path.to_ascii_lowercase();
    lower.contains("..")
        || lower.contains('\\')
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%25")
        || lower.contains('\0')
        || lower.contains("%00")
}

/// Serves `<web_dir>/index.html` for `/` and `/d/:id` (`GET`/`HEAD` only).
pub async fn serve_spa_index(web_dir: PathBuf, req: Request) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        let mut resp = method_not_allowed_fallback().await;
        apply_web_security_headers(&mut resp, true);
        return resp;
    }
    let mut service = ServeFile::new(web_dir.join("index.html"));
    match service.try_call(req).await {
        Ok(resp) => {
            let mut resp = resp.into_response();
            apply_web_security_headers(&mut resp, true);
            resp
        }
        Err(_) => {
            let mut resp = ApiError::Internal.into_response();
            apply_web_security_headers(&mut resp, true);
            resp
        }
    }
}

/// Serves static files under `<web_dir>/assets` (`GET`/`HEAD` only, no
/// directory listing, traversal rejected).
pub async fn serve_web_asset(web_dir: PathBuf, req: Request) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        let mut resp = method_not_allowed_fallback().await;
        apply_web_security_headers(&mut resp, true);
        return resp;
    }
    if has_path_traversal(req.uri().path()) {
        let mut resp = ApiError::BadRequest("invalid asset path".to_string()).into_response();
        apply_web_security_headers(&mut resp, true);
        return resp;
    }

    // Strip the leading "/assets" prefix so ServeDir looks up inside `<web_dir>/assets`.
    let rel_path = req
        .uri()
        .path()
        .strip_prefix("/assets")
        .unwrap_or(req.uri().path());
    if rel_path.is_empty() || rel_path == "/" {
        let mut resp = ApiError::DropNotFound.into_response();
        apply_web_security_headers(&mut resp, true);
        return resp;
    }

    let mut inner_req = Request::builder()
        .method(req.method().clone())
        .uri(rel_path)
        .body(Body::empty())
        .unwrap_or_else(|_| Request::new(Body::empty()));
    *inner_req.headers_mut() = req.headers().clone();

    let mut service = ServeDir::new(web_dir.join("assets")).append_index_html_on_directories(false);
    match service.try_call(inner_req).await {
        Ok(resp) => {
            let mut resp = resp.into_response();
            // ServeDir returns 404 or 307 for directories when append_index_html_on_directories(false);
            // normalize any directory redirect to 404 so directories are never exposed.
            if resp.status().is_redirection() {
                let mut not_found = ApiError::DropNotFound.into_response();
                apply_web_security_headers(&mut not_found, true);
                return not_found;
            }
            apply_web_security_headers(&mut resp, false);
            resp
        }
        Err(_) => {
            let mut resp = ApiError::Internal.into_response();
            apply_web_security_headers(&mut resp, true);
            resp
        }
    }
}
