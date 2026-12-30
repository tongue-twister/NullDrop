//! Optional static web client serving, CORS middleware, and security headers
//! (docs/API.md §6).

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_EXPOSE_HEADERS, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, REFERRER_POLICY,
    VARY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use include_dir::Dir;
use tower_http::services::{ServeDir, ServeFile};

use crate::error::ApiError;
use crate::handlers::{method_not_allowed_fallback, AppState};

pub const CSP_HEADER_VALUE: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'";

static X_ROBOTS_TAG: HeaderName = HeaderName::from_static("x-robots-tag");
static COOP_HEADER: HeaderName = HeaderName::from_static("cross-origin-opener-policy");
static CSP_HEADER: HeaderName = HeaderName::from_static("content-security-policy");

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Source of static web client files (`index.html` and `/assets/*`).
pub trait WebSource: Send + Sync + 'static {
    fn serve_index(&self, req: Request) -> BoxFuture<'_, Response>;
    fn serve_asset(&self, rel_path: String, req: Request) -> BoxFuture<'_, Response>;
}

/// Filesystem-backed `WebSource` using `tower-http` `ServeDir`/`ServeFile`
/// (`NULLDROP_WEB_DIR`).
#[derive(Debug, Clone)]
pub struct FsSource {
    web_dir: PathBuf,
}

impl FsSource {
    pub fn new(web_dir: PathBuf) -> Self {
        Self { web_dir }
    }
}

impl WebSource for FsSource {
    fn serve_index(&self, req: Request) -> BoxFuture<'_, Response> {
        let index_path = self.web_dir.join("index.html");
        Box::pin(async move {
            let mut service = ServeFile::new(index_path);
            match service.try_call(req).await {
                Ok(resp) => resp.into_response(),
                Err(_) => ApiError::Internal.into_response(),
            }
        })
    }

    fn serve_asset(&self, rel_path: String, req: Request) -> BoxFuture<'_, Response> {
        let assets_dir = self.web_dir.join("assets");
        Box::pin(async move {
            let mut inner_req = Request::builder()
                .method(req.method().clone())
                .uri(&rel_path)
                .body(Body::empty())
                .unwrap_or_else(|_| Request::new(Body::empty()));
            *inner_req.headers_mut() = req.headers().clone();

            let mut service = ServeDir::new(assets_dir).append_index_html_on_directories(false);
            match service.try_call(inner_req).await {
                Ok(resp) => resp.into_response(),
                Err(_) => ApiError::Internal.into_response(),
            }
        })
    }
}

/// Compile-time embedded `WebSource` backed by `include_dir::Dir`.
#[derive(Clone, Copy)]
pub struct EmbeddedSource {
    dir: &'static Dir<'static>,
}

impl EmbeddedSource {
    pub const fn new(dir: &'static Dir<'static>) -> Self {
        Self { dir }
    }
}

fn content_type_for_path(path: &str) -> &'static str {
    let ext = path
        .rsplit('.')
        .next()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "wasm" => "application/wasm",
        "woff2" => "font/woff2",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "json" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn build_embedded_response(
    bytes: &'static [u8],
    content_type: &'static str,
    head_only: bool,
) -> Response {
    let body = if head_only {
        Body::empty()
    } else {
        Body::from(bytes)
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(len_val) = HeaderValue::from_str(&bytes.len().to_string()) {
        headers.insert(CONTENT_LENGTH, len_val);
    }
    resp
}

impl WebSource for EmbeddedSource {
    fn serve_index(&self, req: Request) -> BoxFuture<'_, Response> {
        let dir = self.dir;
        let head_only = req.method() == Method::HEAD;
        Box::pin(async move {
            match dir.get_file("index.html") {
                Some(file) => {
                    build_embedded_response(file.contents(), "text/html; charset=utf-8", head_only)
                }
                None => ApiError::DropNotFound.into_response(),
            }
        })
    }

    fn serve_asset(&self, rel_path: String, req: Request) -> BoxFuture<'_, Response> {
        let dir = self.dir;
        let head_only = req.method() == Method::HEAD;
        Box::pin(async move {
            let trimmed = rel_path.trim_start_matches('/');
            if trimmed.is_empty() {
                return ApiError::DropNotFound.into_response();
            }
            let lookup = format!("assets/{trimmed}");
            match dir.get_file(&lookup) {
                Some(file) => {
                    let ct = content_type_for_path(trimmed);
                    build_embedded_response(file.contents(), ct, head_only)
                }
                None => ApiError::DropNotFound.into_response(),
            }
        })
    }
}

/// Applies web security headers (`docs/API.md §6.3`) to a response.
pub fn apply_web_security_headers(resp: &mut Response, no_store: bool) {
    let headers = resp.headers_mut();
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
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
    let is_admin = req.uri().path().starts_with("/admin");
    let cors_active = !is_admin && !state.config.cors_origins.is_empty();
    let matched_origin = if is_admin {
        None
    } else {
        req.headers()
            .get(axum::http::header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .and_then(|origin| {
                state
                    .config
                    .cors_origins
                    .iter()
                    .find(|allowed| allowed.as_str() == origin)
                    .cloned()
            })
    };

    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if is_api || is_admin {
            let h = resp.headers_mut();
            h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            h.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
            h.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        }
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
    if is_api || is_admin {
        let h = resp.headers_mut();
        h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        h.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
        h.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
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
        HeaderValue::from_static("Retry-After, X-Drop-Expires-At"),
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

/// Serves `index.html` for `/` and `/d/:id` (`GET`/`HEAD` only).
pub async fn serve_spa_index(source: Arc<dyn WebSource>, req: Request) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        let mut resp = method_not_allowed_fallback().await;
        apply_web_security_headers(&mut resp, true);
        return resp;
    }
    let mut resp = source.serve_index(req).await;
    apply_web_security_headers(&mut resp, true);
    resp
}

/// Serves static files under `/assets/*` (`GET`/`HEAD` only, no directory
/// listing, traversal rejected).
pub async fn serve_web_asset(source: Arc<dyn WebSource>, req: Request) -> Response {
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

    // Strip the leading "/assets" prefix so the WebSource looks up inside assets/.
    let rel_path = req
        .uri()
        .path()
        .strip_prefix("/assets")
        .unwrap_or(req.uri().path())
        .to_string();
    if rel_path.is_empty() || rel_path == "/" {
        let mut resp = ApiError::DropNotFound.into_response();
        apply_web_security_headers(&mut resp, true);
        return resp;
    }

    let mut resp = source.serve_asset(rel_path, req).await;
    // ServeDir returns 404 or 307 for directories when append_index_html_on_directories(false);
    // normalize any directory redirect to 404 so directories are never exposed.
    if resp.status().is_redirection() {
        let mut not_found = ApiError::DropNotFound.into_response();
        apply_web_security_headers(&mut not_found, true);
        return not_found;
    }
    let no_store = !resp.status().is_success();
    apply_web_security_headers(&mut resp, no_store);
    resp
}
