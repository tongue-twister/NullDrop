//! Integration tests for optional static web serving, path traversal protection,
//! security headers, and CORS middleware (docs/API.md §6).

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Method, Request, StatusCode};
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

use nulldrop_relay::clock::FakeClock;
use nulldrop_relay::config::{ConfigError, RelayConfig};
use nulldrop_relay::handlers::{build_router, build_router_with_web, AppState};
use nulldrop_relay::web::{EmbeddedSource, WebSource, CSP_HEADER_VALUE};

fn setup_web_dir() -> TempDir {
    let dir = TempDir::new().expect("web tempdir");
    fs::write(
        dir.path().join("index.html"),
        "<!doctype html><title>NullDrop</title>",
    )
    .unwrap();
    fs::create_dir_all(dir.path().join("assets/sub")).unwrap();
    fs::write(dir.path().join("assets/app.js"), "console.log('ok');").unwrap();
    fs::write(dir.path().join("secret.txt"), "top-secret").unwrap();
    dir
}

fn req_with_ip(method: Method, uri: &str, origin: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(o) = origin {
        builder = builder.header(header::ORIGIN, o);
    }
    let mut req = builder.body(Body::empty()).expect("request");
    req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 50)),
        4444,
    )));
    req
}

#[tokio::test]
async fn static_web_disabled_when_web_dir_unset() {
    let data = TempDir::new().unwrap();
    let cfg = RelayConfig {
        data_dir: data.path().to_path_buf(),
        web_dir: None,
        ..RelayConfig::default()
    };
    let state = AppState::new(cfg, Arc::new(FakeClock::new(1_700_000_000))).unwrap();
    let app = build_router(state);

    let resp = app
        .oneshot(req_with_ip(Method::GET, "/", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn static_web_spa_assets_headers_methods_and_traversal() {
    let data = TempDir::new().unwrap();
    let web = setup_web_dir();
    let cfg = RelayConfig {
        data_dir: data.path().to_path_buf(),
        web_dir: Some(web.path().to_path_buf()),
        ..RelayConfig::default()
    };
    let state = AppState::new(cfg, Arc::new(FakeClock::new(1_700_000_000))).unwrap();
    let app = build_router(state);

    // GET / and /d/<id> return index.html with all required security headers + Cache-Control: no-store
    for path in ["/", "/d/AAAAAAAAAAAAAAAAAAAAAA"] {
        let resp = app
            .clone()
            .oneshot(req_with_ip(Method::GET, path, None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");
        assert_eq!(
            resp.headers().get(header::REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers().get("x-robots-tag").unwrap(),
            "noindex, nofollow"
        );
        assert_eq!(
            resp.headers().get("cross-origin-opener-policy").unwrap(),
            "same-origin"
        );
        assert_eq!(
            resp.headers().get("content-security-policy").unwrap(),
            CSP_HEADER_VALUE
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("NullDrop"));
    }

    // HEAD / works
    let resp = app
        .clone()
        .oneshot(req_with_ip(Method::HEAD, "/", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // POST / and POST /assets/app.js -> 405 BAD_REQUEST JSON envelope with security headers + no-store
    for path in ["/", "/d/AAAAAAAAAAAAAAAAAAAAAA", "/assets/app.js"] {
        let resp = app
            .clone()
            .oneshot(req_with_ip(Method::POST, path, None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED, "path={path}");
        assert_eq!(
            resp.headers().get(header::REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers().get("x-robots-tag").unwrap(),
            "noindex, nofollow"
        );
        assert_eq!(
            resp.headers().get("cross-origin-opener-policy").unwrap(),
            "same-origin"
        );
        assert_eq!(
            resp.headers().get("content-security-policy").unwrap(),
            CSP_HEADER_VALUE
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"]["code"], "BAD_REQUEST");
    }

    // Valid asset under /assets/app.js served with security headers
    let resp = app
        .clone()
        .oneshot(req_with_ip(Method::GET, "/assets/app.js", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("content-security-policy").unwrap(),
        CSP_HEADER_VALUE
    );

    // Directory listing disabled
    let resp = app
        .clone()
        .oneshot(req_with_ip(Method::GET, "/assets/sub", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Path traversal (literal, percent-encoded, double-encoded) rejected
    for bad in [
        "/assets/../secret.txt",
        "/assets/%2e%2e/secret.txt",
        "/assets/%2E%2E/secret.txt",
        "/assets/%252e%252e/secret.txt",
        "/assets/..%2fsecret.txt",
        "/assets/..%5csecret.txt",
    ] {
        let resp = app
            .clone()
            .oneshot(req_with_ip(Method::GET, bad, None))
            .await
            .unwrap();
        assert!(
            resp.status() == StatusCode::BAD_REQUEST || resp.status() == StatusCode::NOT_FOUND,
            "traversal {bad} returned {}",
            resp.status()
        );
    }
}

#[tokio::test]
async fn cors_exact_origin_preflight_bypasses_limits_and_headers_on_errors() {
    let data = TempDir::new().unwrap();
    let cfg = RelayConfig {
        data_dir: data.path().to_path_buf(),
        cors_origins: vec!["https://app.example".to_string()],
        ..RelayConfig::default()
    };
    let state = AppState::new(cfg, Arc::new(FakeClock::new(1_700_000_000))).unwrap();
    let app = build_router(state);

    // OPTIONS preflight with matched origin: 204, exact CORS headers, bypasses rate limit (run 30 times)
    for _ in 0..30 {
        let resp = app
            .clone()
            .oneshot(req_with_ip(
                Method::OPTIONS,
                "/v1/pow/challenge",
                Some("https://app.example"),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "https://app.example"
        );
        assert_eq!(resp.headers().get(header::VARY).unwrap(), "Origin");
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_METHODS)
                .unwrap(),
            "GET, POST, PUT, DELETE, OPTIONS"
        );
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
                .unwrap(),
            "Content-Type"
        );
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_EXPOSE_HEADERS)
                .unwrap(),
            "Retry-After, X-Drop-Expires-At"
        );
        assert!(resp
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .is_none());
    }

    // Unmatched origin gets NO CORS headers
    let resp = app
        .clone()
        .oneshot(req_with_ip(
            Method::POST,
            "/v1/pow/challenge",
            Some("https://evil.example"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );

    // Matched origin on error response (404) still includes CORS headers and Cache-Control: no-store
    let resp = app
        .clone()
        .oneshot(req_with_ip(
            Method::POST,
            "/v1/drops/AAAAAAAAAAAAAAAAAAAAAA/claim",
            Some("https://app.example"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        resp.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "https://app.example"
    );
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
}

#[test]
fn config_rejects_wildcard_cors_origin() {
    let cfg = RelayConfig {
        cors_origins: vec!["*".to_string()],
        ..RelayConfig::default()
    };
    let err = cfg.validate().unwrap_err();
    assert!(matches!(err, ConfigError::Invalid(_)));
}

#[test]
fn config_rejects_missing_web_dir() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("does-not-exist");
    let cfg = RelayConfig {
        web_dir: Some(missing),
        ..RelayConfig::default()
    };
    let err = cfg.validate().unwrap_err();
    assert!(matches!(err, ConfigError::Invalid(_)));
}

#[tokio::test]
async fn cors_vary_origin_emitted_for_unmatched_static_and_matched_api() {
    let data = TempDir::new().unwrap();
    let web = setup_web_dir();
    let cfg = RelayConfig {
        data_dir: data.path().to_path_buf(),
        web_dir: Some(web.path().to_path_buf()),
        cors_origins: vec!["https://app.example".to_string()],
        ..RelayConfig::default()
    };
    let state = AppState::new(cfg, Arc::new(FakeClock::new(1_700_000_000))).unwrap();
    let app = build_router(state);

    // Static /assets/* from non-matching Origin: Vary: Origin present, no ACAO
    let resp = app
        .clone()
        .oneshot(req_with_ip(
            Method::GET,
            "/assets/app.js",
            Some("https://other.example"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(header::VARY).unwrap(), "Origin");
    assert!(resp
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());

    // Matching-Origin API response: both Vary: Origin and exact ACAO present
    let resp = app
        .clone()
        .oneshot(req_with_ip(
            Method::POST,
            "/v1/pow/challenge",
            Some("https://app.example"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(header::VARY).unwrap(), "Origin");
    assert_eq!(
        resp.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "https://app.example"
    );
}

static TEST_EMBEDDED_DIR: include_dir::Dir<'static> = include_dir::Dir::new(
    "",
    &[
        include_dir::DirEntry::File(include_dir::File::new(
            "index.html",
            b"<!doctype html><title>NullDrop Embedded</title>",
        )),
        include_dir::DirEntry::File(include_dir::File::new("secret.txt", b"top-secret")),
        include_dir::DirEntry::Dir(include_dir::Dir::new(
            "assets",
            &[
                include_dir::DirEntry::File(include_dir::File::new(
                    "assets/app.js",
                    b"console.log('embedded');",
                )),
                include_dir::DirEntry::File(include_dir::File::new(
                    "assets/logo.svg",
                    b"<svg xmlns='http://www.w3.org/2000/svg'/>",
                )),
                include_dir::DirEntry::Dir(include_dir::Dir::new(
                    "assets/fonts",
                    &[include_dir::DirEntry::File(include_dir::File::new(
                        "assets/fonts/Inter.woff2",
                        b"wOF2mockfontbytes",
                    ))],
                )),
            ],
        )),
    ],
);

#[tokio::test]
async fn embedded_source_serves_spa_assets_content_types_headers_and_rejects_traversal() {
    let data = TempDir::new().unwrap();
    let cfg = RelayConfig {
        data_dir: data.path().to_path_buf(),
        web_dir: None,
        ..RelayConfig::default()
    };
    let state = AppState::new(cfg, Arc::new(FakeClock::new(1_700_000_000))).unwrap();
    let web_source: Arc<dyn WebSource> = Arc::new(EmbeddedSource::new(&TEST_EMBEDDED_DIR));
    let app = build_router_with_web(state, Some(web_source));

    // CSP includes font-src 'self'
    assert!(CSP_HEADER_VALUE.contains("font-src 'self'"));

    // GET / and /d/<id> return index.html with security headers + Cache-Control: no-store
    for path in ["/", "/d/AAAAAAAAAAAAAAAAAAAAAA"] {
        let resp = app
            .clone()
            .oneshot(req_with_ip(Method::GET, path, None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            resp.headers().get("content-security-policy").unwrap(),
            CSP_HEADER_VALUE
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("NullDrop Embedded"));
    }

    // HEAD / returns 200 with empty body
    let resp = app
        .clone()
        .oneshot(req_with_ip(Method::HEAD, "/", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    assert!(body.is_empty());

    // Assets with exact Content-Types (.js, .woff2, .svg)
    let asset_cases = [
        ("/assets/app.js", "application/javascript; charset=utf-8"),
        ("/assets/fonts/Inter.woff2", "font/woff2"),
        ("/assets/logo.svg", "image/svg+xml"),
    ];
    for (path, expected_ct) in asset_cases {
        let resp = app
            .clone()
            .oneshot(req_with_ip(Method::GET, path, None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            expected_ct,
            "path={path}"
        );
        assert_eq!(
            resp.headers().get("content-security-policy").unwrap(),
            CSP_HEADER_VALUE
        );
        assert!(
            resp.headers().get(header::CACHE_CONTROL).is_none(),
            "static asset {path} should not set no-store"
        );
    }

    // POST rejected with 405 BAD_REQUEST + security headers + no-store
    for path in ["/", "/d/AAAAAAAAAAAAAAAAAAAAAA", "/assets/app.js"] {
        let resp = app
            .clone()
            .oneshot(req_with_ip(Method::POST, path, None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED, "path={path}");
        assert_eq!(
            resp.headers().get("content-security-policy").unwrap(),
            CSP_HEADER_VALUE
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
    }

    // Directory listing disabled
    let resp = app
        .clone()
        .oneshot(req_with_ip(Method::GET, "/assets/fonts", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Path traversal rejected
    for bad in [
        "/assets/../secret.txt",
        "/assets/%2e%2e/secret.txt",
        "/assets/%2E%2E/secret.txt",
        "/assets/%252e%252e/secret.txt",
        "/assets/..%2fsecret.txt",
        "/assets/..%5csecret.txt",
    ] {
        let resp = app
            .clone()
            .oneshot(req_with_ip(Method::GET, bad, None))
            .await
            .unwrap();
        assert!(
            resp.status() == StatusCode::BAD_REQUEST || resp.status() == StatusCode::NOT_FOUND,
            "traversal {bad} returned {}",
            resp.status()
        );
    }
}
