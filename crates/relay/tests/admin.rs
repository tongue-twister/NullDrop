//! Integration tests for NullDrop v1.8.0 operator Admin API, hot-reload,
//! `relay.json` config precedence, and `GET /v1/capabilities` admin flags.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nulldrop_license::{der_to_pem, generate_keypair, verify_blob};
use nulldrop_relay::config::{
    load_config_with_file, save_relay_file, warn_if_privkey_mismatch, RelayFileConfig,
    RelayFlagOverrides,
};
use nulldrop_relay::pow::verify_pow;
use nulldrop_relay::{build_router, AppState, Clock, FakeClock, RelayConfig};
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

/// Serializes tests that mutate process-wide environment variables.
fn env_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

struct EnvGuard {
    key: &'static str,
    prev: Option<String>,
}

impl EnvGuard {
    fn set(key: &'static str, val: &str) -> Self {
        let prev = std::env::var(key).ok();
        std::env::set_var(key, val);
        Self { key, prev }
    }

    fn remove(key: &'static str) -> Self {
        let prev = std::env::var(key).ok();
        std::env::remove_var(key);
        Self { key, prev }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        if let Some(ref v) = self.prev {
            std::env::set_var(self.key, v);
        } else {
            std::env::remove_var(self.key);
        }
    }
}

struct AdminHarness {
    _dir: TempDir,
    data_dir: std::path::PathBuf,
    clock: Arc<FakeClock>,
    state: AppState,
    app: axum::Router,
}

impl AdminHarness {
    fn new(mut cfg: RelayConfig) -> Self {
        let dir = TempDir::new().expect("temp dir");
        let data_dir = dir.path().to_path_buf();
        cfg.data_dir = data_dir.clone();
        cfg.pow_difficulty = 8;
        cfg.pow_adaptive_threshold = 10_000;
        cfg.pow_max_difficulty = 8;
        let clock = Arc::new(FakeClock::new(1_766_700_000));
        let state = AppState::new(cfg, clock.clone() as Arc<dyn Clock>).expect("AppState");
        let app = build_router(state.clone());
        Self {
            _dir: dir,
            data_dir,
            clock,
            state,
            app,
        }
    }

    async fn send(&self, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let resp = self.app.clone().oneshot(req).await.expect("oneshot");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, headers, bytes)
    }

    fn req(&self, method: Method, uri: &str, ip: IpAddr, body: Body) -> Request<Body> {
        let mut builder = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header("host", "localhost:8080");
        if method == Method::POST && uri.starts_with("/admin/") {
            builder = builder.header("content-type", "application/json");
        }
        let mut req = builder.body(body).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(ip, 50_000)));
        req
    }

    async fn solve_and_create_drop(&self, license: Option<&str>) -> (StatusCode, Value) {
        let (s, _, b) = self
            .send(self.req(
                Method::POST,
                "/v1/pow/challenge",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Body::empty(),
            ))
            .await;
        assert_eq!(s, StatusCode::OK);
        let ch: Value = serde_json::from_slice(&b).unwrap();
        let nonce_hex = ch["data"]["nonce"].as_str().unwrap();
        let diff = ch["data"]["difficulty"].as_u64().unwrap() as u8;
        let nonce_bytes: [u8; 32] = hex::decode(nonce_hex).unwrap().try_into().unwrap();
        let mut counter = 0u64;
        while !verify_pow(&nonce_bytes, counter, diff) {
            counter += 1;
        }
        let mut payload = serde_json::json!({
            "pow": { "nonce": nonce_hex, "counter": counter }
        });
        if let Some(lic) = license {
            payload["license"] = serde_json::json!(lic);
        }
        let (s, _, b) = self
            .send(self.req(
                Method::POST,
                "/v1/drops",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Body::from(payload.to_string()),
            ))
            .await;
        (s, serde_json::from_slice(&b).unwrap())
    }
}

fn loopback() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

fn remote_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))
}

#[tokio::test]
async fn admin_localhost_allowed_when_no_token() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());

    let (s, headers, bytes) = h
        .send(h.req(Method::GET, "/admin/status", loopback(), Body::empty()))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert!(headers.get("access-control-allow-origin").is_none());
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["data"]["build"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["data"]["license_config"]["configured"], false);
}

#[tokio::test]
async fn admin_rejects_non_loopback_when_no_token() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());

    let (s, _, _) = h
        .send(h.req(Method::GET, "/admin/status", remote_ip(), Body::empty()))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_rejects_when_xff_present_even_localhost() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());

    let mut req = h.req(Method::GET, "/admin/status", loopback(), Body::empty());
    req.headers_mut()
        .insert("x-forwarded-for", "1.2.3.4".parse().unwrap());
    let (s, _, _) = h.send(req).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_rejects_when_trust_proxy_true() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let cfg = RelayConfig {
        trust_proxy: true,
        ..RelayConfig::default()
    };
    let h = AdminHarness::new(cfg);

    let (s, _, _) = h
        .send(h.req(Method::GET, "/admin/status", loopback(), Body::empty()))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_requires_bearer_when_token_set() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::set("NULLDROP_ADMIN_TOKEN", "supersecret-token-value-32-bytes!");
    let h = AdminHarness::new(RelayConfig::default());

    let (s, _, bytes) = h
        .send(h.req(Method::GET, "/admin/status", loopback(), Body::empty()))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "ADMIN_AUTH_REQUIRED");
}

#[tokio::test]
async fn admin_rejects_wrong_bearer_token() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::set("NULLDROP_ADMIN_TOKEN", "correct-token-1234567890abcdef");
    let h = AdminHarness::new(RelayConfig::default());

    let mut req = h.req(Method::GET, "/admin/status", remote_ip(), Body::empty());
    req.headers_mut()
        .insert("authorization", "Bearer wrong-token".parse().unwrap());
    let (s, _, _) = h.send(req).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_allows_correct_bearer_token() {
    let _lock = env_lock().lock().unwrap();
    let token = "correct-token-1234567890abcdef";
    let _g = EnvGuard::set("NULLDROP_ADMIN_TOKEN", token);
    let h = AdminHarness::new(RelayConfig::default());

    let mut req = h.req(Method::GET, "/admin/status", remote_ip(), Body::empty());
    req.headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let (s, _, _) = h.send(req).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn admin_origin_mismatch_rejected() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let cfg = RelayConfig {
        cors_origins: vec!["https://evil.com".to_string()],
        ..RelayConfig::default()
    };
    let h = AdminHarness::new(cfg);

    let mut req = h.req(Method::GET, "/admin/status", loopback(), Body::empty());
    req.headers_mut()
        .insert("origin", "https://evil.com".parse().unwrap());
    let (s, headers, bytes) = h.send(req).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(headers.get("access-control-allow-origin").is_none());
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "ADMIN_ORIGIN_MISMATCH");
}

#[tokio::test]
async fn admin_origin_same_origin_accepted() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());

    let mut req = h.req(Method::GET, "/admin/status", loopback(), Body::empty());
    req.headers_mut()
        .insert("origin", "http://localhost:8080".parse().unwrap());
    let (s, _, _) = h.send(req).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn admin_keygen_creates_files_and_returns_pubkey() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());

    let (s, _, bytes) = h
        .send(h.req(Method::POST, "/admin/keygen", loopback(), Body::from("{}")))
        .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let pubkey = v["data"]["pubkey"].as_str().unwrap();
    assert_eq!(pubkey.len(), 43);
    assert!(h.data_dir.join("privkey.pem").exists());
    assert!(h.data_dir.join("relay.json").exists());
    assert!(!warn_if_privkey_mismatch(
        &h.data_dir,
        h.state.license_config.read().unwrap().license_pubkey
    ));
}

#[tokio::test]
async fn admin_keygen_moves_existing_privkey_to_bak() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());

    let (s, _, _) = h
        .send(h.req(Method::POST, "/admin/keygen", loopback(), Body::from("{}")))
        .await;
    assert_eq!(s, StatusCode::OK);
    let first_priv = std::fs::read(h.data_dir.join("privkey.pem")).unwrap();

    h.clock.advance(42);
    let (s, _, _) = h
        .send(h.req(Method::POST, "/admin/keygen", loopback(), Body::from("{}")))
        .await;
    assert_eq!(s, StatusCode::OK);

    let bak_path = h
        .data_dir
        .join(format!("privkey.pem.bak-{}", h.clock.now_secs()));
    assert!(
        bak_path.exists(),
        "expected backup file at {}",
        bak_path.display()
    );
    assert_eq!(std::fs::read(&bak_path).unwrap(), first_priv);
}

#[tokio::test]
async fn admin_issue_produces_valid_license() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());

    // Without privkey -> 400 ADMIN_NO_PRIVKEY
    let issue_body = serde_json::json!({
        "tier": "pro",
        "max_ttl_secs": 7_776_000,
        "max_drop_bytes": 26_843_545_600u64,
        "valid_days": 30,
        "max_uses": 1
    })
    .to_string();
    let (s, _, bytes) = h
        .send(h.req(
            Method::POST,
            "/admin/issue",
            loopback(),
            Body::from(issue_body.clone()),
        ))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "ADMIN_NO_PRIVKEY");

    // Keygen then issue
    let (s, _, _) = h
        .send(h.req(Method::POST, "/admin/keygen", loopback(), Body::from("{}")))
        .await;
    assert_eq!(s, StatusCode::OK);

    let (s, _, bytes) = h
        .send(h.req(
            Method::POST,
            "/admin/issue",
            loopback(),
            Body::from(issue_body),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let blob = v["data"]["blob"].as_str().unwrap();
    let pubkey = h
        .state
        .license_config
        .read()
        .unwrap()
        .license_pubkey
        .unwrap();
    let verified = verify_blob(blob, &pubkey, h.clock.now_secs() as u64).expect("valid license");
    assert_eq!(verified.tier, "pro");
    assert_eq!(verified.max_uses, 1);
}

#[tokio::test]
async fn admin_issue_rejects_max_uses_not_1() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());
    let _ = h
        .send(h.req(Method::POST, "/admin/keygen", loopback(), Body::from("{}")))
        .await;

    let body = serde_json::json!({
        "tier": "pro",
        "max_ttl_secs": 86400,
        "max_drop_bytes": 1024,
        "valid_days": 30,
        "max_uses": 2
    })
    .to_string();
    let (s, _, _) = h
        .send(h.req(Method::POST, "/admin/issue", loopback(), Body::from(body)))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn admin_issue_rejects_max_ttl_above_config() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());
    let _ = h
        .send(h.req(Method::POST, "/admin/keygen", loopback(), Body::from("{}")))
        .await;

    let body = serde_json::json!({
        "tier": "pro",
        "max_ttl_secs": 31_536_000,
        "max_drop_bytes": 1024,
        "valid_days": 30,
        "max_uses": 1
    })
    .to_string();
    let (s, _, bytes) = h
        .send(h.req(Method::POST, "/admin/issue", loopback(), Body::from(body)))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("max_ttl exceeds relay's licensed max"));
}

#[tokio::test]
async fn admin_config_updates_relay_json_and_hot_reloads() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());
    let _ = h
        .send(h.req(Method::POST, "/admin/keygen", loopback(), Body::from("{}")))
        .await;

    let body = serde_json::json!({
        "require_license": true,
        "licensed_max_ttl_secs": 2_592_000
    })
    .to_string();
    let (s, _, bytes) = h
        .send(h.req(Method::POST, "/admin/config", loopback(), Body::from(body)))
        .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["data"]["require_license"], true);
    assert_eq!(v["data"]["licensed_max_ttl_secs"], 2_592_000);

    let saved: RelayFileConfig =
        serde_json::from_str(&std::fs::read_to_string(h.data_dir.join("relay.json")).unwrap())
            .unwrap();
    assert_eq!(saved.require_license, Some(true));
    assert_eq!(saved.licensed_max_ttl_secs, Some(2_592_000));
}

#[tokio::test]
async fn admin_config_rejects_require_license_without_pubkey() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());

    let body = serde_json::json!({ "require_license": true }).to_string();
    let (s, _, bytes) = h
        .send(h.req(Method::POST, "/admin/config", loopback(), Body::from(body)))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "ADMIN_INVALID_CONFIG");
}

#[tokio::test]
async fn admin_drops_returns_64_char_db_key_and_delete_works() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());

    let (s, _) = h.solve_and_create_drop(None).await;
    assert_eq!(s, StatusCode::OK);

    let (s, _, bytes) = h
        .send(h.req(Method::GET, "/admin/drops", loopback(), Body::empty()))
        .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let drops = v["data"]["drops"].as_array().unwrap();
    assert_eq!(drops.len(), 1);
    let db_key = drops[0]["db_key"].as_str().unwrap();
    assert_eq!(db_key.len(), 64);

    // Delete works
    let (s, _, bytes) = h
        .send(h.req(
            Method::DELETE,
            &format!("/admin/drops/{db_key}"),
            loopback(),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["data"]["deleted"], true);

    // Delete missing -> 404
    let (s, _, _) = h
        .send(h.req(
            Method::DELETE,
            &format!("/admin/drops/{db_key}"),
            loopback(),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn capabilities_admin_flags_respect_loopback_and_token() {
    let _lock = env_lock().lock().unwrap();
    let h = AdminHarness::new(RelayConfig::default());

    {
        let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
        let (s, _, b) = h
            .send(h.req(Method::GET, "/v1/capabilities", loopback(), Body::empty()))
            .await;
        assert_eq!(s, StatusCode::OK);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["data"]["admin_enabled"], true);
        assert_eq!(v["data"]["admin_auth_required"], false);

        let (s, _, b) = h
            .send(h.req(Method::GET, "/v1/capabilities", remote_ip(), Body::empty()))
            .await;
        assert_eq!(s, StatusCode::OK);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["data"]["admin_enabled"], false);
        assert_eq!(v["data"]["admin_auth_required"], false);
    }

    {
        let _g = EnvGuard::set("NULLDROP_ADMIN_TOKEN", "test-token-value");
        let (s, _, b) = h
            .send(h.req(Method::GET, "/v1/capabilities", remote_ip(), Body::empty()))
            .await;
        assert_eq!(s, StatusCode::OK);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["data"]["admin_enabled"], true);
        assert_eq!(v["data"]["admin_auth_required"], true);
    }
}

#[tokio::test]
async fn hot_reload_config_change_affects_next_post_drops() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());

    // Initially unlicensed POST /v1/drops succeeds
    let (s, _) = h.solve_and_create_drop(None).await;
    assert_eq!(s, StatusCode::OK);

    // Keygen + enable require_license=true live (no restart)
    let (s, _, _) = h
        .send(h.req(Method::POST, "/admin/keygen", loopback(), Body::from("{}")))
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = h
        .send(h.req(
            Method::POST,
            "/admin/config",
            loopback(),
            Body::from(r#"{"require_license":true}"#),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    // Next unlicensed POST /v1/drops immediately returns 401 LICENSE_REQUIRED
    let (s, v) = h.solve_and_create_drop(None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"]["code"], "LICENSE_REQUIRED");
}

#[test]
fn relay_json_precedence_and_privkey_mismatch_warning() {
    let _lock = env_lock().lock().unwrap();
    let dir = TempDir::new().unwrap();
    let (der1, pk1) = generate_keypair().unwrap();
    let (_der2, pk2) = generate_keypair().unwrap();
    let pk1_b64 = URL_SAFE_NO_PAD.encode(pk1);
    let pk2_b64 = URL_SAFE_NO_PAD.encode(pk2);

    save_relay_file(
        dir.path(),
        &RelayFileConfig {
            license_pubkey: Some(pk1_b64.clone()),
            require_license: Some(false),
            licensed_max_ttl_secs: Some(1_000_000),
        },
    )
    .unwrap();

    // 1. File layer applies when env & flags unset
    {
        let _g0 = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
        let _g1 = EnvGuard::remove("NULLDROP_LICENSE_PUBKEY");
        let _g2 = EnvGuard::remove("NULLDROP_REQUIRE_LICENSE");
        let _g3 = EnvGuard::remove("NULLDROP_LICENSED_MAX_TTL_SECS");
        let cfg = load_config_with_file(dir.path(), &RelayFlagOverrides::default()).unwrap();
        assert_eq!(cfg.license_pubkey, Some(pk1));
        assert_eq!(cfg.licensed_max_ttl_secs, 1_000_000);
    }

    // 2. Env overrides file
    {
        let _g1 = EnvGuard::set("NULLDROP_LICENSE_PUBKEY", &pk2_b64);
        let _g2 = EnvGuard::set("NULLDROP_LICENSED_MAX_TTL_SECS", "2000000");
        let cfg = load_config_with_file(dir.path(), &RelayFlagOverrides::default()).unwrap();
        assert_eq!(cfg.license_pubkey, Some(pk2));
        assert_eq!(cfg.licensed_max_ttl_secs, 2_000_000);

        // 3. Flag overrides env
        let cfg2 = load_config_with_file(
            dir.path(),
            &RelayFlagOverrides {
                license_pubkey: Some(pk1_b64.clone()),
                licensed_max_ttl_secs: Some(3_000_000),
                ..RelayFlagOverrides::default()
            },
        )
        .unwrap();
        assert_eq!(cfg2.license_pubkey, Some(pk1));
        assert_eq!(cfg2.licensed_max_ttl_secs, 3_000_000);
    }

    // 4. Privkey mismatch detection
    let pem1 = der_to_pem("PRIVATE KEY", &der1);
    std::fs::write(dir.path().join("privkey.pem"), pem1.as_bytes()).unwrap();
    assert!(!warn_if_privkey_mismatch(dir.path(), Some(pk1)));
    assert!(warn_if_privkey_mismatch(dir.path(), Some(pk2)));
}

#[test]
fn startup_rejects_short_admin_token() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::set("NULLDROP_ADMIN_TOKEN", "admin");
    let err = RelayConfig::default()
        .validate()
        .expect_err("short admin token must be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("at least 32 characters"),
        "unexpected error message: {msg}"
    );

    // 32-char token accepted (with warning)
    let _g32 = EnvGuard::set("NULLDROP_ADMIN_TOKEN", &"a".repeat(32));
    RelayConfig::default()
        .validate()
        .expect("32-char admin token should be accepted");

    // 64-char token accepted (no warning)
    let _g64 = EnvGuard::set("NULLDROP_ADMIN_TOKEN", &"b".repeat(64));
    RelayConfig::default()
        .validate()
        .expect("64-char admin token should be accepted");
}

#[test]
fn concurrent_save_relay_file_no_temp_collision() {
    let dir = TempDir::new().unwrap();
    let data_dir = Arc::new(dir.path().to_path_buf());
    let mut handles = Vec::new();
    for i in 0..8u64 {
        let d = Arc::clone(&data_dir);
        handles.push(std::thread::spawn(move || {
            for j in 0..5u64 {
                save_relay_file(
                    &d,
                    &RelayFileConfig {
                        license_pubkey: None,
                        require_license: Some(false),
                        licensed_max_ttl_secs: Some(86_400 + i * 100 + j),
                    },
                )
                .expect("save_relay_file must not collide on temp file");
            }
        }));
    }
    for h in handles {
        h.join().expect("thread panicked");
    }
    assert!(data_dir.join("relay.json").exists());
}

#[tokio::test]
async fn admin_keygen_handles_same_second_backup_collision() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());

    // First keygen creates privkey.pem
    let (s, _, _) = h
        .send(h.req(Method::POST, "/admin/keygen", loopback(), Body::from("{}")))
        .await;
    assert_eq!(s, StatusCode::OK);
    let priv1 = std::fs::read(h.data_dir.join("privkey.pem")).unwrap();

    // Second keygen in same second -> privkey.pem.bak-{now}
    let (s, _, _) = h
        .send(h.req(Method::POST, "/admin/keygen", loopback(), Body::from("{}")))
        .await;
    assert_eq!(s, StatusCode::OK);
    let priv2 = std::fs::read(h.data_dir.join("privkey.pem")).unwrap();

    // Third keygen in same second -> privkey.pem.bak-{now}.1
    let (s, _, _) = h
        .send(h.req(Method::POST, "/admin/keygen", loopback(), Body::from("{}")))
        .await;
    assert_eq!(s, StatusCode::OK);

    let now = h.clock.now_secs();
    let bak0 = h.data_dir.join(format!("privkey.pem.bak-{now}"));
    let bak1 = h.data_dir.join(format!("privkey.pem.bak-{now}.1"));
    assert!(bak0.exists(), "expected {}", bak0.display());
    assert!(bak1.exists(), "expected {}", bak1.display());
    assert_eq!(std::fs::read(&bak0).unwrap(), priv1);
    assert_eq!(std::fs::read(&bak1).unwrap(), priv2);
}

#[tokio::test]
async fn admin_absent_connect_info_returns_403() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());

    let req = Request::builder()
        .method(Method::GET)
        .uri("/admin/status")
        .header("host", "localhost:8080")
        .body(Body::empty())
        .unwrap();
    let (s, _, _) = h.send(req).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_forwarded_header_requires_token() {
    let _lock = env_lock().lock().unwrap();
    let h = AdminHarness::new(RelayConfig::default());

    {
        let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
        let mut req = h.req(Method::GET, "/admin/status", loopback(), Body::empty());
        req.headers_mut()
            .insert("forwarded", "for=1.2.3.4".parse().unwrap());
        let (s, _, _) = h.send(req).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }

    {
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let _g = EnvGuard::set("NULLDROP_ADMIN_TOKEN", token);
        let mut req = h.req(Method::GET, "/admin/status", loopback(), Body::empty());
        req.headers_mut()
            .insert("forwarded", "for=1.2.3.4".parse().unwrap());
        req.headers_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        let (s, _, _) = h.send(req).await;
        assert_eq!(s, StatusCode::OK);
    }
}

#[tokio::test]
async fn admin_x_real_ip_header_requires_token() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());

    let mut req = h.req(Method::GET, "/admin/status", loopback(), Body::empty());
    req.headers_mut()
        .insert("x-real-ip", "1.2.3.4".parse().unwrap());
    let (s, _, _) = h.send(req).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_origin_null_rejected() {
    let _lock = env_lock().lock().unwrap();
    let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
    let h = AdminHarness::new(RelayConfig::default());

    let mut req = h.req(Method::GET, "/admin/status", loopback(), Body::empty());
    req.headers_mut().insert("origin", "null".parse().unwrap());
    let (s, _, bytes) = h.send(req).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "ADMIN_ORIGIN_MISMATCH");
}
