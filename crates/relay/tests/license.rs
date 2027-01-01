//! Integration tests for Ed25519 paid-tier licenses, per-drop limits, and `/v1/capabilities`.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use nulldrop_license::{
    generate_keypair, generate_license_id, load_keypair_from_pkcs8_der, sign_blob, LicensePayload,
};
use nulldrop_relay::clock::{format_rfc3339, FakeClock};
use nulldrop_relay::config::{parse_license_pubkey_arg, RelayConfig};
use nulldrop_relay::handlers::{build_router, AppState};
use nulldrop_relay::pow::{decode_nonce_hex, verify_pow};
use nulldrop_relay::store::Store;
use rusqlite::Connection;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

const START_EPOCH: i64 = 1_780_000_000; // 2026-05-29T...Z

struct LicenseHarness {
    dir: TempDir,
    clock: Arc<FakeClock>,
    state: AppState,
    router: Router,
    priv_der: Vec<u8>,
}

impl LicenseHarness {
    fn new(mut config: RelayConfig, with_pubkey: bool) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let (priv_der, pubkey) = generate_keypair().expect("keygen");
        config.data_dir = dir.path().to_path_buf();
        config.pow_difficulty = 4;
        if with_pubkey {
            config.license_pubkey = Some(pubkey);
        }
        config.validate().expect("valid config");
        let clock = Arc::new(FakeClock::new(START_EPOCH));
        let state = AppState::new(config, clock.clone()).expect("app state");
        let router = build_router(state.clone());
        Self {
            dir,
            clock,
            state,
            router,
            priv_der: priv_der.to_vec(),
        }
    }

    fn sign_license(
        &self,
        max_ttl_secs: u64,
        max_drop_bytes: u64,
        not_before_unix: i64,
        expires_at_unix: i64,
    ) -> String {
        let kp = load_keypair_from_pkcs8_der(&self.priv_der).expect("load kp");
        let payload = LicensePayload {
            v: 1,
            id: generate_license_id().expect("id"),
            tier: "pro".to_string(),
            max_ttl_secs,
            max_drop_bytes,
            max_uses: 1,
            not_before: format_rfc3339(not_before_unix).expect("rfc3339"),
            expires_at: format_rfc3339(expires_at_unix).expect("rfc3339"),
        };
        sign_blob(&payload, &kp).expect("sign")
    }

    fn req(&self, method: Method, uri: &str, body: Body) -> Request<Body> {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .body(body)
            .expect("request");
        req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            12345,
        )));
        req
    }

    async fn send(&self, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, Value) {
        let resp = self
            .router
            .clone()
            .oneshot(req)
            .await
            .expect("router oneshot");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("body bytes");
        let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, val)
    }

    async fn solve_pow(&self) -> (String, u64) {
        let req = self.req(Method::POST, "/v1/pow/challenge", Body::empty());
        let (status, _, v) = self.send(req).await;
        assert_eq!(status, StatusCode::OK);
        let nonce = v["data"]["nonce"].as_str().expect("nonce").to_string();
        let diff = v["data"]["difficulty"].as_u64().expect("diff") as u8;
        let nonce_bytes = decode_nonce_hex(&nonce).expect("nonce bytes");
        let mut counter = 0u64;
        while !verify_pow(&nonce_bytes, counter, diff) {
            counter += 1;
        }
        (nonce, counter)
    }

    async fn post_drops_json(&self, body: Value) -> (StatusCode, Value) {
        let req = self.req(Method::POST, "/v1/drops", Body::from(body.to_string()));
        let (status, _, val) = self.send(req).await;
        (status, val)
    }
}

#[tokio::test]
async fn license_valid_accepts_and_sets_per_drop_limits() {
    let h = LicenseHarness::new(
        RelayConfig {
            max_drop_bytes: 1024,
            unclaimed_ttl_secs: 3600,
            licensed_max_ttl_secs: 7_776_000,
            ..RelayConfig::default()
        },
        true,
    );
    let blob = h.sign_license(2_592_000, 10_000_000, START_EPOCH - 60, START_EPOCH + 3600);
    let (nonce, counter) = h.solve_pow().await;
    let (status, val) = h
        .post_drops_json(json!({
            "pow": { "nonce": nonce, "counter": counter },
            "license": blob
        }))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["data"]["licensed"], json!(true));
    assert_eq!(val["data"]["tier"], json!("pro"));
    let expected_exp = format_rfc3339(START_EPOCH + 2_592_000).unwrap();
    assert_eq!(val["data"]["expires_at"], json!(expected_exp));
}

#[tokio::test]
async fn license_invalid_signature_rejects_403() {
    let h = LicenseHarness::new(RelayConfig::default(), true);
    let blob = h.sign_license(86_400, 10_000, START_EPOCH - 60, START_EPOCH + 3600);
    let mut parts: Vec<String> = blob.split('.').map(String::from).collect();
    let mut bytes = parts[1].as_bytes().to_vec();
    bytes[0] = if bytes[0] == b'A' { b'B' } else { b'A' };
    parts[1] = String::from_utf8(bytes).unwrap();
    let tampered = parts.join(".");

    let (nonce, counter) = h.solve_pow().await;
    let (status, val) = h
        .post_drops_json(json!({
            "pow": { "nonce": nonce, "counter": counter },
            "license": tampered
        }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], json!("LICENSE_INVALID"));
}

#[tokio::test]
async fn license_expired_rejects_403() {
    let h = LicenseHarness::new(RelayConfig::default(), true);
    let blob = h.sign_license(86_400, 10_000, START_EPOCH - 7200, START_EPOCH - 1);
    let (nonce, counter) = h.solve_pow().await;
    let (status, val) = h
        .post_drops_json(json!({
            "pow": { "nonce": nonce, "counter": counter },
            "license": blob
        }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], json!("LICENSE_EXPIRED"));
}

#[tokio::test]
async fn license_not_yet_valid_rejects_403() {
    let h = LicenseHarness::new(RelayConfig::default(), true);
    let blob = h.sign_license(86_400, 10_000, START_EPOCH + 60, START_EPOCH + 7200);
    let (nonce, counter) = h.solve_pow().await;
    let (status, val) = h
        .post_drops_json(json!({
            "pow": { "nonce": nonce, "counter": counter },
            "license": blob
        }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], json!("LICENSE_NOT_YET_VALID"));
}

#[tokio::test]
async fn license_reused_rejects_403() {
    let h = LicenseHarness::new(RelayConfig::default(), true);
    let blob = h.sign_license(86_400, 10_000, START_EPOCH - 60, START_EPOCH + 3600);

    let (n1, c1) = h.solve_pow().await;
    let (s1, _) = h
        .post_drops_json(json!({ "pow": { "nonce": n1, "counter": c1 }, "license": blob }))
        .await;
    assert_eq!(s1, StatusCode::OK);

    let (n2, c2) = h.solve_pow().await;
    let (s2, v2) = h
        .post_drops_json(json!({ "pow": { "nonce": n2, "counter": c2 }, "license": blob }))
        .await;
    assert_eq!(s2, StatusCode::FORBIDDEN);
    assert_eq!(v2["error"]["code"], json!("LICENSE_USED"));
}

#[tokio::test]
async fn license_missing_when_required_returns_401() {
    let h = LicenseHarness::new(
        RelayConfig {
            require_license: true,
            ..RelayConfig::default()
        },
        true,
    );
    let (nonce, counter) = h.solve_pow().await;
    let (status, val) = h
        .post_drops_json(json!({ "pow": { "nonce": nonce, "counter": counter } }))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], json!("LICENSE_REQUIRED"));
    assert!(val["error"]["message"]
        .as_str()
        .unwrap()
        .contains("--license"));
}

#[tokio::test]
async fn license_missing_when_optional_succeeds_free_tier() {
    let h = LicenseHarness::new(RelayConfig::default(), true);
    let (nonce, counter) = h.solve_pow().await;
    let (status, val) = h
        .post_drops_json(json!({ "pow": { "nonce": nonce, "counter": counter } }))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["data"]["licensed"], json!(false));
    assert!(val["data"].get("tier").is_none());
}

#[tokio::test]
async fn license_sent_but_no_pubkey_configured_rejects_403() {
    let h = LicenseHarness::new(RelayConfig::default(), false);
    let blob = h.sign_license(86_400, 10_000, START_EPOCH - 60, START_EPOCH + 3600);
    let (nonce, counter) = h.solve_pow().await;
    let (status, val) = h
        .post_drops_json(json!({
            "pow": { "nonce": nonce, "counter": counter },
            "license": blob
        }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], json!("LICENSE_INVALID"));
}

#[tokio::test]
async fn license_id_hash_primary_key_race() {
    let h = Arc::new(LicenseHarness::new(RelayConfig::default(), true));
    let blob = h.sign_license(86_400, 10_000, START_EPOCH - 60, START_EPOCH + 3600);
    let (n1, c1) = h.solve_pow().await;
    let (n2, c2) = h.solve_pow().await;

    let h1 = Arc::clone(&h);
    let b1 = blob.clone();
    let t1 = tokio::spawn(async move {
        h1.post_drops_json(json!({ "pow": { "nonce": n1, "counter": c1 }, "license": b1 }))
            .await
    });

    let h2 = Arc::clone(&h);
    let b2 = blob;
    let t2 = tokio::spawn(async move {
        h2.post_drops_json(json!({ "pow": { "nonce": n2, "counter": c2 }, "license": b2 }))
            .await
    });

    let (r1, r2) = tokio::join!(t1, t2);
    let (s1, v1) = r1.unwrap();
    let (s2, v2) = r2.unwrap();
    let statuses = [s1, s2];
    assert_eq!(
        statuses.iter().filter(|&&s| s == StatusCode::OK).count(),
        1,
        "exactly one concurrent caller must win: {s1:?}, {s2:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|&&s| s == StatusCode::FORBIDDEN)
            .count(),
        1
    );
    let loser = if s1 == StatusCode::FORBIDDEN { v1 } else { v2 };
    assert_eq!(loser["error"]["code"], json!("LICENSE_USED"));
}

#[tokio::test]
async fn capabilities_endpoint_returns_expected_fields() {
    let h = LicenseHarness::new(
        RelayConfig {
            require_license: true,
            unclaimed_ttl_secs: 172_800,
            licensed_max_ttl_secs: 7_776_000,
            max_drop_bytes: 104_857_600,
            max_total_bytes: 1_073_741_824,
            max_batch_chunks: 32,
            ..RelayConfig::default()
        },
        true,
    );
    let req = h.req(Method::GET, "/v1/capabilities", Body::empty());
    let (status, _, val) = h.send(req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["data"]["require_license"], json!(true));
    assert_eq!(val["data"]["free_max_ttl_secs"], json!(172_800));
    assert_eq!(val["data"]["licensed_max_ttl_secs"], json!(7_776_000));
    assert_eq!(val["data"]["max_drop_bytes"], json!(104_857_600));
    assert_eq!(val["data"]["max_total_bytes"], json!(1_073_741_824));
    assert_eq!(val["data"]["max_batch_chunks"], json!(32));
}

#[tokio::test]
async fn capabilities_without_pubkey_returns_free_ttl() {
    let h = LicenseHarness::new(
        RelayConfig {
            require_license: false,
            unclaimed_ttl_secs: 172_800,
            licensed_max_ttl_secs: 7_776_000,
            ..RelayConfig::default()
        },
        false,
    );
    let req = h.req(Method::GET, "/v1/capabilities", Body::empty());
    let (status, _, val) = h.send(req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["data"]["require_license"], json!(false));
    assert_eq!(val["data"]["free_max_ttl_secs"], json!(172_800));
    assert_eq!(val["data"]["licensed_max_ttl_secs"], json!(172_800));
}

#[tokio::test]
async fn ttl_secs_clamped_to_licensed_max() {
    let h = LicenseHarness::new(
        RelayConfig {
            licensed_max_ttl_secs: 86_400 * 30, // relay caps at 30d
            ..RelayConfig::default()
        },
        true,
    );
    // License allows 90d, client asks for 120d -> clamped to relay's 30d
    let blob = h.sign_license(86_400 * 90, 10_000, START_EPOCH - 60, START_EPOCH + 3600);
    let (nonce, counter) = h.solve_pow().await;
    let (status, val) = h
        .post_drops_json(json!({
            "pow": { "nonce": nonce, "counter": counter },
            "license": blob,
            "ttl_secs": 86_400 * 120
        }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let expected = format_rfc3339(START_EPOCH + 86_400 * 30).unwrap();
    assert_eq!(val["data"]["expires_at"], json!(expected));
}

#[tokio::test]
async fn ttl_secs_clamped_to_free_max_when_unlicensed() {
    let h = LicenseHarness::new(
        RelayConfig {
            unclaimed_ttl_secs: 3600,
            ..RelayConfig::default()
        },
        true,
    );
    let (nonce, counter) = h.solve_pow().await;
    let (status, val) = h
        .post_drops_json(json!({
            "pow": { "nonce": nonce, "counter": counter },
            "ttl_secs": 86_400 * 30
        }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let expected = format_rfc3339(START_EPOCH + 3600).unwrap();
    assert_eq!(val["data"]["expires_at"], json!(expected));
}

#[tokio::test]
async fn licensed_drop_retains_ttl_after_finalize() {
    let h = LicenseHarness::new(
        RelayConfig {
            unclaimed_ttl_secs: 3600,
            licensed_max_ttl_secs: 7_776_000,
            max_claim_secs: 86_400, // 24h post-claim cap must NOT clamp 90d unclaimed TTL
            ..RelayConfig::default()
        },
        true,
    );
    let blob = h.sign_license(7_776_000, 100_000, START_EPOCH - 60, START_EPOCH + 3600);
    let (nonce, counter) = h.solve_pow().await;
    let (status, val) = h
        .post_drops_json(json!({
            "pow": { "nonce": nonce, "counter": counter },
            "license": blob
        }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let drop_id = val["data"]["drop_id"].as_str().unwrap();

    // Advance 10s, finalize via single chunk PUT -> X-Drop-Expires-At must reflect 90d!
    h.clock.advance(10);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks/0?final=true"),
        Body::from(vec![0xABu8; 64]),
    );
    let (put_status, headers, _) = h.send(req).await;
    assert_eq!(put_status, StatusCode::OK);
    let expected = format_rfc3339(START_EPOCH + 10 + 7_776_000).unwrap();
    assert_eq!(
        headers.get("x-drop-expires-at").unwrap().to_str().unwrap(),
        expected
    );

    // Advance 60 days (far past 48h free TTL and 7d max_claim_secs): drop must still be claimable!
    h.clock.advance(86_400 * 60);
    let claim_req = h.req(
        Method::POST,
        &format!("/v1/drops/{drop_id}/claim"),
        Body::empty(),
    );
    let (claim_status, _, _) = h.send(claim_req).await;
    assert_eq!(claim_status, StatusCode::OK);
}

#[tokio::test]
async fn licensed_drop_uses_license_max_drop_bytes() {
    let h = LicenseHarness::new(
        RelayConfig {
            max_drop_bytes: 100, // free tier only allows 100 bytes
            ..RelayConfig::default()
        },
        true,
    );
    // Licensed drop allows 2000 bytes
    let blob = h.sign_license(86_400, 2000, START_EPOCH - 60, START_EPOCH + 3600);
    let (nonce, counter) = h.solve_pow().await;
    let (status, val) = h
        .post_drops_json(json!({
            "pow": { "nonce": nonce, "counter": counter },
            "license": blob
        }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let drop_id = val["data"]["drop_id"].as_str().unwrap();

    // Upload 1500 bytes (exceeds free 100B, within licensed 2000B) -> OK
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks/0"),
        Body::from(vec![0x42u8; 1500]),
    );
    let (s1, _, _) = h.send(req).await;
    assert_eq!(s1, StatusCode::OK);

    // Upload another 600 bytes (total 2100 > 2000) -> 413 DROP_TOO_LARGE
    let req2 = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks/1?final=true"),
        Body::from(vec![0x42u8; 600]),
    );
    let (s2, _, v2) = h.send(req2).await;
    assert_eq!(s2, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(v2["error"]["code"], json!("DROP_TOO_LARGE"));
}

#[tokio::test]
async fn used_license_survives_drop_delete() {
    let h = LicenseHarness::new(RelayConfig::default(), true);
    let blob = h.sign_license(86_400, 10_000, START_EPOCH - 60, START_EPOCH + 3600);
    let (n1, c1) = h.solve_pow().await;
    let (s1, v1) = h
        .post_drops_json(json!({ "pow": { "nonce": n1, "counter": c1 }, "license": blob }))
        .await;
    assert_eq!(s1, StatusCode::OK);
    let drop_id = v1["data"]["drop_id"].as_str().unwrap();

    let del_req = h.req(
        Method::DELETE,
        &format!("/v1/drops/{drop_id}"),
        Body::empty(),
    );
    let (del_status, _, _) = h.send(del_req).await;
    assert_eq!(del_status, StatusCode::OK);

    // Attempting to reuse the same license after drop deletion MUST still fail with LICENSE_USED
    let (n2, c2) = h.solve_pow().await;
    let (s2, v2) = h
        .post_drops_json(json!({ "pow": { "nonce": n2, "counter": c2 }, "license": blob }))
        .await;
    assert_eq!(s2, StatusCode::FORBIDDEN);
    assert_eq!(v2["error"]["code"], json!("LICENSE_USED"));
}

#[tokio::test]
async fn used_license_pruned_after_license_expiry() {
    let h = LicenseHarness::new(RelayConfig::default(), true);
    let blob = h.sign_license(86_400, 10_000, START_EPOCH - 60, START_EPOCH + 100);
    let (n1, c1) = h.solve_pow().await;
    let (s1, _) = h
        .post_drops_json(json!({ "pow": { "nonce": n1, "counter": c1 }, "license": blob }))
        .await;
    assert_eq!(s1, StatusCode::OK);

    let count_used = || -> i64 {
        let conn = Connection::open(h.dir.path().join("relay.db")).unwrap();
        conn.query_row("SELECT COUNT(*) FROM used_licenses", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(count_used(), 1);

    // Sweep before expires_at + 3600 -> row retained
    h.state.sweep_expired(START_EPOCH + 200).unwrap();
    assert_eq!(count_used(), 1);

    // Sweep after expires_at + 3600 -> row pruned
    h.state.sweep_expired(START_EPOCH + 100 + 3600).unwrap();
    assert_eq!(count_used(), 0);
}

#[test]
fn startup_rejects_require_license_without_pubkey() {
    let cfg = RelayConfig {
        require_license: true,
        license_pubkey: None,
        ..RelayConfig::default()
    };
    assert!(cfg.validate().is_err());
}

#[test]
fn startup_rejects_malformed_pubkey() {
    assert!(parse_license_pubkey_arg("not-valid-base64!!!").is_err());
    assert!(parse_license_pubkey_arg("AAAA").is_err());
    let cfg = RelayConfig {
        license_pubkey: Some([0u8; 32]),
        ..RelayConfig::default()
    };
    assert!(cfg.validate().is_err());
}

#[tokio::test]
async fn post_drops_body_ignores_unknown_fields() {
    let h = LicenseHarness::new(RelayConfig::default(), true);
    let (nonce, counter) = h.solve_pow().await;
    let (status, _) = h
        .post_drops_json(json!({
            "pow": { "nonce": nonce, "counter": counter },
            "future_v2_field": "ignored"
        }))
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn drop_created_log_includes_licensed_field() {
    struct VecWriter(Arc<Mutex<Vec<u8>>>);
    impl Write for VecWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let buf_clone = Arc::clone(&buf);
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || VecWriter(Arc::clone(&buf_clone)))
        .finish();

    let h = LicenseHarness::new(RelayConfig::default(), true);
    let blob = h.sign_license(86_400, 10_000, START_EPOCH - 60, START_EPOCH + 3600);
    let (nonce, counter) = h.solve_pow().await;
    tracing::subscriber::set_global_default(subscriber).expect("set global tracing subscriber");
    let (status, _) = h
        .post_drops_json(json!({
            "pow": { "nonce": nonce, "counter": counter },
            "license": blob
        }))
        .await;
    assert_eq!(status, StatusCode::OK);

    let logs = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("drop_created"), "logs: {logs}");
    assert!(logs.contains("licensed=true"), "logs: {logs}");
    assert!(!logs.contains(&blob), "license blob must never be logged");
}

#[test]
fn idempotent_schema_migration_backfills_pre_v170_drops() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("relay.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE drops (
                db_key TEXT PRIMARY KEY,
                state TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                claimed_at INTEGER,
                expires_at INTEGER NOT NULL,
                chunk_count INTEGER NOT NULL DEFAULT 0,
                total_bytes INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO drops (db_key, state, created_at, expires_at, chunk_count, total_bytes)
            VALUES ('legacy_key', 'uploading', 1700000000, 1700010000, 0, 0);",
        )
        .unwrap();
    }

    let cfg = RelayConfig {
        data_dir: dir.path().to_path_buf(),
        max_drop_bytes: 555_555,
        unclaimed_ttl_secs: 99_999,
        ..RelayConfig::default()
    };
    let _s1 = Store::open(cfg.clone()).unwrap();
    // Opening a second time must be idempotent
    let _s2 = Store::open(cfg).unwrap();

    let conn = Connection::open(&db_path).unwrap();
    let (max_b, ttl): (i64, i64) = conn
        .query_row(
            "SELECT max_drop_bytes, unclaimed_ttl_secs FROM drops WHERE db_key = 'legacy_key'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(max_b, 555_555);
    assert_eq!(ttl, 99_999);
}

#[tokio::test]
async fn capabilities_payment_advertisement_requires_pubkey_and_payment_url() {
    // 1. Neither payment_url nor pubkey set -> payment_enabled: false, payment_url omitted.
    let h_none = LicenseHarness::new(RelayConfig::default(), false);
    let req = h_none.req(Method::GET, "/v1/capabilities", Body::empty());
    let (status, _, val) = h_none.send(req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["data"]["payment_enabled"], json!(false));
    assert!(val["data"].get("payment_url").is_none());

    // 2. payment_url set without pubkey -> payment_enabled: false, payment_url omitted.
    let h_no_pk = LicenseHarness::new(
        RelayConfig {
            payment_url: Some("/buy".to_string()),
            ..RelayConfig::default()
        },
        false,
    );
    let req = h_no_pk.req(Method::GET, "/v1/capabilities", Body::empty());
    let (status, _, val) = h_no_pk.send(req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["data"]["payment_enabled"], json!(false));
    assert!(val["data"].get("payment_url").is_none());

    // 3. Both pubkey and payment_url set -> payment_enabled: true, payment_url: "/buy".
    let h_both = LicenseHarness::new(
        RelayConfig {
            payment_url: Some("/buy".to_string()),
            ..RelayConfig::default()
        },
        true,
    );
    let req = h_both.req(Method::GET, "/v1/capabilities", Body::empty());
    let (status, _, val) = h_both.send(req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["data"]["payment_enabled"], json!(true));
    assert_eq!(val["data"]["payment_url"], json!("/buy"));
}
