//! Deterministic integration tests for `nulldrop-relay`.
//! Uses temp SQLite + temp dir + FakeClock + explicit sweep_expired(now). No sleeps.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

use nulldrop_relay::clock::{Clock, FakeClock};
use nulldrop_relay::config::{ConfigError, RelayConfig, MAX_CHUNK_BYTES};
use nulldrop_relay::handlers::{build_router, AppState};
use nulldrop_relay::ids::parse_drop_id;
use nulldrop_relay::pow::{decode_nonce_hex, verify_pow};

const START_EPOCH: i64 = 1_700_000_000;

struct TestHarness {
    _dir: TempDir,
    clock: Arc<FakeClock>,
    state: AppState,
    router: Router,
}

impl TestHarness {
    fn new(mut config: RelayConfig) -> Self {
        let dir = TempDir::new().expect("tempdir");
        config.data_dir = dir.path().to_path_buf();
        config.validate().expect("valid config");
        let clock = Arc::new(FakeClock::new(START_EPOCH));
        let state = AppState::new(config, clock.clone()).expect("app state");
        let router = build_router(state.clone());
        Self {
            _dir: dir,
            clock,
            state,
            router,
        }
    }

    fn default_fast_pow() -> Self {
        let cfg = RelayConfig {
            pow_difficulty: 4,
            pow_adaptive_threshold: 30,
            pow_max_difficulty: 24,
            ..RelayConfig::default()
        };
        Self::new(cfg)
    }

    async fn send(&self, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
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
            .expect("body bytes")
            .to_vec();
        (status, headers, bytes)
    }

    fn req_from(&self, method: Method, uri: &str, ip: IpAddr, body: Body) -> Request<Body> {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .body(body)
            .expect("request");
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(ip, 12345)));
        req
    }

    async fn get_challenge(&self, ip: IpAddr) -> (String, u8) {
        let req = self.req_from(Method::POST, "/v1/pow/challenge", ip, Body::empty());
        let (status, _, bytes) = self.send(req).await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_slice(&bytes).expect("json");
        let nonce = v["data"]["nonce"].as_str().expect("nonce").to_string();
        let diff = v["data"]["difficulty"].as_u64().expect("diff") as u8;
        (nonce, diff)
    }

    async fn create_drop_with_ip(&self, ip: IpAddr) -> String {
        let (nonce, diff) = self.get_challenge(ip).await;
        let counter = solve_pow(&nonce, diff);
        let body = serde_json::to_vec(&json!({
            "pow": { "nonce": nonce, "counter": counter }
        }))
        .expect("json");
        let req = self.req_from(Method::POST, "/v1/drops", ip, Body::from(body));
        let (status, _, bytes) = self.send(req).await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_slice(&bytes).expect("json");
        v["data"]["drop_id"].as_str().expect("drop_id").to_string()
    }
}

fn solve_pow(nonce_hex: &str, difficulty: u8) -> u64 {
    let nonce_bytes = decode_nonce_hex(nonce_hex).expect("valid nonce");
    for c in 0u64.. {
        if verify_pow(&nonce_bytes, c, difficulty) {
            return c;
        }
    }
    unreachable!("pow solution exists")
}

fn ip_v4(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
}

#[tokio::test]
async fn upload_claim_repeatable_download_and_second_claim_410() {
    let h = TestHarness::default_fast_pow();
    let ip = ip_v4(1);
    let drop_id = h.create_drop_with_ip(ip).await;

    // Claim while uploading -> 409 DROP_NOT_READY
    let (status, _, bytes) = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{drop_id}/claim"),
            ip,
            Body::empty(),
        ))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "DROP_NOT_READY");

    // GET while uploading -> 409 DROP_NOT_READY
    let (status, _, bytes) = h
        .send(h.req_from(
            Method::GET,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            ip,
            Body::empty(),
        ))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "DROP_NOT_READY");

    // Upload chunk 0 (non-final) and chunk 1 (final=true)
    let c0 = b"opaque-chunk-zero-bytes".to_vec();
    let c1 = b"opaque-chunk-one-final".to_vec();
    let (status, _, bytes) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            ip,
            Body::from(c0.clone()),
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["data"]["index"], 0);
    assert_eq!(v["data"]["bytes"], c0.len());
    assert_eq!(v["data"]["finalized"], false);

    let (status, _, bytes) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/1?final=true"),
            ip,
            Body::from(c1.clone()),
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["data"]["index"], 1);
    assert_eq!(v["data"]["bytes"], c1.len());
    assert_eq!(v["data"]["finalized"], true);

    // GET while ready (not yet claimed) -> 409 DROP_NOT_READY
    let (status, _, bytes) = h
        .send(h.req_from(
            Method::GET,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            ip,
            Body::empty(),
        ))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "DROP_NOT_READY");

    // Claim -> 200 OK
    let (status, _, bytes) = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{drop_id}/claim"),
            ip,
            Body::empty(),
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        v["data"]["download_url"],
        format!("/v1/drops/{drop_id}/chunks")
    );
    assert_eq!(v["data"]["chunk_count"], 2);
    assert_eq!(v["data"]["total_ciphertext_bytes"], c0.len() + c1.len());
    assert!(v["data"]["expires_at"].as_str().unwrap().ends_with('Z'));

    // Download chunks twice (resume support; last chunk GET does not delete)
    for _ in 0..2 {
        let (s0, h0, b0) = h
            .send(h.req_from(
                Method::GET,
                &format!("/v1/drops/{drop_id}/chunks/0"),
                ip,
                Body::empty(),
            ))
            .await;
        assert_eq!(s0, StatusCode::OK);
        assert_eq!(
            h0.get(header::CONTENT_TYPE).unwrap(),
            "application/octet-stream"
        );
        assert_eq!(b0, c0);

        let (s1, h1, b1) = h
            .send(h.req_from(
                Method::GET,
                &format!("/v1/drops/{drop_id}/chunks/1"),
                ip,
                Body::empty(),
            ))
            .await;
        assert_eq!(s1, StatusCode::OK);
        assert_eq!(
            h1.get(header::CONTENT_TYPE).unwrap(),
            "application/octet-stream"
        );
        assert_eq!(b1, c1);
    }

    // Second claim while claimed -> 410 DROP_GONE
    let (status, _, bytes) = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{drop_id}/claim"),
            ip_v4(2),
            Body::empty(),
        ))
        .await;
    assert_eq!(status, StatusCode::GONE);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "DROP_GONE");
}

#[tokio::test]
async fn concurrent_claim_race_has_exactly_one_winner() {
    let h = Arc::new(TestHarness::default_fast_pow());
    let drop_id = h.create_drop_with_ip(ip_v4(1)).await;

    let (status, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0?final=true"),
            ip_v4(1),
            Body::from(vec![0xAAu8; 64]),
        ))
        .await;
    assert_eq!(status, StatusCode::OK);

    let mut handles = Vec::new();
    for i in 0..8u8 {
        let h_clone = Arc::clone(&h);
        let id_clone = drop_id.clone();
        handles.push(tokio::spawn(async move {
            let (status, _, bytes) = h_clone
                .send(h_clone.req_from(
                    Method::POST,
                    &format!("/v1/drops/{id_clone}/claim"),
                    ip_v4(10 + i),
                    Body::empty(),
                ))
                .await;
            (status, bytes)
        }));
    }

    let mut winners = 0usize;
    let mut losers = 0usize;
    for handle in handles {
        let (status, bytes) = handle.await.unwrap();
        match status {
            StatusCode::OK => winners += 1,
            StatusCode::GONE => {
                let v: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(v["error"]["code"], "DROP_GONE");
                losers += 1;
            }
            other => panic!("unexpected status in claim race: {other}"),
        }
    }

    assert_eq!(winners, 1);
    assert_eq!(losers, 7);
}

#[tokio::test]
async fn grace_expiry_deletes_rows_and_unlinks_file_sync_and_sweep() {
    let h = TestHarness::default_fast_pow();
    let ip = ip_v4(1);

    // Drop A: tested via in-request sync expiry
    let drop_a = h.create_drop_with_ip(ip).await;
    let key_a = parse_drop_id(&drop_a).unwrap();
    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_a}/chunks/0?final=true"),
            ip,
            Body::from(vec![1u8; 32]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{drop_a}/claim"),
            ip,
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.state.store.blob_path(&key_a.db_key).exists());

    // Drop B: tested via explicit sweep_expired(now)
    let drop_b = h.create_drop_with_ip(ip_v4(2)).await;
    let key_b = parse_drop_id(&drop_b).unwrap();
    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_b}/chunks/0?final=true"),
            ip_v4(2),
            Body::from(vec![2u8; 32]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{drop_b}/claim"),
            ip_v4(2),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.state.store.blob_path(&key_b.db_key).exists());

    // At t + 299s, still downloadable (and sliding grace renews expires_at to t + 599s)
    h.clock.advance(299);
    let (s, _, _) = h
        .send(h.req_from(
            Method::GET,
            &format!("/v1/drops/{drop_a}/chunks/0"),
            ip,
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    // At t + 599s (renewed sliding grace expired), in-request GET deletes drop A synchronously
    h.clock.advance(300);
    let (s, _, bytes) = h
        .send(h.req_from(
            Method::GET,
            &format!("/v1/drops/{drop_a}/chunks/0"),
            ip,
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "DROP_NOT_FOUND");
    assert!(!h.state.store.blob_path(&key_a.db_key).exists());

    // Explicit sweep deletes drop B
    let report = h.state.sweep_expired(h.clock.now_secs()).unwrap();
    assert_eq!(report.drops_deleted, 1);
    assert!(!h.state.store.blob_path(&key_b.db_key).exists());

    // Subsequent claim on deleted drop B -> 404 DROP_NOT_FOUND (no tombstones)
    let (s, _, bytes) = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{drop_b}/claim"),
            ip_v4(2),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "DROP_NOT_FOUND");
}

#[tokio::test]
async fn unclaimed_ttl_expiry_deletes_rows_and_unlinks_file() {
    let h = TestHarness::default_fast_pow();
    let ip = ip_v4(1);
    let drop_id = h.create_drop_with_ip(ip).await;
    let key = parse_drop_id(&drop_id).unwrap();

    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0?final=true"),
            ip,
            Body::from(vec![9u8; 48]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.state.store.blob_path(&key.db_key).exists());

    // Advance past 172800s (48h) default unclaimed TTL
    h.clock.advance(172_800);
    let report = h.state.sweep_expired(h.clock.now_secs()).unwrap();
    assert_eq!(report.drops_deleted, 1);
    assert!(!h.state.store.blob_path(&key.db_key).exists());

    let (s, _, _) = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{drop_id}/claim"),
            ip,
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn delete_removes_rows_and_file_in_all_states() {
    let h = TestHarness::default_fast_pow();

    // 1. uploading
    let d1 = h.create_drop_with_ip(ip_v4(1)).await;
    let k1 = parse_drop_id(&d1).unwrap();
    let _ = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{d1}/chunks/0"),
            ip_v4(1),
            Body::from(vec![1u8; 16]),
        ))
        .await;
    assert!(h.state.store.blob_path(&k1.db_key).exists());
    let (s, _, bytes) = h
        .send(h.req_from(
            Method::DELETE,
            &format!("/v1/drops/{d1}"),
            ip_v4(1),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["data"]["deleted"], true);
    assert!(!h.state.store.blob_path(&k1.db_key).exists());

    // 2. ready
    let d2 = h.create_drop_with_ip(ip_v4(2)).await;
    let k2 = parse_drop_id(&d2).unwrap();
    let _ = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{d2}/chunks/0?final=true"),
            ip_v4(2),
            Body::from(vec![2u8; 16]),
        ))
        .await;
    assert!(h.state.store.blob_path(&k2.db_key).exists());
    let (s, _, _) = h
        .send(h.req_from(
            Method::DELETE,
            &format!("/v1/drops/{d2}"),
            ip_v4(2),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(!h.state.store.blob_path(&k2.db_key).exists());

    // 3. claimed
    let d3 = h.create_drop_with_ip(ip_v4(3)).await;
    let k3 = parse_drop_id(&d3).unwrap();
    let _ = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{d3}/chunks/0?final=true"),
            ip_v4(3),
            Body::from(vec![3u8; 16]),
        ))
        .await;
    let _ = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{d3}/claim"),
            ip_v4(3),
            Body::empty(),
        ))
        .await;
    let (s, _, _) = h
        .send(h.req_from(
            Method::DELETE,
            &format!("/v1/drops/{d3}"),
            ip_v4(3),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(!h.state.store.blob_path(&k3.db_key).exists());

    // Deleting again -> 404 DROP_NOT_FOUND
    let (s, _, bytes) = h
        .send(h.req_from(
            Method::DELETE,
            &format!("/v1/drops/{d3}"),
            ip_v4(3),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "DROP_NOT_FOUND");
}

#[tokio::test]
async fn pow_invalid_expired_reused_and_adaptive_difficulty() {
    let cfg = RelayConfig {
        pow_difficulty: 4,
        pow_adaptive_threshold: 2,
        pow_max_difficulty: 6,
        pow_ttl_secs: 120,
        ..RelayConfig::default()
    };
    let h = TestHarness::new(cfg);

    // Unknown nonce -> 400 POW_EXPIRED
    let bad_body = serde_json::to_vec(&json!({
        "pow": { "nonce": "00".repeat(32), "counter": 0 }
    }))
    .unwrap();
    let (s, _, bytes) = h
        .send(h.req_from(Method::POST, "/v1/drops", ip_v4(1), Body::from(bad_body)))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "POW_EXPIRED");

    // Malformed nonce -> 400 POW_INVALID
    let malformed = serde_json::to_vec(&json!({
        "pow": { "nonce": "not-hex", "counter": 0 }
    }))
    .unwrap();
    let (s, _, bytes) = h
        .send(h.req_from(Method::POST, "/v1/drops", ip_v4(1), Body::from(malformed)))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "POW_INVALID");

    // Invalid counter for valid challenge -> 400 POW_INVALID (does not burn challenge)
    let (nonce_a, diff_a) = h.get_challenge(ip_v4(2)).await;
    assert_eq!(diff_a, 4);
    let nonce_bytes = decode_nonce_hex(&nonce_a).unwrap();
    let bad_counter = (0u64..)
        .find(|&c| !verify_pow(&nonce_bytes, c, diff_a))
        .unwrap();
    let body = serde_json::to_vec(&json!({
        "pow": { "nonce": nonce_a, "counter": bad_counter }
    }))
    .unwrap();
    let (s, _, bytes) = h
        .send(h.req_from(Method::POST, "/v1/drops", ip_v4(2), Body::from(body)))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "POW_INVALID");

    // Same challenge with valid counter succeeds, then reuse fails with 400 POW_EXPIRED
    let good_counter = solve_pow(&nonce_a, diff_a);
    let good_body = serde_json::to_vec(&json!({
        "pow": { "nonce": nonce_a, "counter": good_counter }
    }))
    .unwrap();
    let (s, _, _) = h
        .send(h.req_from(
            Method::POST,
            "/v1/drops",
            ip_v4(2),
            Body::from(good_body.clone()),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    let (s, _, bytes) = h
        .send(h.req_from(Method::POST, "/v1/drops", ip_v4(2), Body::from(good_body)))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "POW_EXPIRED");

    // Issue an early challenge (diff=4) before adaptive difficulty rises
    let (early_nonce, early_diff) = h.get_challenge(ip_v4(3)).await;
    assert_eq!(early_diff, 4);

    // Create 1 more drop (total 2 in window) -> adaptive difficulty becomes 5
    let _ = h.create_drop_with_ip(ip_v4(4)).await;
    let (_, diff_5) = h.get_challenge(ip_v4(5)).await;
    assert_eq!(diff_5, 5);

    // Create 2 more drops (total 4 in window) -> adaptive difficulty becomes 6 (cap)
    let _ = h.create_drop_with_ip(ip_v4(6)).await;
    let _ = h.create_drop_with_ip(ip_v4(7)).await;
    let (_, diff_6) = h.get_challenge(ip_v4(8)).await;
    assert_eq!(diff_6, 6);

    // Early challenge still verifies against its stored difficulty (4), not current (6)
    let early_counter = solve_pow(&early_nonce, 4);
    let early_body = serde_json::to_vec(&json!({
        "pow": { "nonce": early_nonce, "counter": early_counter }
    }))
    .unwrap();
    let (s, _, _) = h
        .send(h.req_from(Method::POST, "/v1/drops", ip_v4(3), Body::from(early_body)))
        .await;
    assert_eq!(s, StatusCode::OK);

    // Expired challenge -> 400 POW_EXPIRED
    let (exp_nonce, exp_diff) = h.get_challenge(ip_v4(9)).await;
    let exp_counter = solve_pow(&exp_nonce, exp_diff);
    h.clock.advance(120);
    let exp_body = serde_json::to_vec(&json!({
        "pow": { "nonce": exp_nonce, "counter": exp_counter }
    }))
    .unwrap();
    let (s, _, bytes) = h
        .send(h.req_from(Method::POST, "/v1/drops", ip_v4(9), Body::from(exp_body)))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "POW_EXPIRED");
}

#[tokio::test]
async fn rate_limit_challenge_control_and_chunk_exclusion() {
    let h = TestHarness::default_fast_pow();
    let ip = ip_v4(20);

    // Challenge bucket: 20 succeed, 21st -> 429 RATE_LIMITED with Retry-After
    for _ in 0..20 {
        let (s, _, _) = h
            .send(h.req_from(Method::POST, "/v1/pow/challenge", ip, Body::empty()))
            .await;
        assert_eq!(s, StatusCode::OK);
    }
    let (s, headers, bytes) = h
        .send(h.req_from(Method::POST, "/v1/pow/challenge", ip, Body::empty()))
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let retry_after: i64 = headers
        .get(header::RETRY_AFTER)
        .expect("Retry-After header")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(retry_after >= 1);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "RATE_LIMITED");

    // Advance clock by Retry-After -> next challenge succeeds
    h.clock.advance(retry_after);
    let (s, _, _) = h
        .send(h.req_from(Method::POST, "/v1/pow/challenge", ip, Body::empty()))
        .await;
    assert_eq!(s, StatusCode::OK);

    // Control bucket: 10 requests succeed/processed, 11th -> 429 RATE_LIMITED
    let ip_ctrl = ip_v4(21);
    let fake_id = "AAAAAAAAAAAAAAAAAAAAAA"; // valid 22-char base64url (16 zero bytes)
    for _ in 0..10 {
        let (s, _, _) = h
            .send(h.req_from(
                Method::DELETE,
                &format!("/v1/drops/{fake_id}"),
                ip_ctrl,
                Body::empty(),
            ))
            .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }
    let (s, headers, bytes) = h
        .send(h.req_from(
            Method::DELETE,
            &format!("/v1/drops/{fake_id}"),
            ip_ctrl,
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key(header::RETRY_AFTER));
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "RATE_LIMITED");

    // Chunk GET/PUT excluded from rate limit: 25 GETs in same second all succeed
    let ip_chunk = ip_v4(22);
    let drop_id = h.create_drop_with_ip(ip_chunk).await;
    let _ = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0?final=true"),
            ip_chunk,
            Body::from(vec![7u8; 16]),
        ))
        .await;
    let _ = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{drop_id}/claim"),
            ip_chunk,
            Body::empty(),
        ))
        .await;
    for _ in 0..25 {
        let (s, _, _) = h
            .send(h.req_from(
                Method::GET,
                &format!("/v1/drops/{drop_id}/chunks/0"),
                ip_chunk,
                Body::empty(),
            ))
            .await;
        assert_eq!(s, StatusCode::OK);
    }
}

#[tokio::test]
async fn chunk_contiguity_finalized_sizes_and_not_found() {
    let cfg = RelayConfig {
        pow_difficulty: 4,
        max_drop_bytes: 100,
        ..RelayConfig::default()
    };
    let h = TestHarness::new(cfg);
    let ip = ip_v4(30);
    let drop_id = h.create_drop_with_ip(ip).await;

    // Out-of-order chunk (index 1 before 0) -> 409 CHUNK_OUT_OF_ORDER
    let (s, _, bytes) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/1"),
            ip,
            Body::from(vec![1u8; 10]),
        ))
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "CHUNK_OUT_OF_ORDER");

    // 0-byte chunk -> 413 CHUNK_TOO_LARGE
    let (s, _, bytes) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            ip,
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "CHUNK_TOO_LARGE");

    // >65592-byte chunk -> 413 CHUNK_TOO_LARGE
    let (s, _, bytes) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            ip,
            Body::from(vec![0u8; MAX_CHUNK_BYTES + 1]),
        ))
        .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "CHUNK_TOO_LARGE");

    // Upload 60 bytes (ok), then 50 bytes -> exceeds max_drop_bytes=100 -> 413 DROP_TOO_LARGE
    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            ip,
            Body::from(vec![1u8; 60]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    let (s, _, bytes) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/1"),
            ip,
            Body::from(vec![2u8; 50]),
        ))
        .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "DROP_TOO_LARGE");

    // Finalize with 40 bytes (total = 100, ok)
    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/1?final=true"),
            ip,
            Body::from(vec![3u8; 40]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    // PUT after finalized -> 409 DROP_FINALIZED
    let (s, _, bytes) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/2"),
            ip,
            Body::from(vec![4u8; 1]),
        ))
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "DROP_FINALIZED");

    // Claim then GET out-of-range index 2 -> 404 CHUNK_NOT_FOUND
    let (s, _, _) = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{drop_id}/claim"),
            ip,
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    let (s, _, bytes) = h
        .send(h.req_from(
            Method::GET,
            &format!("/v1/drops/{drop_id}/chunks/2"),
            ip,
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "CHUNK_NOT_FOUND");

    // Invalid drop_id -> 400 BAD_REQUEST
    let (s, _, bytes) = h
        .send(h.req_from(
            Method::GET,
            "/v1/drops/not-valid-id/chunks/0",
            ip,
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "BAD_REQUEST");
}

#[test]
fn config_rejects_grace_secs_above_300() {
    let cfg = RelayConfig {
        grace_secs: 301,
        ..RelayConfig::default()
    };
    let err = cfg.validate().unwrap_err();
    assert!(matches!(err, ConfigError::GraceTooLarge(301)));
}

#[test]
fn config_rejects_zero_limits() {
    let cfg_grace = RelayConfig {
        grace_secs: 0,
        ..RelayConfig::default()
    };
    assert!(matches!(cfg_grace.validate(), Err(ConfigError::Invalid(_))));

    let cfg_ttl = RelayConfig {
        unclaimed_ttl_secs: 0,
        ..RelayConfig::default()
    };
    assert!(matches!(cfg_ttl.validate(), Err(ConfigError::Invalid(_))));

    let cfg_max = RelayConfig {
        max_drop_bytes: 0,
        ..RelayConfig::default()
    };
    assert!(matches!(cfg_max.validate(), Err(ConfigError::Invalid(_))));
}

#[tokio::test]
async fn sweep_handles_already_removed_blob_and_cleans_other_drops_and_challenges() {
    let h = TestHarness::default_fast_pow();

    // Drop A: blob file removed externally before sweep (NotFound)
    let drop_a = h.create_drop_with_ip(ip_v4(40)).await;
    let key_a = parse_drop_id(&drop_a).unwrap();
    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_a}/chunks/0?final=true"),
            ip_v4(40),
            Body::from(vec![1u8; 32]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    std::fs::remove_file(h.state.store.blob_path(&key_a.db_key)).unwrap();

    // Drop B: normal expired drop with blob file on disk
    let drop_b = h.create_drop_with_ip(ip_v4(41)).await;
    let key_b = parse_drop_id(&drop_b).unwrap();
    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_b}/chunks/0?final=true"),
            ip_v4(41),
            Body::from(vec![2u8; 32]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.state.store.blob_path(&key_b.db_key).exists());

    // Issue a PoW challenge that will also expire
    let _ = h.get_challenge(ip_v4(42)).await;

    // Advance past unclaimed TTL (and PoW TTL)
    h.clock.advance(172_800);
    let report = h.state.sweep_expired(h.clock.now_secs()).unwrap();
    assert_eq!(report.drops_deleted, 2);
    assert_eq!(report.challenges_deleted, 1);
    assert!(!h.state.store.blob_path(&key_a.db_key).exists());
    assert!(!h.state.store.blob_path(&key_b.db_key).exists());

    // Both drop rows are gone
    for id in [&drop_a, &drop_b] {
        let (s, _, bytes) = h
            .send(h.req_from(
                Method::POST,
                &format!("/v1/drops/{id}/claim"),
                ip_v4(43),
                Body::empty(),
            ))
            .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"]["code"], "DROP_NOT_FOUND");
    }
}

#[tokio::test]
async fn trust_proxy_false_ignores_xff_and_true_uses_rightmost() {
    // 1. trust_proxy = false (default): spoofed XFF is ignored, socket IP bucket is exhausted
    let h_no_trust = TestHarness::default_fast_pow();
    let socket_ip = ip_v4(50);
    for i in 0..20u8 {
        let mut req =
            h_no_trust.req_from(Method::POST, "/v1/pow/challenge", socket_ip, Body::empty());
        req.headers_mut().insert(
            "x-forwarded-for",
            format!("198.51.100.{i}").parse().unwrap(),
        );
        let (s, _, _) = h_no_trust.send(req).await;
        assert_eq!(s, StatusCode::OK);
    }
    let mut req = h_no_trust.req_from(Method::POST, "/v1/pow/challenge", socket_ip, Body::empty());
    req.headers_mut()
        .insert("x-forwarded-for", "198.51.100.250".parse().unwrap());
    let (s, _, bytes) = h_no_trust.send(req).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "RATE_LIMITED");

    // 2. trust_proxy = true: uses rightmost entry of last XFF header
    let cfg = RelayConfig {
        pow_difficulty: 4,
        trust_proxy: true,
        ..RelayConfig::default()
    };
    let h_trust = TestHarness::new(cfg);
    let proxy_ip = ip_v4(51);
    for i in 0..20u8 {
        let mut req = h_trust.req_from(Method::POST, "/v1/pow/challenge", proxy_ip, Body::empty());
        // Client spoofs different leftmost IPs, but rightmost proxy-appended IP is constant
        req.headers_mut()
            .append("x-forwarded-for", format!("203.0.113.{i}").parse().unwrap());
        req.headers_mut().append(
            "x-forwarded-for",
            format!("198.51.100.{i}, 192.0.2.99").parse().unwrap(),
        );
        let (s, _, _) = h_trust.send(req).await;
        assert_eq!(s, StatusCode::OK);
    }
    // 21st request with same rightmost IP is rate-limited even with a new spoofed leftmost IP
    let mut req = h_trust.req_from(Method::POST, "/v1/pow/challenge", proxy_ip, Body::empty());
    req.headers_mut().insert(
        "x-forwarded-for",
        "198.51.100.254, 192.0.2.99".parse().unwrap(),
    );
    let (s, _, bytes) = h_trust.send(req).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "RATE_LIMITED");

    // Unparseable XFF falls back to socket peer IP cleanly (200 OK)
    let mut req = h_trust.req_from(Method::POST, "/v1/pow/challenge", proxy_ip, Body::empty());
    req.headers_mut()
        .insert("x-forwarded-for", "not-an-ip".parse().unwrap());
    let (s, _, _) = h_trust.send(req).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn malformed_json_and_uppercase_pow_nonce() {
    let h = TestHarness::default_fast_pow();
    let ip = ip_v4(60);

    // Malformed JSON syntax -> 400 BAD_REQUEST
    let (s, _, bytes) = h
        .send(h.req_from(Method::POST, "/v1/drops", ip, Body::from("{not-valid-json")))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "BAD_REQUEST");

    // Empty body -> 400 BAD_REQUEST
    let (s, _, bytes) = h
        .send(h.req_from(Method::POST, "/v1/drops", ip, Body::empty()))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "BAD_REQUEST");

    // Valid JSON missing pow field -> 400 POW_INVALID
    let (s, _, bytes) = h
        .send(h.req_from(Method::POST, "/v1/drops", ip, Body::from("{}")))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "POW_INVALID");

    // Uppercase hex PoW nonce -> 400 POW_INVALID (not POW_EXPIRED)
    let (nonce, diff) = h.get_challenge(ip).await;
    let counter = solve_pow(&nonce, diff);
    let upper_nonce = nonce.to_ascii_uppercase();
    // Ensure at least one letter is uppercase; fallback to all 'A' if digits-only.
    let upper_nonce = if upper_nonce == nonce {
        "A".repeat(64)
    } else {
        upper_nonce
    };
    let body = serde_json::to_vec(&json!({
        "pow": { "nonce": upper_nonce, "counter": counter }
    }))
    .unwrap();
    let (s, _, bytes) = h
        .send(h.req_from(Method::POST, "/v1/drops", ip, Body::from(body)))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "POW_INVALID");
}

#[tokio::test]
async fn json_envelope_for_404_405_and_path_rejections() {
    let h = TestHarness::default_fast_pow();
    let ip = ip_v4(70);

    // Unknown route -> 404 JSON envelope with DROP_NOT_FOUND
    let (s, _, bytes) = h
        .send(h.req_from(Method::GET, "/v1/unknown", ip, Body::empty()))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["data"].is_null());
    assert_eq!(v["error"]["code"], "DROP_NOT_FOUND");
    assert!(v["meta"].is_object());

    // Wrong method on matched route -> 405 JSON envelope with BAD_REQUEST
    let (s, _, bytes) = h
        .send(h.req_from(Method::GET, "/v1/drops", ip, Body::empty()))
        .await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["data"].is_null());
    assert_eq!(v["error"]["code"], "BAD_REQUEST");
    assert_eq!(v["error"]["message"], "method not allowed");
    assert!(v["meta"].is_object());

    // Invalid percent-encoded UTF-8 path parameter -> 400 JSON envelope with BAD_REQUEST
    let (s, _, bytes) = h
        .send(h.req_from(Method::POST, "/v1/drops/%FF/claim", ip, Body::empty()))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["data"].is_null());
    assert_eq!(v["error"]["code"], "BAD_REQUEST");
    assert!(v["meta"].is_object());
}

#[tokio::test]
async fn non_canonical_drop_id_and_expired_put_delete_sync_cleanup() {
    let h = TestHarness::default_fast_pow();
    let ip = ip_v4(80);

    // Non-canonical drop_id: 22-char base64url with non-zero trailing bits in last char ('B' = 0b000001)
    let non_canonical = "AAAAAAAAAAAAAAAAAAAAAB";
    let (s, _, bytes) = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{non_canonical}/claim"),
            ip,
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "BAD_REQUEST");

    // PUT on an expired drop deletes row + file synchronously and returns 404 DROP_NOT_FOUND
    let drop_put = h.create_drop_with_ip(ip_v4(81)).await;
    let key_put = parse_drop_id(&drop_put).unwrap();
    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_put}/chunks/0"),
            ip_v4(81),
            Body::from(vec![5u8; 24]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.state.store.blob_path(&key_put.db_key).exists());

    // DELETE on an expired drop deletes row + file synchronously and returns 404 DROP_NOT_FOUND
    let drop_del = h.create_drop_with_ip(ip_v4(82)).await;
    let key_del = parse_drop_id(&drop_del).unwrap();
    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_del}/chunks/0?final=true"),
            ip_v4(82),
            Body::from(vec![6u8; 24]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.state.store.blob_path(&key_del.db_key).exists());

    // Expire both drops
    h.clock.advance(172_800);

    let (s, _, bytes) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_put}/chunks/1?final=true"),
            ip_v4(81),
            Body::from(vec![7u8; 16]),
        ))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "DROP_NOT_FOUND");
    assert!(!h.state.store.blob_path(&key_put.db_key).exists());

    let (s, _, bytes) = h
        .send(h.req_from(
            Method::DELETE,
            &format!("/v1/drops/{drop_del}"),
            ip_v4(82),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "DROP_NOT_FOUND");
    assert!(!h.state.store.blob_path(&key_del.db_key).exists());

    // Sweep finds 0 remaining expired drops because both were deleted synchronously
    let report = h.state.sweep_expired(h.clock.now_secs()).unwrap();
    assert_eq!(report.drops_deleted, 0);
}

#[tokio::test]
async fn disable_ip_rate_limit_bypasses_buckets_while_enforcing_pow() {
    let cfg = RelayConfig {
        disable_ip_rate_limit: true,
        pow_difficulty: 4,
        pow_adaptive_threshold: 100,
        pow_max_difficulty: 8,
        ..RelayConfig::default()
    };
    let h = TestHarness::new(cfg);

    // Challenge bucket normally caps at 20/min per IP; >25 from the same IP must all succeed.
    for _ in 0..25 {
        let (s, _, _) = h
            .send(h.req_from(Method::POST, "/v1/pow/challenge", ip_v4(99), Body::empty()))
            .await;
        assert_eq!(s, StatusCode::OK);
    }

    // Control bucket normally caps at 10/min per IP; >12 valid drops from the same IP must succeed.
    for _ in 0..12 {
        let _drop_id = h.create_drop_with_ip(ip_v4(99)).await;
    }

    // PoW remains mandatory even when IP rate limiting is disabled.
    let bad_body = serde_json::to_vec(&json!({
        "pow": { "nonce": "00".repeat(32), "counter": 0 }
    }))
    .unwrap();
    let (s, _, bytes) = h
        .send(h.req_from(Method::POST, "/v1/drops", ip_v4(99), Body::from(bad_body)))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "POW_EXPIRED");

    let malformed = serde_json::to_vec(&json!({
        "pow": { "nonce": "not-hex", "counter": 0 }
    }))
    .unwrap();
    let (s, _, bytes) = h
        .send(h.req_from(Method::POST, "/v1/drops", ip_v4(99), Body::from(malformed)))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "POW_INVALID");
}

#[tokio::test]
async fn grace_renewal_on_get_chunk() {
    let cfg = RelayConfig {
        grace_secs: 100,
        max_claim_secs: 1_000,
        ..RelayConfig::default()
    };
    let h = TestHarness::new(cfg);
    let drop_id = h.create_drop_with_ip(ip_v4(101)).await;
    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0?final=true"),
            ip_v4(101),
            Body::from(vec![1u8; 64]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    let (s, _, _) = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{drop_id}/claim"),
            ip_v4(101),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    // Advance grace/2 (50s), GET chunk -> expires_at renewed to now + 100.
    h.clock.advance(50);
    let expected_rfc = nulldrop_relay::clock::format_rfc3339(h.clock.now_secs() + 100).unwrap();
    let (s, hdrs, _) = h
        .send(h.req_from(
            Method::GET,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            ip_v4(101),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    let header_val = hdrs
        .get("x-drop-expires-at")
        .and_then(|v| v.to_str().ok())
        .expect("X-Drop-Expires-At header missing");
    assert_eq!(header_val, expected_rfc);

    // Advance another 80s (past original t0+100, before renewed t0+150) -> still alive.
    h.clock.advance(80);
    let (s, _, _) = h
        .send(h.req_from(
            Method::GET,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            ip_v4(101),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn grace_renewal_capped_by_max_claim_secs() {
    let cfg = RelayConfig {
        grace_secs: 100,
        max_claim_secs: 100,
        ..RelayConfig::default()
    };
    let h = TestHarness::new(cfg);
    let drop_id = h.create_drop_with_ip(ip_v4(102)).await;
    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0?final=true"),
            ip_v4(102),
            Body::from(vec![2u8; 64]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    let claimed_at = h.clock.now_secs();
    let cap_rfc = nulldrop_relay::clock::format_rfc3339(claimed_at + 100).unwrap();
    let (s, _, _) = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{drop_id}/claim"),
            ip_v4(102),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    h.clock.advance(60);
    let (s, hdrs, _) = h
        .send(h.req_from(
            Method::GET,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            ip_v4(102),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        hdrs.get("x-drop-expires-at")
            .and_then(|v| v.to_str().ok())
            .unwrap(),
        cap_rfc
    );

    h.clock.advance(40);
    let (s, _, _) = h
        .send(h.req_from(
            Method::GET,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            ip_v4(102),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn upload_idle_expiry() {
    let cfg = RelayConfig {
        upload_idle_secs: 14_400,
        unclaimed_ttl_secs: 86_400,
        ..RelayConfig::default()
    };
    let h = TestHarness::new(cfg);

    let drop_idle = h.create_drop_with_ip(ip_v4(103)).await;
    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_idle}/chunks/0"),
            ip_v4(103),
            Body::from(vec![3u8; 32]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    let drop_ready = h.create_drop_with_ip(ip_v4(103)).await;
    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_ready}/chunks/0?final=true"),
            ip_v4(103),
            Body::from(vec![4u8; 32]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    h.clock.advance(14_401);
    let report = h.state.sweep_expired(h.clock.now_secs()).unwrap();
    assert_eq!(report.drops_deleted, 1);

    let (s, _, _) = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{drop_idle}/claim"),
            ip_v4(103),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (s, _, _) = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{drop_ready}/claim"),
            ip_v4(103),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn disk_cap_returns_507() {
    let cfg = RelayConfig {
        max_drop_bytes: 10 * 1024 * 1024,
        max_total_bytes: 100_000,
        ..RelayConfig::default()
    };
    let h = TestHarness::new(cfg);
    let drop_id = h.create_drop_with_ip(ip_v4(104)).await;

    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            ip_v4(104),
            Body::from(vec![5u8; 60_000]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    let (s, _, bytes) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/1"),
            ip_v4(104),
            Body::from(vec![6u8; 60_000]),
        ))
        .await;
    assert_eq!(s, StatusCode::INSUFFICIENT_STORAGE);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "STORAGE_FULL");

    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/1?final=true"),
            ip_v4(104),
            Body::from(vec![7u8; 10_000]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn chunk_count_cap_returns_413() {
    let cfg = RelayConfig {
        max_drop_bytes: 65_536 * 2,
        ..RelayConfig::default()
    };
    let h = TestHarness::new(cfg);
    let drop_id = h.create_drop_with_ip(ip_v4(105)).await;

    for i in 0..6u32 {
        let (s, _, _) = h
            .send(h.req_from(
                Method::PUT,
                &format!("/v1/drops/{drop_id}/chunks/{i}"),
                ip_v4(105),
                Body::from(vec![1u8; 1]),
            ))
            .await;
        assert_eq!(s, StatusCode::OK, "chunk {i} should succeed");
    }

    let (s, _, bytes) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/6"),
            ip_v4(105),
            Body::from(vec![1u8; 1]),
        ))
        .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "CHUNK_TOO_LARGE");
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("chunk count cap"));
}

#[tokio::test]
async fn conflict_409_expected_index_present() {
    let h = TestHarness::new(RelayConfig::default());
    let drop_id = h.create_drop_with_ip(ip_v4(106)).await;

    for i in 0..2u32 {
        let (s, _, _) = h
            .send(h.req_from(
                Method::PUT,
                &format!("/v1/drops/{drop_id}/chunks/{i}"),
                ip_v4(106),
                Body::from(vec![9u8; 16]),
            ))
            .await;
        assert_eq!(s, StatusCode::OK);
    }

    let (s, _, bytes) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            ip_v4(106),
            Body::from(vec![9u8; 16]),
        ))
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "CHUNK_OUT_OF_ORDER");
    assert_eq!(v["error"]["expected_index"], 2);
}

#[tokio::test]
async fn max_drop_bytes_in_challenge() {
    let cfg = RelayConfig {
        max_drop_bytes: 42_000_000,
        ..RelayConfig::default()
    };
    let h = TestHarness::new(cfg);

    let (s, _, bytes) = h
        .send(h.req_from(Method::POST, "/v1/pow/challenge", ip_v4(107), Body::empty()))
        .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["data"]["max_drop_bytes"], 42_000_000);
}

#[tokio::test]
async fn get_chunk_missing_blob_returns_404_not_500() {
    let h = TestHarness::new(RelayConfig::default());
    let drop_id = h.create_drop_with_ip(ip_v4(108)).await;
    let key = parse_drop_id(&drop_id).unwrap();

    let (s, _, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0?final=true"),
            ip_v4(108),
            Body::from(vec![0xABu8; 64]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    let (s, _, _) = h
        .send(h.req_from(
            Method::POST,
            &format!("/v1/drops/{drop_id}/claim"),
            ip_v4(108),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    // Simulate concurrent unlink of blob file between SQLite check and File::open.
    std::fs::remove_file(h.state.store.blob_path(&key.db_key)).unwrap();

    let (s, _, bytes) = h
        .send(h.req_from(
            Method::GET,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            ip_v4(108),
            Body::empty(),
        ))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "DROP_NOT_FOUND");
}

#[tokio::test]
async fn post_drops_returns_expires_at_and_final_put_sets_header() {
    let h = TestHarness::default_fast_pow();
    let ip = ip_v4(109);
    let now = h.clock.now_secs();

    let (nonce, diff) = h.get_challenge(ip).await;
    let counter = solve_pow(&nonce, diff);
    let body = serde_json::json!({ "pow": { "nonce": nonce, "counter": counter } }).to_string();
    let (s, _, bytes) = h
        .send(h.req_from(Method::POST, "/v1/drops", ip, Body::from(body)))
        .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let drop_id = v["data"]["drop_id"].as_str().unwrap().to_string();
    let post_expires = v["data"]["expires_at"]
        .as_str()
        .expect("POST /v1/drops must include expires_at");
    let post_dt =
        time::OffsetDateTime::parse(post_expires, &time::format_description::well_known::Rfc3339)
            .expect("valid RFC3339 expires_at");
    assert_eq!(post_dt.unix_timestamp(), now + 172_800);

    // Non-final PUT does not need X-Drop-Expires-At header
    let (s, headers, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            ip,
            Body::from(vec![1u8; 32]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(headers.get("x-drop-expires-at").is_none());

    // Advance 100s, then final PUT sets X-Drop-Expires-At to (now + 100 + 172_800)
    h.clock.advance(100);
    let (s, headers, _) = h
        .send(h.req_from(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/1?final=true"),
            ip,
            Body::from(vec![2u8; 32]),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    let put_expires = headers
        .get("x-drop-expires-at")
        .expect("final PUT must include X-Drop-Expires-At")
        .to_str()
        .unwrap();
    let put_dt =
        time::OffsetDateTime::parse(put_expires, &time::format_description::well_known::Rfc3339)
            .expect("valid RFC3339 header");
    assert_eq!(put_dt.unix_timestamp(), now + 100 + 172_800);
}
