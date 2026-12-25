//! Integration tests for batched chunk transfer (`PUT`/`GET /v1/drops/:id/chunks`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

use nulldrop_relay::clock::FakeClock;
use nulldrop_relay::config::{RelayConfig, MAX_CHUNK_BYTES};
use nulldrop_relay::handlers::{build_router, AppState};
use nulldrop_relay::pow::{decode_nonce_hex, verify_pow};

const START_EPOCH: i64 = 1_700_000_000;

struct BatchHarness {
    _dir: TempDir,
    clock: Arc<FakeClock>,
    router: Router,
}

impl BatchHarness {
    fn new(mut config: RelayConfig) -> Self {
        let dir = TempDir::new().expect("tempdir");
        config.data_dir = dir.path().to_path_buf();
        config.validate().expect("valid config");
        let clock = Arc::new(FakeClock::new(START_EPOCH));
        let state = AppState::new(config, clock.clone()).expect("app state");
        let router = build_router(state);
        Self {
            _dir: dir,
            clock,
            router,
        }
    }

    fn default_fast_pow() -> Self {
        Self::new(RelayConfig {
            pow_difficulty: 4,
            pow_adaptive_threshold: 30,
            pow_max_difficulty: 24,
            ..RelayConfig::default()
        })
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
        let bytes = axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024)
            .await
            .expect("body bytes")
            .to_vec();
        (status, headers, bytes)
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

    async fn create_drop(&self) -> (String, Value) {
        let req = self.req(Method::POST, "/v1/pow/challenge", Body::empty());
        let (status, _, bytes) = self.send(req).await;
        assert_eq!(status, StatusCode::OK);
        let v: Value = serde_json::from_slice(&bytes).expect("json");
        let nonce = v["data"]["nonce"].as_str().expect("nonce").to_string();
        let diff = v["data"]["difficulty"].as_u64().expect("diff") as u8;

        let nonce_bytes = decode_nonce_hex(&nonce).expect("valid nonce");
        let mut counter = 0u64;
        while !verify_pow(&nonce_bytes, counter, diff) {
            counter += 1;
        }

        let body = serde_json::to_vec(&json!({
            "pow": { "nonce": nonce, "counter": counter }
        }))
        .expect("json");
        let req = self.req(Method::POST, "/v1/drops", Body::from(body));
        let (status, _, bytes) = self.send(req).await;
        assert_eq!(status, StatusCode::OK);
        let resp: Value = serde_json::from_slice(&bytes).expect("json");
        let drop_id = resp["data"]["drop_id"]
            .as_str()
            .expect("drop_id")
            .to_string();
        (drop_id, resp)
    }

    async fn claim_drop(&self, drop_id: &str) -> Value {
        let req = self.req(
            Method::POST,
            &format!("/v1/drops/{drop_id}/claim"),
            Body::empty(),
        );
        let (status, _, bytes) = self.send(req).await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_slice(&bytes).expect("json")
    }
}

fn encode_batch(chunks: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for c in chunks {
        let len = c.len() as u32;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(c);
    }
    out
}

fn decode_batch(raw: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut cur = 0usize;
    while cur < raw.len() {
        let len = u32::from_be_bytes([raw[cur], raw[cur + 1], raw[cur + 2], raw[cur + 3]]) as usize;
        cur += 4;
        out.push(raw[cur..cur + len].to_vec());
        cur += len;
    }
    assert_eq!(cur, raw.len());
    out
}

#[tokio::test]
async fn batch_put_and_get_roundtrip() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let c0 = vec![0xA0; 128];
    let c1 = vec![0xB1; 256];
    let c2 = vec![0xC2; 64];
    let c3 = vec![0xD3; 19];
    let body = encode_batch(&[&c0, &c1, &c2, &c3]);

    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=4&final=true"),
        Body::from(body),
    );
    let (status, headers, resp_bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get("x-drop-expires-at").is_some());
    let v: Value = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(v["data"]["start"], 0);
    assert_eq!(v["data"]["count"], 4);
    assert_eq!(v["data"]["bytes"], 128 + 256 + 64 + 19);
    assert_eq!(v["data"]["finalized"], true);

    let claim = h.claim_drop(&drop_id).await;
    assert_eq!(claim["data"]["chunk_count"], 4);

    let req = h.req(
        Method::GET,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=4"),
        Body::empty(),
    );
    let (status, headers, raw) = h.send(req).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get("x-drop-expires-at").is_some());
    let decoded = decode_batch(&raw);
    assert_eq!(decoded, vec![c0, c1, c2, c3]);
}

#[tokio::test]
async fn batch_put_contiguity_check() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let body = encode_batch(&[b"a", b"bb", b"ccc", b"dddd"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=4"),
        Body::from(body.clone()),
    );
    let (status, _, _) = h.send(req).await;
    assert_eq!(status, StatusCode::OK);

    // Overlapping start=2 must return 409 CHUNK_OUT_OF_ORDER with expected_index=4.
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=2&count=4"),
        Body::from(body),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "CHUNK_OUT_OF_ORDER");
    assert_eq!(v["error"]["expected_index"], 4);
}

#[tokio::test]
async fn batch_put_count_mismatch() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let body = encode_batch(&[b"c0", b"c1", b"c2"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=4"),
        Body::from(body),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "BAD_REQUEST");
}

#[tokio::test]
async fn batch_put_body_length_mismatch() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let mut body = encode_batch(&[b"c0", b"c1"]);
    body.push(0xFF); // trailing garbage
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=2"),
        Body::from(body),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "BAD_REQUEST");
}

#[tokio::test]
async fn batch_put_count_exceeds_max() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let body = encode_batch(&[b"c0"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=200"),
        Body::from(body),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "BAD_REQUEST");
}

#[tokio::test]
async fn batch_put_chunk_too_large() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let oversized = vec![0xAA; MAX_CHUNK_BYTES + 1];
    let body = encode_batch(&[&oversized]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=1"),
        Body::from(body),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "CHUNK_TOO_LARGE");
}

#[tokio::test]
async fn batch_put_size_cap() {
    let h = BatchHarness::new(RelayConfig {
        pow_difficulty: 4,
        max_drop_bytes: 200,
        ..RelayConfig::default()
    });
    let (drop_id, _) = h.create_drop().await;

    let body = encode_batch(&[&vec![1u8; 150], &vec![2u8; 100]]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=2"),
        Body::from(body),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "DROP_TOO_LARGE");

    // Verify no rows were written: chunk 0 is still expected.
    let small = encode_batch(&[b"ok"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=1&final=true"),
        Body::from(small),
    );
    let (status, _, _) = h.send(req).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn batch_put_disk_cap() {
    let h = BatchHarness::new(RelayConfig {
        pow_difficulty: 4,
        max_drop_bytes: 1000,
        max_total_bytes: 200,
        ..RelayConfig::default()
    });
    let (drop_id, _) = h.create_drop().await;

    let body = encode_batch(&[&vec![1u8; 120], &vec![2u8; 120]]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=2"),
        Body::from(body),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "STORAGE_FULL");

    // Verify no rows were written: chunk 0 is still expected.
    let small = encode_batch(&[b"fits"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=1&final=true"),
        Body::from(small),
    );
    let (status, _, _) = h.send(req).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn batch_put_final_returns_expires_header() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let body = encode_batch(&[b"hello", b"world"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=2&final=true"),
        Body::from(body),
    );
    let (status, headers, _) = h.send(req).await;
    assert_eq!(status, StatusCode::OK);
    let exp = headers
        .get("x-drop-expires-at")
        .expect("X-Drop-Expires-At header")
        .to_str()
        .unwrap();
    assert!(!exp.is_empty());
}

#[tokio::test]
async fn batch_put_drop_finalized_returns_expires_header() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let body = encode_batch(&[b"final"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=1&final=true"),
        Body::from(body.clone()),
    );
    let (status, headers_ok, _) = h.send(req).await;
    assert_eq!(status, StatusCode::OK);
    let exp_ok = headers_ok
        .get("x-drop-expires-at")
        .expect("header on final ok")
        .to_str()
        .unwrap()
        .to_string();

    // Retry same final batch -> 409 DROP_FINALIZED with matching X-Drop-Expires-At.
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=1&final=true"),
        Body::from(body),
    );
    let (status, headers_409, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "DROP_FINALIZED");
    let exp_409 = headers_409
        .get("x-drop-expires-at")
        .expect("X-Drop-Expires-At header on 409 DROP_FINALIZED")
        .to_str()
        .unwrap();
    assert_eq!(exp_409, exp_ok);
}

#[tokio::test]
async fn batch_get_clamps_at_end() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let chunks: Vec<Vec<u8>> = (0..10u8).map(|i| vec![i; 16]).collect();
    let refs: Vec<&[u8]> = chunks.iter().map(|c| c.as_slice()).collect();
    let body = encode_batch(&refs);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=10&final=true"),
        Body::from(body),
    );
    let (status, _, _) = h.send(req).await;
    assert_eq!(status, StatusCode::OK);

    h.claim_drop(&drop_id).await;

    let req = h.req(
        Method::GET,
        &format!("/v1/drops/{drop_id}/chunks?start=8&count=4"),
        Body::empty(),
    );
    let (status, _, raw) = h.send(req).await;
    assert_eq!(status, StatusCode::OK);
    let decoded = decode_batch(&raw);
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0], chunks[8]);
    assert_eq!(decoded[1], chunks[9]);
}

#[tokio::test]
async fn batch_get_empty_at_chunk_count() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let body = encode_batch(&[b"c0", b"c1"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=2&final=true"),
        Body::from(body),
    );
    assert_eq!(h.send(req).await.0, StatusCode::OK);
    h.claim_drop(&drop_id).await;

    let req = h.req(
        Method::GET,
        &format!("/v1/drops/{drop_id}/chunks?start=2&count=1"),
        Body::empty(),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "CHUNK_NOT_FOUND");
}

#[tokio::test]
async fn batch_get_renews_grace() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let body = encode_batch(&[b"c0", b"c1"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=2&final=true"),
        Body::from(body),
    );
    assert_eq!(h.send(req).await.0, StatusCode::OK);

    let claim = h.claim_drop(&drop_id).await;
    let initial_exp = claim["data"]["expires_at"].as_str().unwrap().to_string();

    // Advance clock by 120s (within 300s grace); batch GET should renew expires_at.
    h.clock.advance(120);
    let req = h.req(
        Method::GET,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=2"),
        Body::empty(),
    );
    let (status, headers, _) = h.send(req).await;
    assert_eq!(status, StatusCode::OK);
    let renewed_exp = headers
        .get("x-drop-expires-at")
        .expect("X-Drop-Expires-At")
        .to_str()
        .unwrap();
    assert_ne!(renewed_exp, initial_exp);
    assert!(renewed_exp > initial_exp.as_str());
}

#[tokio::test]
async fn post_drops_and_claim_include_max_batch_chunks() {
    let h = BatchHarness::new(RelayConfig {
        pow_difficulty: 4,
        max_batch_chunks: 32,
        ..RelayConfig::default()
    });
    let (drop_id, create_resp) = h.create_drop().await;
    assert_eq!(create_resp["data"]["max_batch_chunks"], 32);

    let body = encode_batch(&[b"one"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=1&final=true"),
        Body::from(body),
    );
    assert_eq!(h.send(req).await.0, StatusCode::OK);

    let claim_resp = h.claim_drop(&drop_id).await;
    assert_eq!(claim_resp["data"]["max_batch_chunks"], 32);
}

#[tokio::test]
async fn batch_and_single_interop() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let chunks: Vec<Vec<u8>> = (0..8u8).map(|i| vec![0x10 + i; 32 + i as usize]).collect();

    // Batch PUT 0..4
    let b0 = encode_batch(&[&chunks[0], &chunks[1], &chunks[2], &chunks[3]]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=4"),
        Body::from(b0),
    );
    assert_eq!(h.send(req).await.0, StatusCode::OK);

    // Single PUT 4
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks/4"),
        Body::from(chunks[4].clone()),
    );
    assert_eq!(h.send(req).await.0, StatusCode::OK);

    // Batch PUT 5..8 final
    let b1 = encode_batch(&[&chunks[5], &chunks[6], &chunks[7]]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=5&count=3&final=true"),
        Body::from(b1),
    );
    assert_eq!(h.send(req).await.0, StatusCode::OK);

    h.claim_drop(&drop_id).await;

    // Single GET every chunk
    for (i, expected) in chunks.iter().enumerate() {
        let req = h.req(
            Method::GET,
            &format!("/v1/drops/{drop_id}/chunks/{i}"),
            Body::empty(),
        );
        let (status, _, bytes) = h.send(req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&bytes, expected);
    }

    // Batch GET all 8 chunks
    let req = h.req(
        Method::GET,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=8"),
        Body::empty(),
    );
    let (status, _, raw) = h.send(req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(decode_batch(&raw), chunks);
}

#[test]
fn config_validates_max_batch_chunks_bounds() {
    let mut cfg = RelayConfig::default();
    assert_eq!(cfg.max_batch_chunks, 64);

    cfg.max_batch_chunks = 0;
    assert!(cfg.validate().is_err());

    cfg.max_batch_chunks = 257;
    assert!(cfg.validate().is_err());

    cfg.max_batch_chunks = 1;
    assert!(cfg.validate().is_ok());

    cfg.max_batch_chunks = 256;
    assert!(cfg.validate().is_ok());
}

#[tokio::test]
async fn batch_put_count_zero_returns_400() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=0"),
        Body::empty(),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "BAD_REQUEST");
}

#[tokio::test]
async fn batch_put_len_zero_in_body_returns_413() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let body = 0u32.to_be_bytes().to_vec();
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=1"),
        Body::from(body),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "CHUNK_TOO_LARGE");
}

#[tokio::test]
async fn batch_put_missing_start_query_returns_400() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let body = encode_batch(&[b"c0"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?count=1"),
        Body::from(body),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "BAD_REQUEST");
}

#[tokio::test]
async fn batch_put_missing_count_query_returns_400() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let body = encode_batch(&[b"c0"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0"),
        Body::from(body),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "BAD_REQUEST");
}

#[tokio::test]
async fn batch_put_invalid_start_non_numeric_returns_400() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    let body = encode_batch(&[b"c0"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=abc&count=1"),
        Body::from(body),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "BAD_REQUEST");
}

#[tokio::test]
async fn batch_put_mid_batch_validation_failure_is_atomic() {
    let h = BatchHarness::default_fast_pow();
    let (drop_id, _) = h.create_drop().await;

    // Seed chunk 0 so the blob file exists on disk.
    let seed = encode_batch(&[b"initial-chunk-0"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=1"),
        Body::from(seed),
    );
    assert_eq!(h.send(req).await.0, StatusCode::OK);

    let drops_dir = h._dir.path().join("drops");
    let blob_path = std::fs::read_dir(&drops_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let blob_before = std::fs::read(&blob_path).unwrap();

    // Send batch at start=1 with chunk 1 valid and chunk 2 invalid (len > 65592).
    let oversized = vec![0xBB; MAX_CHUNK_BYTES + 1];
    let bad_batch = encode_batch(&[b"valid-chunk-1", &oversized]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=1&count=2"),
        Body::from(bad_batch),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "CHUNK_TOO_LARGE");

    // Blob file must be completely unchanged (same size and exact bytes).
    let blob_after = std::fs::read(&blob_path).unwrap();
    assert_eq!(blob_after.len(), blob_before.len());
    assert_eq!(blob_after, blob_before);

    // 0 rows added: next expected index must still be 1.
    let probe = encode_batch(&[b"probe"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=2&count=1"),
        Body::from(probe),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "CHUNK_OUT_OF_ORDER");
    assert_eq!(v["error"]["expected_index"], 1);
}

#[tokio::test]
async fn batch_put_concurrent_race_serialized() {
    let h = Arc::new(BatchHarness::default_fast_pow());
    let (drop_id, _) = h.create_drop().await;

    let body = encode_batch(&[b"c0", b"c1", b"c2"]);
    let uri = format!("/v1/drops/{drop_id}/chunks?start=0&count=3");

    let h1 = Arc::clone(&h);
    let u1 = uri.clone();
    let b1 = body.clone();
    let t1 = tokio::spawn(async move {
        let req = h1.req(Method::PUT, &u1, Body::from(b1));
        h1.send(req).await
    });

    let h2 = Arc::clone(&h);
    let u2 = uri;
    let b2 = body;
    let t2 = tokio::spawn(async move {
        let req = h2.req(Method::PUT, &u2, Body::from(b2));
        h2.send(req).await
    });

    let (r1, r2) = tokio::join!(t1, t2);
    let (s1, _, bytes1) = r1.unwrap();
    let (s2, _, bytes2) = r2.unwrap();

    let (ok_count, conflict_bytes) = match (s1, s2) {
        (StatusCode::OK, StatusCode::CONFLICT) => (1, bytes2),
        (StatusCode::CONFLICT, StatusCode::OK) => (1, bytes1),
        other => panic!("expected one 200 OK and one 409 Conflict, got {:?}", other),
    };
    assert_eq!(ok_count, 1);
    let v: Value = serde_json::from_slice(&conflict_bytes).unwrap();
    assert_eq!(v["error"]["code"], "CHUNK_OUT_OF_ORDER");
    assert_eq!(v["error"]["expected_index"], 3);
}

#[tokio::test]
async fn batch_put_near_max_chunks_retry_returns_409_not_413() {
    // max_drop_bytes = 2 * 65_536 -> max_chunks = 2 + 4 = 6.
    let h = BatchHarness::new(RelayConfig {
        pow_difficulty: 4,
        max_drop_bytes: 2 * 65_536,
        max_batch_chunks: 4,
        ..RelayConfig::default()
    });
    let (drop_id, _) = h.create_drop().await;

    // Upload first non-final batch of 4 chunks (chunk_count becomes 4).
    let batch0 = encode_batch(&[b"c0", b"c1", b"c2", b"c3"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=4"),
        Body::from(batch0.clone()),
    );
    assert_eq!(h.send(req).await.0, StatusCode::OK);

    // Retry the same batch (4 + 4 = 8 > max_chunks = 6): must return 409 CHUNK_OUT_OF_ORDER
    // with expected_index = 4 (NOT 413 CHUNK_TOO_LARGE) so lost-ack recovery works.
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=0&count=4"),
        Body::from(batch0),
    );
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "CHUNK_OUT_OF_ORDER");
    assert_eq!(v["error"]["expected_index"], 4);

    // Finish remaining 2 chunks at start=4 (4 + 2 == max_chunks = 6) with final=true.
    let batch1 = encode_batch(&[b"c4", b"c5"]);
    let req = h.req(
        Method::PUT,
        &format!("/v1/drops/{drop_id}/chunks?start=4&count=2&final=true"),
        Body::from(batch1),
    );
    assert_eq!(h.send(req).await.0, StatusCode::OK);
}
