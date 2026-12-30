//! Resilience & pre-launch hardening tests for `nulldrop-relay` (v1.12.0).
//!
//! Covers:
//! 1. Disk cap enforcement (`507 STORAGE_FULL`) without corrupting existing chunks
//! 2. Disk cap atomic rollback on multi-chunk batch PUT
//! 3. `SIGKILL` during partial upload and clean recovery after restart
//! 4. Graceful restart preserving finalized drops for claim & download
//! 5. `SIGTERM` clean shutdown preserving partial upload state
//! 6. Crash-during-delete (missing blob file) returning `404` instead of `500`

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tower::ServiceExt;

use nulldrop_relay::clock::FakeClock;
use nulldrop_relay::config::RelayConfig;
use nulldrop_relay::handlers::{build_router, AppState};
use nulldrop_relay::ids::parse_drop_id;
use nulldrop_relay::pow::{decode_nonce_hex, verify_pow};

const RELAY_BIN: &str = env!("CARGO_BIN_EXE_relay");
const START_EPOCH: i64 = 1_780_000_000;

fn solve_pow(nonce_hex: &str, difficulty: u8) -> u64 {
    let nonce_bytes = decode_nonce_hex(nonce_hex).expect("valid nonce hex");
    let mut counter = 0u64;
    while !verify_pow(&nonce_bytes, counter, difficulty) {
        counter += 1;
    }
    counter
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn find_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    listener.local_addr().expect("local_addr").port()
}

/// Minimal synchronous HTTP/1.1 client over `std::net::TcpStream` (`Connection: close`)
/// so relay subprocess tests need no extra crates.
fn http_request(
    port: u16,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect relay");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .expect("write timeout");

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).expect("write headers");
    if !body.is_empty() {
        stream.write_all(body).expect("write body");
    }
    stream.flush().expect("flush");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let header_str = std::str::from_utf8(&raw[..split]).expect("UTF-8 headers");
    let status_line = header_str.lines().next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");

    let body_raw = &raw[split + 4..];
    let is_chunked = header_str.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let decoded = if is_chunked {
        decode_chunked_body(body_raw)
    } else {
        body_raw.to_vec()
    };
    (status, decoded)
}

fn decode_chunked_body(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_str = std::str::from_utf8(&input[..pos])
            .expect("chunk len utf8")
            .split(';')
            .next()
            .unwrap()
            .trim();
        let len = usize::from_str_radix(len_str, 16).expect("hex chunk len");
        input = &input[pos + 2..];
        if len == 0 {
            break;
        }
        out.extend_from_slice(&input[..len]);
        input = &input[len + 2..];
    }
    out
}

struct RelayProcess {
    child: Child,
}

impl RelayProcess {
    fn spawn(data_dir: &Path, port: u16) -> Self {
        let child = Command::new(RELAY_BIN)
            .args(["serve"])
            .env("NULLDROP_DATA_DIR", data_dir)
            .env("NULLDROP_BIND", format!("127.0.0.1:{port}"))
            .env("NULLDROP_POW_DIFFICULTY", "4")
            .env("NULLDROP_DISABLE_IP_RATE_LIMIT", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn relay");

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
                let _ = s.write_all(
                    format!(
                        "POST /v1/pow/challenge HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                );
                let mut buf = [0u8; 32];
                if let Ok(n) = s.read(&mut buf) {
                    if n > 0 && std::str::from_utf8(&buf[..n]).unwrap_or("").contains("200") {
                        return Self { child };
                    }
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("relay failed to become ready on port {port}");
    }

    fn kill_hard(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn stop_graceful(mut self) -> std::process::ExitStatus {
        #[cfg(unix)]
        {
            let pid = self.child.id().to_string();
            let status = Command::new("kill")
                .args(["-TERM", &pid])
                .status()
                .expect("send SIGTERM");
            assert!(status.success(), "kill -TERM failed");
            self.child.wait().expect("wait after SIGTERM")
        }
        #[cfg(not(unix))]
        {
            let _ = self.child.kill();
            self.child.wait().expect("wait after kill")
        }
    }
}

impl Drop for RelayProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn create_drop_http(port: u16) -> String {
    let (status, body) = http_request(port, "POST", "/v1/pow/challenge", None, b"");
    assert_eq!(status, 200, "pow challenge failed");
    let v: Value = serde_json::from_slice(&body).expect("pow json");
    let nonce = v["data"]["nonce"].as_str().expect("nonce");
    let diff = v["data"]["difficulty"].as_u64().expect("diff") as u8;
    let counter = solve_pow(nonce, diff);

    let req_body = serde_json::to_vec(&json!({
        "pow": { "nonce": nonce, "counter": counter }
    }))
    .unwrap();
    let (status, body) = http_request(
        port,
        "POST",
        "/v1/drops",
        Some("application/json"),
        &req_body,
    );
    assert_eq!(
        status,
        200,
        "create drop failed: {}",
        String::from_utf8_lossy(&body)
    );
    let v: Value = serde_json::from_slice(&body).expect("create json");
    v["data"]["drop_id"].as_str().expect("drop_id").to_string()
}

struct InProcessHarness {
    dir: TempDir,
    router: Router,
}

impl InProcessHarness {
    fn new(mut config: RelayConfig) -> Self {
        let dir = TempDir::new().expect("tempdir");
        config.data_dir = dir.path().to_path_buf();
        config.pow_difficulty = 4;
        config.disable_ip_rate_limit = true;
        config.validate().expect("valid config");
        let clock = Arc::new(FakeClock::new(START_EPOCH));
        let state = AppState::new(config, clock).expect("app state");
        let router = build_router(state);
        Self { dir, router }
    }

    async fn send(&self, method: Method, uri: &str, body: Body) -> (StatusCode, Vec<u8>) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .body(body)
            .expect("request");
        req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            12345,
        )));
        let resp = self.router.clone().oneshot(req).await.expect("oneshot");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("body")
            .to_vec();
        (status, bytes)
    }

    async fn create_drop(&self) -> String {
        let (st, bytes) = self
            .send(Method::POST, "/v1/pow/challenge", Body::empty())
            .await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        let nonce = v["data"]["nonce"].as_str().unwrap();
        let diff = v["data"]["difficulty"].as_u64().unwrap() as u8;
        let counter = solve_pow(nonce, diff);
        let body =
            serde_json::to_vec(&json!({ "pow": { "nonce": nonce, "counter": counter } })).unwrap();
        let (st, bytes) = self.send(Method::POST, "/v1/drops", Body::from(body)).await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        v["data"]["drop_id"].as_str().unwrap().to_string()
    }
}

#[tokio::test]
async fn disk_cap_enforcement_507() {
    // Relay caps single chunks at MAX_CHUNK_BYTES (65,592 bytes). Use a 100 KiB
    // total cap: chunk 0 (60 KiB) succeeds, chunk 1 (60 KiB) exceeds the cap
    // and returns 507 STORAGE_FULL without corrupting chunk 0.
    let cfg = RelayConfig {
        max_total_bytes: 100 * 1024,
        max_drop_bytes: 1024 * 1024,
        ..RelayConfig::default()
    };
    let h = InProcessHarness::new(cfg);
    let drop_id = h.create_drop().await;

    let chunk0 = vec![0xAAu8; 60 * 1024];
    let (st, _) = h
        .send(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            Body::from(chunk0.clone()),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let chunk1_too_big = vec![0xBBu8; 60 * 1024];
    let (st, body) = h
        .send(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/1"),
            Body::from(chunk1_too_big),
        )
        .await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["code"].as_str(), Some("STORAGE_FULL"));

    // Finalize with a small 1 KiB chunk that fits within the remaining 40 KiB cap,
    // then claim and verify chunk 0 is intact.
    let chunk1_small = vec![0xCCu8; 1024];
    let (st, _) = h
        .send(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/1?final=true"),
            Body::from(chunk1_small.clone()),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = h
        .send(
            Method::POST,
            &format!("/v1/drops/{drop_id}/claim"),
            Body::empty(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, got0) = h
        .send(
            Method::GET,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            Body::empty(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got0, chunk0);

    let (st, got1) = h
        .send(
            Method::GET,
            &format!("/v1/drops/{drop_id}/chunks/1"),
            Body::empty(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got1, chunk1_small);
}

#[tokio::test]
async fn disk_cap_atomic_rollback() {
    let cfg = RelayConfig {
        max_total_bytes: 100 * 1024,
        max_drop_bytes: 1024 * 1024,
        ..RelayConfig::default()
    };
    let h = InProcessHarness::new(cfg);
    let drop_id = h.create_drop().await;
    let parsed = parse_drop_id(&drop_id).expect("valid drop id");
    let blob_path = h.dir.path().join("drops").join(&parsed.db_key);

    // Upload chunk 0 (50 KiB).
    let chunk0 = vec![0x11u8; 50 * 1024];
    let (st, _) = h
        .send(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            Body::from(chunk0),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let size_before = fs::metadata(&blob_path).expect("blob metadata").len();
    assert_eq!(size_before, 50 * 1024);

    // Build a 2-chunk batch (30 KiB + 30 KiB = 60 KiB) that exceeds the 100 KiB total cap.
    let mut batch = Vec::new();
    for fill in [0x22u8, 0x33u8] {
        let len: u32 = 30 * 1024;
        batch.extend_from_slice(&len.to_be_bytes());
        batch.extend(std::iter::repeat_n(fill, len as usize));
    }
    let (st, body) = h
        .send(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks?start=1&count=2"),
            Body::from(batch),
        )
        .await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["code"].as_str(), Some("STORAGE_FULL"));

    // Verify blob length is unchanged and chunk index 1 is still expected (0 rows added).
    let size_after = fs::metadata(&blob_path).expect("blob metadata").len();
    assert_eq!(
        size_after, size_before,
        "failed batch must not leave partial bytes"
    );

    let (st, _) = h
        .send(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/1?final=true"),
            Body::from(vec![0x44u8; 1024]),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "index 1 must still be accepted after rollback"
    );
}

#[test]
fn sigkill_during_write_recovers() {
    let dir = TempDir::new().expect("tempdir");
    let port1 = find_free_port();
    let relay1 = RelayProcess::spawn(dir.path(), port1);

    let drop_id = create_drop_http(port1);
    let mut expected_all = Vec::new();
    for i in 0..5u32 {
        let chunk = vec![(0x30 + i) as u8; 4096];
        expected_all.extend_from_slice(&chunk);
        let (st, body) = http_request(
            port1,
            "PUT",
            &format!("/v1/drops/{drop_id}/chunks/{i}"),
            Some("application/octet-stream"),
            &chunk,
        );
        assert_eq!(
            st,
            200,
            "chunk {i} failed: {}",
            String::from_utf8_lossy(&body)
        );
    }

    // Abruptly terminate the relay (SIGKILL / TerminateProcess).
    relay1.kill_hard();

    // Restart relay on the same data directory and finish the upload.
    let port2 = find_free_port();
    let _relay2 = RelayProcess::spawn(dir.path(), port2);

    let final_chunk = vec![0x99u8; 2048];
    expected_all.extend_from_slice(&final_chunk);
    let (st, body) = http_request(
        port2,
        "PUT",
        &format!("/v1/drops/{drop_id}/chunks/5?final=true"),
        Some("application/octet-stream"),
        &final_chunk,
    );
    assert_eq!(
        st,
        200,
        "resume after SIGKILL failed: {}",
        String::from_utf8_lossy(&body)
    );

    let (st, body) = http_request(
        port2,
        "POST",
        &format!("/v1/drops/{drop_id}/claim"),
        None,
        b"",
    );
    assert_eq!(st, 200, "claim failed: {}", String::from_utf8_lossy(&body));

    let mut downloaded = Vec::new();
    for i in 0..6u32 {
        let (st, bytes) = http_request(
            port2,
            "GET",
            &format!("/v1/drops/{drop_id}/chunks/{i}"),
            None,
            b"",
        );
        assert_eq!(st, 200, "get chunk {i} failed");
        downloaded.extend_from_slice(&bytes);
    }
    assert_eq!(sha256_hex(&downloaded), sha256_hex(&expected_all));
}

#[test]
fn restart_preserves_drops() {
    let dir = TempDir::new().expect("tempdir");
    let port1 = find_free_port();
    let relay1 = RelayProcess::spawn(dir.path(), port1);

    let drop_id = create_drop_http(port1);
    let mut expected_all = Vec::new();
    for i in 0..3u32 {
        let chunk = vec![(0x50 + i) as u8; 8192];
        expected_all.extend_from_slice(&chunk);
        let q = if i == 2 { "?final=true" } else { "" };
        let (st, _) = http_request(
            port1,
            "PUT",
            &format!("/v1/drops/{drop_id}/chunks/{i}{q}"),
            Some("application/octet-stream"),
            &chunk,
        );
        assert_eq!(st, 200);
    }

    let _ = relay1.stop_graceful();

    let port2 = find_free_port();
    let _relay2 = RelayProcess::spawn(dir.path(), port2);

    let (st, body) = http_request(
        port2,
        "POST",
        &format!("/v1/drops/{drop_id}/claim"),
        None,
        b"",
    );
    assert_eq!(
        st,
        200,
        "claim after restart failed: {}",
        String::from_utf8_lossy(&body)
    );

    let mut downloaded = Vec::new();
    for i in 0..3u32 {
        let (st, bytes) = http_request(
            port2,
            "GET",
            &format!("/v1/drops/{drop_id}/chunks/{i}"),
            None,
            b"",
        );
        assert_eq!(st, 200);
        downloaded.extend_from_slice(&bytes);
    }
    assert_eq!(sha256_hex(&downloaded), sha256_hex(&expected_all));
}

#[test]
fn sigterm_clean_shutdown() {
    let dir = TempDir::new().expect("tempdir");
    let port1 = find_free_port();
    let relay1 = RelayProcess::spawn(dir.path(), port1);

    let drop_id = create_drop_http(port1);
    let chunk0 = vec![0x71u8; 4096];
    let (st, _) = http_request(
        port1,
        "PUT",
        &format!("/v1/drops/{drop_id}/chunks/0"),
        Some("application/octet-stream"),
        &chunk0,
    );
    assert_eq!(st, 200);

    let status = relay1.stop_graceful();
    #[cfg(unix)]
    assert_eq!(
        status.code(),
        Some(0),
        "relay should exit cleanly with code 0 on SIGTERM, got {status:?}"
    );
    #[cfg(not(unix))]
    let _ = status;

    // Restart and verify partial drop survived intact.
    let port2 = find_free_port();
    let _relay2 = RelayProcess::spawn(dir.path(), port2);

    let chunk1 = vec![0x72u8; 4096];
    let (st, _) = http_request(
        port2,
        "PUT",
        &format!("/v1/drops/{drop_id}/chunks/1?final=true"),
        Some("application/octet-stream"),
        &chunk1,
    );
    assert_eq!(st, 200);

    let (st, _) = http_request(
        port2,
        "POST",
        &format!("/v1/drops/{drop_id}/claim"),
        None,
        b"",
    );
    assert_eq!(st, 200);

    let (st, got0) = http_request(
        port2,
        "GET",
        &format!("/v1/drops/{drop_id}/chunks/0"),
        None,
        b"",
    );
    assert_eq!(st, 200);
    assert_eq!(got0, chunk0);
}

#[tokio::test]
async fn crash_during_delete_recovers() {
    let h = InProcessHarness::new(RelayConfig::default());
    let drop_id = h.create_drop().await;
    let parsed = parse_drop_id(&drop_id).expect("valid drop id");
    let blob_path = h.dir.path().join("drops").join(&parsed.db_key);

    let (st, _) = h
        .send(
            Method::PUT,
            &format!("/v1/drops/{drop_id}/chunks/0?final=true"),
            Body::from(vec![0x5Au8; 1024]),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = h
        .send(
            Method::POST,
            &format!("/v1/drops/{drop_id}/claim"),
            Body::empty(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Simulate crash mid-DELETE: blob file unlinked while SQLite row still exists.
    fs::remove_file(&blob_path).expect("unlink blob file");

    let (st, _) = h
        .send(
            Method::GET,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            Body::empty(),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::NOT_FOUND,
        "missing blob must return 404 (not 500)"
    );

    // Subsequent DELETE cleans up the row cleanly without error.
    let (st, _) = h
        .send(
            Method::DELETE,
            &format!("/v1/drops/{drop_id}"),
            Body::empty(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = h
        .send(
            Method::GET,
            &format!("/v1/drops/{drop_id}/chunks/0"),
            Body::empty(),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

/// Phase 21 (v2.3.1) Wave 21A relay security hardening regression tests.
/// Covers H-1, M-2, M-4, M-5, L-1, L-2, L-4, and L-5.
mod wave_21a_hardening {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{Arc, OnceLock};

    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{Method, Request, StatusCode};
    use nulldrop_relay::ids::parse_drop_id;
    use nulldrop_relay::pow::verify_pow;
    use nulldrop_relay::store::MAX_ACTIVE_POW_CHALLENGES;
    use nulldrop_relay::{build_router, AppState, Clock, FakeClock, RelayConfig, Store};
    use serde_json::Value;
    use tempfile::TempDir;
    use tokio::sync::Mutex as AsyncMutex;
    use tower::ServiceExt;

    fn env_lock() -> &'static AsyncMutex<()> {
        static LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| AsyncMutex::new(()))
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

    struct TestRelay {
        _dir: TempDir,
        clock: Arc<FakeClock>,
        state: AppState,
        app: axum::Router,
    }

    impl TestRelay {
        fn new(mut cfg: RelayConfig) -> Self {
            let dir = TempDir::new().expect("temp dir");
            cfg.data_dir = dir.path().to_path_buf();
            cfg.pow_difficulty = 8;
            cfg.pow_adaptive_threshold = 100_000;
            cfg.pow_max_difficulty = 8;
            let clock = Arc::new(FakeClock::new(1_766_700_000));
            let state = AppState::new(cfg, clock.clone() as Arc<dyn Clock>).expect("AppState");
            let app = build_router(state.clone());
            Self {
                _dir: dir,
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
            let mut req = Request::builder()
                .method(method)
                .uri(uri)
                .header("host", "localhost:8080")
                .body(body)
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(ip, 50_000)));
            req
        }

        async fn create_drop(&self) -> String {
            let (s, _, b) = self
                .send(self.req(Method::POST, "/v1/pow/challenge", loopback(), Body::empty()))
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
            let payload = serde_json::json!({
                "pow": { "nonce": nonce_hex, "counter": counter }
            });
            let (s, _, b) = self
                .send(self.req(
                    Method::POST,
                    "/v1/drops",
                    loopback(),
                    Body::from(payload.to_string()),
                ))
                .await;
            assert_eq!(s, StatusCode::OK);
            let v: Value = serde_json::from_slice(&b).unwrap();
            v["data"]["drop_id"].as_str().unwrap().to_string()
        }
    }

    fn loopback() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    fn remote_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))
    }

    #[tokio::test]
    async fn h1_precheck_rejects_unknown_drop_before_buffering_oversized_body() {
        let r = TestRelay::new(RelayConfig::default());
        // Valid 22-char base64url drop_id (16 bytes) that does not exist in SQLite.
        let unknown_id = "AAAAAAAAAAAAAAAAAAAAAA";
        // Oversized body (> 65592 bytes) would return 413 if body were buffered first.
        let huge = vec![0x41u8; 100_000];

        let (s, _, b) = r
            .send(r.req(
                Method::PUT,
                &format!("/v1/drops/{unknown_id}/chunks/0"),
                loopback(),
                Body::from(huge.clone()),
            ))
            .await;
        assert_eq!(
            s,
            StatusCode::NOT_FOUND,
            "got {}",
            String::from_utf8_lossy(&b)
        );

        let (s2, _, b2) = r
            .send(r.req(
                Method::PUT,
                &format!("/v1/drops/{unknown_id}/chunks?start=0&count=1"),
                loopback(),
                Body::from(huge),
            ))
            .await;
        assert_eq!(
            s2,
            StatusCode::NOT_FOUND,
            "got {}",
            String::from_utf8_lossy(&b2)
        );
    }

    #[tokio::test]
    async fn h1_batch_max_body_bytes_bounded_by_requested_count() {
        let r = TestRelay::new(RelayConfig::default());
        let drop_id = r.create_drop().await;

        // Request declares count=1 (max body = 4 + 65592 = 65596), send > 65596 bytes -> 413.
        let oversized_for_count_1 = vec![0u8; 70_000];
        let (s, _, b) = r
            .send(r.req(
                Method::PUT,
                &format!("/v1/drops/{drop_id}/chunks?start=0&count=1&final=true"),
                loopback(),
                Body::from(oversized_for_count_1),
            ))
            .await;
        assert_eq!(
            s,
            StatusCode::PAYLOAD_TOO_LARGE,
            "got {}",
            String::from_utf8_lossy(&b)
        );
    }

    #[tokio::test]
    async fn m2_admin_auth_rate_limited_on_repeated_failures() {
        let _lock = env_lock().lock().await;
        let _g = EnvGuard::set(
            "NULLDROP_ADMIN_TOKEN",
            "0123456789abcdef0123456789abcdef0123456789abcdef",
        );
        let r = TestRelay::new(RelayConfig::default());

        let mut saw_401 = 0usize;
        let mut saw_429 = 0usize;
        for _ in 0..15 {
            let mut req = r.req(Method::GET, "/admin/status", remote_ip(), Body::empty());
            req.headers_mut()
                .insert("authorization", "Bearer wrong-token".parse().unwrap());
            let (s, _, _) = r.send(req).await;
            match s {
                StatusCode::UNAUTHORIZED => saw_401 += 1,
                StatusCode::TOO_MANY_REQUESTS => saw_429 += 1,
                other => panic!("unexpected status: {other}"),
            }
        }
        assert!(saw_401 > 0, "expected initial 401 responses");
        assert!(saw_429 > 0, "expected 429 rate limit after burst");
    }

    #[tokio::test]
    async fn m4_sweep_expired_does_not_unlink_concurrently_renewed_drop() {
        let r = TestRelay::new(RelayConfig::default());
        let drop_id = r.create_drop().await;
        let drop_key = parse_drop_id(&drop_id).unwrap();

        // Upload 1 chunk and finalize -> ready -> claim.
        let (s, _, _) = r
            .send(r.req(
                Method::PUT,
                &format!("/v1/drops/{drop_id}/chunks/0?final=true"),
                loopback(),
                Body::from(vec![0xABu8; 64]),
            ))
            .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _, _) = r
            .send(r.req(
                Method::POST,
                &format!("/v1/drops/{drop_id}/claim"),
                loopback(),
                Body::empty(),
            ))
            .await;
        assert_eq!(s, StatusCode::OK);

        let blob_path = r.state.store.blob_path(&drop_key.db_key);
        assert!(blob_path.exists());

        // Advance clock before expiry, renew via get_chunk, then sweep at an older timestamp.
        r.clock.advance(60);
        let renewed_chunk = r
            .state
            .store
            .get_chunk(&drop_key, 0, r.clock.now_secs())
            .expect("chunk readable and renewed");
        assert_eq!(renewed_chunk.bytes.len(), 64);

        // Sweeping at a timestamp <= original expiry (before renewed_expires) must keep both DB row and blob.
        let report = r
            .state
            .store
            .sweep_expired(renewed_chunk.expires_at - 1)
            .expect("sweep");
        assert_eq!(report.drops_deleted, 0);
        assert!(
            blob_path.exists(),
            "blob must still exist after non-expired sweep"
        );

        // Sweeping at renewed_expires must delete DB row AND unlink blob.
        let report2 = r
            .state
            .store
            .sweep_expired(renewed_chunk.expires_at)
            .expect("sweep expired");
        assert_eq!(report2.drops_deleted, 1);
        assert!(
            !blob_path.exists(),
            "blob must be unlinked after expiry delete"
        );
    }

    #[test]
    fn m5_pow_challenges_capped_at_max_active() {
        let dir = TempDir::new().unwrap();
        let cfg = RelayConfig {
            data_dir: dir.path().to_path_buf(),
            ..RelayConfig::default()
        };
        let store = Store::open(cfg).expect("open store");
        let now = 1_766_700_000i64;

        // Seed MAX_ACTIVE_POW_CHALLENGES active rows directly in SQLite to keep test fast.
        {
            let conn = rusqlite::Connection::open(dir.path().join("relay.db")).unwrap();
            let tx = conn.unchecked_transaction().unwrap();
            {
                let mut stmt = tx
                    .prepare(
                        "INSERT INTO pow_challenges (nonce, difficulty, created_at, expires_at)
                         VALUES (?1, 16, ?2, ?3)",
                    )
                    .unwrap();
                for i in 0..MAX_ACTIVE_POW_CHALLENGES {
                    stmt.execute(rusqlite::params![format!("{i:064x}"), now, now + 60])
                        .unwrap();
                }
            }
            tx.commit().unwrap();
        }

        // Issuing one more active challenge must fail with 429 RateLimited.
        let err = store.issue_pow_challenge(now).unwrap_err();
        assert_eq!(err.status(), StatusCode::TOO_MANY_REQUESTS);

        // Once those challenges expire, issuing succeeds again.
        let rec = store
            .issue_pow_challenge(now + 61)
            .expect("expired challenges pruned before cap check");
        assert_eq!(rec.nonce.len(), 64);
    }

    #[tokio::test]
    async fn l1_expanded_proxy_headers_block_loopback_admin_without_token() {
        let _lock = env_lock().lock().await;
        let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
        let r = TestRelay::new(RelayConfig::default());

        for (hdr, val) in [
            ("via", "1.1 proxy.example"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "example.com"),
            ("cf-connecting-ip", "203.0.113.5"),
            ("true-client-ip", "203.0.113.6"),
        ] {
            let mut req = r.req(Method::GET, "/admin/status", loopback(), Body::empty());
            req.headers_mut().insert(hdr, val.parse().unwrap());
            let (s, _, _) = r.send(req).await;
            assert_eq!(
                s,
                StatusCode::FORBIDDEN,
                "proxy header {hdr} must block unauthenticated loopback admin"
            );
        }
    }

    #[tokio::test]
    async fn l2_security_headers_present_on_v1_and_admin_responses() {
        let _lock = env_lock().lock().await;
        let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
        let r = TestRelay::new(RelayConfig::default());

        for uri in ["/v1/capabilities", "/admin/status"] {
            let (s, headers, _) = r
                .send(r.req(Method::GET, uri, loopback(), Body::empty()))
                .await;
            assert_eq!(s, StatusCode::OK);
            assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
            assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
            assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
            assert_eq!(headers.get("cache-control").unwrap(), "no-store");
        }
    }

    #[tokio::test]
    async fn l4_admin_rejects_duplicate_origin_host_cross_site_and_non_json_post() {
        let _lock = env_lock().lock().await;
        let _g = EnvGuard::remove("NULLDROP_ADMIN_TOKEN");
        let r = TestRelay::new(RelayConfig::default());

        // Duplicate Origin header -> 403
        let mut req = r.req(Method::GET, "/admin/status", loopback(), Body::empty());
        req.headers_mut()
            .append("origin", "http://localhost:8080".parse().unwrap());
        req.headers_mut()
            .append("origin", "https://evil.example".parse().unwrap());
        let (s, _, _) = r.send(req).await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        // Duplicate Host header -> 403
        let mut req = r.req(Method::GET, "/admin/status", loopback(), Body::empty());
        req.headers_mut()
            .append("host", "evil.example".parse().unwrap());
        let (s, _, _) = r.send(req).await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        // Sec-Fetch-Site: cross-site -> 403
        let mut req = r.req(Method::GET, "/admin/status", loopback(), Body::empty());
        req.headers_mut()
            .insert("sec-fetch-site", "cross-site".parse().unwrap());
        let (s, _, _) = r.send(req).await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        // POST /admin/* without Content-Type: application/json -> 400
        let req = r.req(Method::POST, "/admin/keygen", loopback(), Body::from("{}"));
        let (s, _, _) = r.send(req).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // POST /admin/* with text/plain -> 400
        let mut req = r.req(Method::POST, "/admin/keygen", loopback(), Body::from("{}"));
        req.headers_mut()
            .insert("content-type", "text/plain".parse().unwrap());
        let (s, _, _) = r.send(req).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // POST /admin/* with application/json; charset=utf-8 -> 200
        let mut req = r.req(Method::POST, "/admin/keygen", loopback(), Body::from("{}"));
        req.headers_mut().insert(
            "content-type",
            "application/json; charset=utf-8".parse().unwrap(),
        );
        let (s, _, _) = r.send(req).await;
        assert_eq!(s, StatusCode::OK);
    }

    #[test]
    fn l5_store_open_cleans_orphan_blobs() {
        let dir = TempDir::new().unwrap();
        let cfg = RelayConfig {
            data_dir: dir.path().to_path_buf(),
            ..RelayConfig::default()
        };
        let store = Store::open(cfg.clone()).unwrap();
        let orphan = store
            .drops_dir()
            .join("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        std::fs::write(&orphan, b"orphan-ciphertext").unwrap();
        assert!(orphan.exists());
        drop(store);

        let _reopened = Store::open(cfg).unwrap();
        assert!(
            !orphan.exists(),
            "Store::open must unlink orphan blobs not referenced in drops table"
        );
    }
}
