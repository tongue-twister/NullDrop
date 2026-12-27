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
