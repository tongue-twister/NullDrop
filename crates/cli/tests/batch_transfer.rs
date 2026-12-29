//! Integration tests for v1.6.5 batched chunk transfer in the CLI.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use axum::body::Body;
use axum::extract::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use nulldrop_relay::{build_router, AppState, RelayConfig, SystemClock};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");

struct TestRelay {
    addr: SocketAddr,
    _data_dir: TempDir,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    recorded_requests: Arc<Mutex<Vec<(String, String)>>>,
}

impl TestRelay {
    async fn start_with_config(mut cfg: RelayConfig, strip_max_batch: bool) -> Self {
        let data_dir = TempDir::new().expect("temp data dir");
        cfg.data_dir = data_dir.path().to_path_buf();
        cfg.validate().expect("valid config");
        let clock: Arc<dyn nulldrop_relay::Clock> = Arc::new(SystemClock);
        let state = AppState::new(cfg, clock).expect("AppState::new");
        let recorded: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = Arc::clone(&recorded);

        let router =
            build_router(state).layer(middleware::from_fn(move |req: Request, next: Next| {
                let rec = Arc::clone(&rec_clone);
                async move {
                    let method = req.method().as_str().to_string();
                    let path_and_query = req
                        .uri()
                        .path_and_query()
                        .map(|pq| pq.as_str().to_string())
                        .unwrap_or_else(|| req.uri().path().to_string());
                    rec.lock().unwrap().push((method, path_and_query.clone()));
                    let resp: Response = next.run(req).await;
                    if strip_max_batch
                        && (path_and_query == "/v1/drops" || path_and_query.ends_with("/claim"))
                        && resp.status().is_success()
                    {
                        let (parts, body) = resp.into_parts();
                        let bytes = axum::body::to_bytes(body, 64 * 1024).await.unwrap();
                        if let Ok(mut v) = serde_json::from_slice::<Value>(&bytes) {
                            if let Some(obj) = v.get_mut("data").and_then(|d| d.as_object_mut()) {
                                obj.remove("max_batch_chunks");
                            }
                            let new_bytes = serde_json::to_vec(&v).unwrap();
                            let mut new_resp = Response::from_parts(parts, Body::from(new_bytes));
                            new_resp.headers_mut().remove("content-length");
                            return new_resp;
                        }
                        return Response::from_parts(parts, Body::from(bytes));
                    }
                    resp
                }
            }));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind relay");
        let addr = listener.local_addr().expect("relay local_addr");
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
        });
        Self {
            addr,
            _data_dir: data_dir,
            shutdown_tx: Some(tx),
            recorded_requests: recorded,
        }
    }

    async fn start(max_batch_chunks: u32, max_drop_bytes: u64) -> Self {
        let cfg = RelayConfig {
            pow_difficulty: 4,
            pow_adaptive_threshold: 10_000,
            pow_max_difficulty: 8,
            max_batch_chunks,
            max_drop_bytes,
            disable_ip_rate_limit: true,
            ..RelayConfig::default()
        };
        Self::start_with_config(cfg, false).await
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn requests(&self) -> Vec<(String, String)> {
        self.recorded_requests.lock().unwrap().clone()
    }
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn write_test_file(path: &Path, size: usize) -> String {
    let mut file = File::create(path).expect("create file");
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut remaining = size;
    let mut seed: u8 = 0x37;
    while remaining > 0 {
        let n = remaining.min(buf.len());
        for b in &mut buf[..n] {
            seed = seed.wrapping_mul(31).wrapping_add(17);
            *b = seed;
        }
        file.write_all(&buf[..n]).expect("write");
        hasher.update(&buf[..n]);
        remaining -= n;
    }
    file.flush().expect("flush");
    hex::encode(hasher.finalize())
}

fn sha256_file(path: &Path) -> String {
    let mut f = File::open(path).expect("open");
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = f.read(&mut buf).expect("read");
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    hex::encode(hasher.finalize())
}

fn run_cli(args: &[&str], state_dir: &Path) -> Output {
    Command::new(CLI_BIN)
        .args(args)
        .env("NULLDROP_STATE_DIR", state_dir)
        .output()
        .expect("spawn nulldrop")
}

/// Fault-injecting TCP proxy that forwards a matching HTTP request to `upstream`,
/// waits for `upstream` to send back the complete response (so the relay commits
/// the batch), and then drops the client socket WITHOUT forwarding the response
/// (simulating a lost ack). Only triggers once.
struct LostAckProxy {
    addr: SocketAddr,
    dropped_count: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LostAckProxy {
    fn start(upstream: SocketAddr, match_substring: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("proxy addr");
        let dropped_count = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let dropped_c = Arc::clone(&dropped_count);
        let stop_c = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let dropped = Arc::clone(&dropped_c);
                        thread::spawn(move || {
                            let _ = handle_proxy_conn(client, upstream, match_substring, dropped);
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            dropped_count,
            stop,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for LostAckProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_http_headers(stream: &mut TcpStream) -> io::Result<(Vec<u8>, usize)> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            let header_str = String::from_utf8_lossy(&buf);
            let mut content_len = 0usize;
            for line in header_str.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            return Ok((buf, content_len));
        }
    }
}

fn handle_proxy_conn(
    mut client: TcpStream,
    upstream_addr: SocketAddr,
    match_substring: &str,
    dropped: Arc<AtomicUsize>,
) -> io::Result<()> {
    client.set_nonblocking(false)?;
    let mut upstream = TcpStream::connect(upstream_addr)?;
    loop {
        let (req_hdr, req_len) = match read_http_headers(&mut client) {
            Ok(v) => v,
            Err(_) => return Ok(()),
        };
        let mut req_body = vec![0u8; req_len];
        if req_len > 0 {
            client.read_exact(&mut req_body)?;
        }

        let first_line = String::from_utf8_lossy(&req_hdr)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();

        upstream.write_all(&req_hdr)?;
        if !req_body.is_empty() {
            upstream.write_all(&req_body)?;
        }
        upstream.flush()?;

        // Always read the full response from upstream so the relay finishes committing.
        let (resp_hdr, resp_len) = read_http_headers(&mut upstream)?;
        let mut resp_body = vec![0u8; resp_len];
        if resp_len > 0 {
            upstream.read_exact(&mut resp_body)?;
        }

        if first_line.contains(match_substring)
            && dropped
                .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            // Drop client connection without sending response (lost ack!).
            let _ = client.shutdown(Shutdown::Both);
            return Ok(());
        }

        client.write_all(&resp_hdr)?;
        if !resp_body.is_empty() {
            client.write_all(&resp_body)?;
        }
        client.flush()?;
    }
}

/// Minimal SOCKS5 server forwarding all CONNECTs to `upstream`.
struct FakeSocks5 {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl FakeSocks5 {
    fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind socks5");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("socks5 addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut client, _)) => {
                        thread::spawn(move || {
                            let _ = client.set_nonblocking(false);
                            let mut hdr = [0u8; 2];
                            if client.read_exact(&mut hdr).is_err() {
                                return;
                            }
                            let mut methods = vec![0u8; hdr[1] as usize];
                            if client.read_exact(&mut methods).is_err() {
                                return;
                            }
                            if client.write_all(&[0x05, 0x00]).is_err() {
                                return;
                            }
                            let mut req = [0u8; 4];
                            if client.read_exact(&mut req).is_err() {
                                return;
                            }
                            match req[3] {
                                0x01 => {
                                    let mut skip = [0u8; 6];
                                    let _ = client.read_exact(&mut skip);
                                }
                                0x03 => {
                                    let mut len = [0u8; 1];
                                    if client.read_exact(&mut len).is_err() {
                                        return;
                                    }
                                    let mut skip = vec![0u8; len[0] as usize + 2];
                                    let _ = client.read_exact(&mut skip);
                                }
                                0x04 => {
                                    let mut skip = [0u8; 18];
                                    let _ = client.read_exact(&mut skip);
                                }
                                _ => return,
                            }
                            let Ok(mut target) = TcpStream::connect(upstream) else {
                                return;
                            };
                            if client
                                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                                .is_err()
                            {
                                return;
                            }
                            let Ok(mut c_read) = client.try_clone() else {
                                return;
                            };
                            let Ok(mut t_write) = target.try_clone() else {
                                return;
                            };
                            let t1 = thread::spawn(move || {
                                let _ = io::copy(&mut c_read, &mut t_write);
                                let _ = t_write.shutdown(Shutdown::Write);
                            });
                            let _ = io::copy(&mut target, &mut client);
                            let _ = client.shutdown(Shutdown::Write);
                            let _ = t1.join();
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for FakeSocks5 {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_roundtrip_100mb() {
    let relay = TestRelay::start(64, 128 * 1024 * 1024).await;
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("big.bin");
    let dst = tmp.path().join("out.bin");

    let expected_sha = write_test_file(&src, 100 * 1024 * 1024);

    let host = relay.base_url();
    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &host,
            "--no-tor",
            "--no-resume",
            "--json",
        ],
        &state_dir,
    );
    assert!(
        send_out.status.success(),
        "send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    let send_json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let share_url = send_json["url"].as_str().unwrap().to_string();

    let put_reqs: Vec<_> = relay
        .requests()
        .into_iter()
        .filter(|(m, p)| m == "PUT" && p.contains("/chunks?start="))
        .collect();
    // 100 MiB = ~1600+ chunks -> ~26 batch PUTs (instead of 1600+).
    assert!(
        put_reqs.len() <= 30 && put_reqs.len() >= 20,
        "expected ~25-27 batch PUTs for 100 MiB, got {}",
        put_reqs.len()
    );

    let recv_out = run_cli(
        &[
            "receive",
            &share_url,
            "-o",
            dst.to_str().unwrap(),
            "--no-tor",
            "--no-resume",
            "--json",
        ],
        &state_dir,
    );
    assert!(
        recv_out.status.success(),
        "receive failed: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    let recv_json: Value = serde_json::from_slice(&recv_out.stdout).unwrap();
    assert_eq!(recv_json["sha256"].as_str().unwrap(), expected_sha);
    assert_eq!(sha256_file(&dst), expected_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_lost_ack_on_nonfinal() {
    let relay = TestRelay::start(4, 16 * 1024 * 1024).await;
    let proxy = LostAckProxy::start(relay.addr, "PUT /v1/drops/");
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("nonfinal.bin");
    let dst = tmp.path().join("nonfinal_out.bin");

    // 512 KiB = ~8 chunks -> 2 batches of 4; first batch is non-final.
    let expected_sha = write_test_file(&src, 512 * 1024);

    let host = proxy.base_url();
    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &host,
            "--no-tor",
            "--json",
        ],
        &state_dir,
    );
    assert!(
        send_out.status.success(),
        "send failed after lost ack: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    assert_eq!(proxy.dropped_count.load(Ordering::SeqCst), 1);
    let send_json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let share_url = send_json["url"].as_str().unwrap().to_string();

    let recv_out = run_cli(
        &[
            "receive",
            &share_url,
            "-o",
            dst.to_str().unwrap(),
            "--no-tor",
            "--json",
        ],
        &state_dir,
    );
    assert!(
        recv_out.status.success(),
        "receive failed: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    assert_eq!(sha256_file(&dst), expected_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_lost_ack_on_final() {
    let relay = TestRelay::start(4, 16 * 1024 * 1024).await;
    let proxy = LostAckProxy::start(relay.addr, "final=true");
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("final.bin");
    let dst = tmp.path().join("final_out.bin");

    let expected_sha = write_test_file(&src, 512 * 1024);

    let host = proxy.base_url();
    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &host,
            "--no-tor",
            "--json",
        ],
        &state_dir,
    );
    assert!(
        send_out.status.success(),
        "send failed after lost final ack: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    assert_eq!(proxy.dropped_count.load(Ordering::SeqCst), 1);
    let send_json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    assert!(
        send_json["expires_at"].as_str().is_some(),
        "expected expires_at recovered from 409 DROP_FINALIZED header"
    );
    let share_url = send_json["url"].as_str().unwrap().to_string();

    let recv_out = run_cli(
        &[
            "receive",
            &share_url,
            "-o",
            dst.to_str().unwrap(),
            "--no-tor",
            "--json",
        ],
        &state_dir,
    );
    assert!(recv_out.status.success());
    assert_eq!(sha256_file(&dst), expected_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_tor_size_cap() {
    let relay = TestRelay::start(64, 16 * 1024 * 1024).await;
    let socks = FakeSocks5::start(relay.addr);
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("tor.bin");

    // 1 MiB = ~16+ chunks; with Tor cap of 8, must send batches with count <= 8 (first batch count=8).
    write_test_file(&src, 1024 * 1024);

    let host = relay.base_url();
    let proxy_arg = format!("socks5h://{}", socks.addr);
    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &host,
            "--tor-proxy",
            &proxy_arg,
            "--json",
        ],
        &state_dir,
    );
    assert!(
        send_out.status.success(),
        "tor send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );

    let put_reqs: Vec<String> = relay
        .requests()
        .into_iter()
        .filter(|(m, p)| m == "PUT" && p.contains("/chunks?start="))
        .map(|(_, p)| p)
        .collect();
    assert!(put_reqs.len() >= 2, "expected multiple Tor batches");
    assert!(
        put_reqs[0].contains("count=8"),
        "expected Tor batch size capped at 8, got {}",
        put_reqs[0]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_backward_compat_v160_relay() {
    let cfg = RelayConfig {
        pow_difficulty: 4,
        pow_adaptive_threshold: 10_000,
        pow_max_difficulty: 8,
        max_batch_chunks: 64,
        disable_ip_rate_limit: true,
        ..RelayConfig::default()
    };
    let relay = TestRelay::start_with_config(cfg, true).await;
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("legacy.bin");
    let dst = tmp.path().join("legacy_out.bin");

    let expected_sha = write_test_file(&src, 200 * 1024);
    let host = relay.base_url();

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &host,
            "--no-tor",
            "--json",
        ],
        &state_dir,
    );
    assert!(
        send_out.status.success(),
        "legacy send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    let send_json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let share_url = send_json["url"].as_str().unwrap().to_string();

    let recv_out = run_cli(
        &[
            "receive",
            &share_url,
            "-o",
            dst.to_str().unwrap(),
            "--no-tor",
            "--json",
        ],
        &state_dir,
    );
    assert!(recv_out.status.success());
    assert_eq!(sha256_file(&dst), expected_sha);

    // Must never have hit batch endpoints.
    let batch_reqs: Vec<_> = relay
        .requests()
        .into_iter()
        .filter(|(_, p)| p.contains("/chunks?start="))
        .collect();
    assert!(
        batch_reqs.is_empty(),
        "client called batch endpoint on v1.6.0 relay: {batch_reqs:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_forward_compat_v160_client_sim() {
    let relay = TestRelay::start(64, 16 * 1024 * 1024).await;
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("fwd.bin");
    let dst = tmp.path().join("fwd_out.bin");

    let expected_sha = write_test_file(&src, 200 * 1024);
    let host = relay.base_url();

    // Old client uploads single-chunk (--no-batch), new client downloads batched.
    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &host,
            "--no-tor",
            "--no-batch",
            "--json",
        ],
        &state_dir,
    );
    assert!(send_out.status.success());
    let send_json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let share_url = send_json["url"].as_str().unwrap().to_string();

    let recv_out = run_cli(
        &[
            "receive",
            &share_url,
            "-o",
            dst.to_str().unwrap(),
            "--no-tor",
            "--json",
        ],
        &state_dir,
    );
    assert!(recv_out.status.success());
    assert_eq!(sha256_file(&dst), expected_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_batch_flag() {
    let relay = TestRelay::start(64, 16 * 1024 * 1024).await;
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("nobatch.bin");
    let dst = tmp.path().join("nobatch_out.bin");

    let expected_sha = write_test_file(&src, 200 * 1024);
    let host = relay.base_url();

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &host,
            "--no-tor",
            "--no-batch",
            "--json",
        ],
        &state_dir,
    );
    assert!(send_out.status.success());
    let send_json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let share_url = send_json["url"].as_str().unwrap().to_string();

    let recv_out = run_cli(
        &[
            "receive",
            &share_url,
            "-o",
            dst.to_str().unwrap(),
            "--no-tor",
            "--no-batch",
            "--json",
        ],
        &state_dir,
    );
    assert!(recv_out.status.success());
    assert_eq!(sha256_file(&dst), expected_sha);

    let batch_reqs: Vec<_> = relay
        .requests()
        .into_iter()
        .filter(|(_, p)| p.contains("/chunks?start="))
        .collect();
    assert!(batch_reqs.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_size_flag() {
    let relay = TestRelay::start(64, 16 * 1024 * 1024).await;
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("bsize.bin");
    let dst = tmp.path().join("bsize_out.bin");

    // 1 MiB = ~16+ chunks -> with --batch-size 4, first batch has count=4.
    let expected_sha = write_test_file(&src, 1024 * 1024);
    let host = relay.base_url();

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &host,
            "--no-tor",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    assert!(send_out.status.success());
    let send_json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let share_url = send_json["url"].as_str().unwrap().to_string();

    let put_reqs: Vec<String> = relay
        .requests()
        .into_iter()
        .filter(|(m, p)| m == "PUT" && p.contains("/chunks?start="))
        .map(|(_, p)| p)
        .collect();
    assert!(put_reqs.len() >= 4);
    assert!(
        put_reqs[0].contains("count=4"),
        "expected count=4, got {}",
        put_reqs[0]
    );

    let recv_out = run_cli(
        &[
            "receive",
            &share_url,
            "-o",
            dst.to_str().unwrap(),
            "--no-tor",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    assert!(recv_out.status.success());
    assert_eq!(sha256_file(&dst), expected_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_first_attempt_409_not_treated_as_success() {
    let data_dir = TempDir::new().expect("temp data dir");
    let cfg = RelayConfig {
        data_dir: data_dir.path().to_path_buf(),
        pow_difficulty: 4,
        pow_adaptive_threshold: 10_000,
        pow_max_difficulty: 8,
        max_batch_chunks: 4,
        max_drop_bytes: 16 * 1024 * 1024,
        disable_ip_rate_limit: true,
        ..RelayConfig::default()
    };
    cfg.validate().expect("valid config");
    let clock: Arc<dyn nulldrop_relay::Clock> = Arc::new(SystemClock);
    let state = AppState::new(cfg, clock).expect("AppState::new");

    // Middleware that returns a synthetic 409 CHUNK_OUT_OF_ORDER with expected_index = start + count
    // on the very FIRST batch PUT attempt (no prior transport error).
    let injected = Arc::new(AtomicUsize::new(0));
    let inj_c = Arc::clone(&injected);
    let router = build_router(state).layer(middleware::from_fn(move |req: Request, next: Next| {
        let inj = Arc::clone(&inj_c);
        async move {
            let is_first_batch_put = req.method() == axum::http::Method::PUT
                && req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().contains("/chunks?start=0&count=4"))
                    .unwrap_or(false);
            if is_first_batch_put
                && inj
                    .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                // Drain the request body before returning 409 so Hyper does not
                // close the TCP connection while ureq is still writing the ~256 KiB
                // body (on macOS, early close triggers EPIPE/ECONNRESET -> transport
                // retry, bypassing this first-attempt 409 check).
                let _ = axum::body::to_bytes(req.into_body(), 1024 * 1024).await;
                let body = r#"{"data":null,"error":{"code":"CHUNK_OUT_OF_ORDER","message":"chunk index does not match next expected index","expected_index":4},"meta":{}}"#;
                return Response::builder()
                    .status(axum::http::StatusCode::CONFLICT)
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap();
            }
            next.run(req).await
        }
    }));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind relay");
    let addr = listener.local_addr().expect("local_addr");
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = rx.await;
        })
        .await;
    });

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("first409.bin");
    // 512 KiB = ~8 chunks -> first batch is start=0&count=4.
    write_test_file(&src, 512 * 1024);

    let host = format!("http://{addr}");
    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &host,
            "--no-tor",
            "--no-resume",
            "--json",
        ],
        &state_dir,
    );
    let _ = tx.send(());

    assert_eq!(injected.load(Ordering::SeqCst), 1, "expected 409 injection");
    assert!(
        !send_out.status.success(),
        "first-attempt 409 must fail, not silently succeed; stdout={}",
        String::from_utf8_lossy(&send_out.stdout)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_retried_409_treated_as_success() {
    let relay = TestRelay::start(4, 16 * 1024 * 1024).await;
    let proxy = LostAckProxy::start(relay.addr, "PUT /v1/drops/");
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("retried409.bin");
    let dst = tmp.path().join("retried409_out.bin");

    // 512 KiB = ~8 chunks -> 2 batches of 4; --no-resume ensures first_resumed_chunk is false
    // so recovery relies strictly on retried == true after the dropped TCP response.
    let expected_sha = write_test_file(&src, 512 * 1024);
    let host = proxy.base_url();

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &host,
            "--no-tor",
            "--no-resume",
            "--json",
        ],
        &state_dir,
    );
    assert!(
        send_out.status.success(),
        "retried 409 after lost ack must succeed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    assert_eq!(proxy.dropped_count.load(Ordering::SeqCst), 1);
    let send_json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let share_url = send_json["url"].as_str().unwrap().to_string();

    let recv_out = run_cli(
        &[
            "receive",
            &share_url,
            "-o",
            dst.to_str().unwrap(),
            "--no-tor",
            "--no-resume",
            "--json",
        ],
        &state_dir,
    );
    assert!(recv_out.status.success());
    assert_eq!(sha256_file(&dst), expected_sha);
}

/// Fault-injecting TCP proxy (`std::net` only) that forwards the first `allow_count`
/// requests matching `match_substring`, then drops the connection for all subsequent
/// matching requests so retries exhaust cleanly mid-pipeline.
struct FailAfterNProxy {
    addr: SocketAddr,
    matched: Arc<AtomicUsize>,
    bypass: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl FailAfterNProxy {
    fn start(upstream: SocketAddr, match_substring: &'static str, allow_count: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fail-after-n proxy");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("proxy addr");
        let matched = Arc::new(AtomicUsize::new(0));
        let bypass = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let matched_c = Arc::clone(&matched);
        let bypass_c = Arc::clone(&bypass);
        let stop_c = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut client, _)) => {
                        let m = Arc::clone(&matched_c);
                        let bp = Arc::clone(&bypass_c);
                        thread::spawn(move || {
                            let _ = client.set_nonblocking(false);
                            let Ok(mut up) = TcpStream::connect(upstream) else {
                                return;
                            };
                            loop {
                                let Ok((req_hdr, req_len)) = read_http_headers(&mut client) else {
                                    return;
                                };
                                let mut req_body = vec![0u8; req_len];
                                if req_len > 0 && client.read_exact(&mut req_body).is_err() {
                                    return;
                                }
                                let first_line = String::from_utf8_lossy(&req_hdr)
                                    .lines()
                                    .next()
                                    .unwrap_or("")
                                    .to_string();
                                if !bp.load(Ordering::SeqCst)
                                    && first_line.contains(match_substring)
                                {
                                    let prev = m.fetch_add(1, Ordering::SeqCst);
                                    if prev >= allow_count {
                                        let _ = client.shutdown(Shutdown::Both);
                                        return;
                                    }
                                }
                                if up.write_all(&req_hdr).is_err()
                                    || (!req_body.is_empty() && up.write_all(&req_body).is_err())
                                    || up.flush().is_err()
                                {
                                    return;
                                }
                                let Ok((resp_hdr, resp_len)) = read_http_headers(&mut up) else {
                                    return;
                                };
                                let mut resp_body = vec![0u8; resp_len];
                                if resp_len > 0 && up.read_exact(&mut resp_body).is_err() {
                                    return;
                                }
                                if client.write_all(&resp_hdr).is_err()
                                    || (!resp_body.is_empty()
                                        && client.write_all(&resp_body).is_err())
                                    || client.flush().is_err()
                                {
                                    return;
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            matched,
            bypass,
            stop,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn disable_faults(&self) {
        self.bypass.store(true, Ordering::SeqCst);
    }
}

impl Drop for FailAfterNProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pipelined_multi_batch_single_and_bundle_roundtrip() {
    let relay = TestRelay::start(4, 16 * 1024 * 1024).await;
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let host = relay.base_url();

    // 1. Single-file v2 (~1.5 MiB => 24+ chunks => 6+ batches of 4)
    let src = tmp.path().join("pipe_single.bin");
    let dst = tmp.path().join("pipe_single_out.bin");
    let expected_sha = write_test_file(&src, 1_500_000);

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &host,
            "--no-tor",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    assert!(
        send_out.status.success(),
        "pipelined single send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    let send_json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let share_url = send_json["url"].as_str().unwrap().to_string();

    let recv_out = run_cli(
        &[
            "receive",
            &share_url,
            "-o",
            dst.to_str().unwrap(),
            "--no-tor",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    assert!(
        recv_out.status.success(),
        "pipelined single receive failed: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    assert_eq!(sha256_file(&dst), expected_sha);

    // 2. Multi-file bundle (3 files incl. 0-byte, ~1.5 MiB total => 6+ batches of 4)
    let b1 = tmp.path().join("alpha.bin");
    let b2 = tmp.path().join("empty.txt");
    let b3 = tmp.path().join("beta.bin");
    let sha1 = write_test_file(&b1, 700_000);
    let sha2 = write_test_file(&b2, 0);
    let sha3 = write_test_file(&b3, 800_000);
    let out_dir = tmp.path().join("bundle_out");

    let b_send = run_cli(
        &[
            "send",
            b1.to_str().unwrap(),
            b2.to_str().unwrap(),
            b3.to_str().unwrap(),
            "--host",
            &host,
            "--no-tor",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    assert!(
        b_send.status.success(),
        "pipelined bundle send failed: {}",
        String::from_utf8_lossy(&b_send.stderr)
    );
    let b_json: Value = serde_json::from_slice(&b_send.stdout).unwrap();
    let b_url = b_json["url"].as_str().unwrap().to_string();

    let b_recv = run_cli(
        &[
            "receive",
            &b_url,
            "-o",
            out_dir.to_str().unwrap(),
            "--no-tor",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    assert!(
        b_recv.status.success(),
        "pipelined bundle receive failed: {}",
        String::from_utf8_lossy(&b_recv.stderr)
    );
    assert_eq!(sha256_file(&out_dir.join("alpha.bin")), sha1);
    assert_eq!(sha256_file(&out_dir.join("empty.txt")), sha2);
    assert_eq!(sha256_file(&out_dir.join("beta.bin")), sha3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pipelined_mid_transfer_fault_injection_and_resume() {
    let relay = TestRelay::start(4, 16 * 1024 * 1024).await;
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("pipe_resume.bin");
    let dst = tmp.path().join("pipe_resume_out.bin");
    // ~1.5 MiB => 24+ chunks => 6+ batches of 4
    let expected_sha = write_test_file(&src, 1_500_000);

    // Phase 1: Fail upload mid-pipeline after 2 PUT batches
    let put_proxy = FailAfterNProxy::start(relay.addr, "PUT /v1/drops/", 2);
    let put_host = put_proxy.base_url();
    let failed_send = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &put_host,
            "--no-tor",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    assert!(
        !failed_send.status.success(),
        "mid-pipeline faulted upload must fail"
    );
    assert!(put_proxy.matched.load(Ordering::SeqCst) > 2);

    // Resume upload through the same host (now with faults disabled) -> must resume & complete
    put_proxy.disable_faults();
    let resumed_send = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &put_host,
            "--no-tor",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    assert!(
        resumed_send.status.success(),
        "resumed pipelined upload failed: {}",
        String::from_utf8_lossy(&resumed_send.stderr)
    );
    let send_json: Value = serde_json::from_slice(&resumed_send.stdout).unwrap();
    let share_url = send_json["url"].as_str().unwrap().to_string();
    drop(put_proxy);

    // Phase 2: Fail download mid-pipeline after 2 GET batches
    let get_proxy = FailAfterNProxy::start(relay.addr, "GET /v1/drops/", 2);
    let proxy_url = share_url.replace(&put_host, &get_proxy.base_url());
    let failed_recv = run_cli(
        &[
            "receive",
            &proxy_url,
            "-o",
            dst.to_str().unwrap(),
            "--no-tor",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    assert!(
        !failed_recv.status.success(),
        "mid-pipeline faulted download must fail"
    );
    assert!(get_proxy.matched.load(Ordering::SeqCst) > 2);

    // Resume download through the same URL (now with faults disabled) -> must resume without re-claiming
    get_proxy.disable_faults();
    let resumed_recv = run_cli(
        &[
            "receive",
            &proxy_url,
            "-o",
            dst.to_str().unwrap(),
            "--no-tor",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    drop(get_proxy);
    assert!(
        resumed_recv.status.success(),
        "resumed pipelined download failed: {}",
        String::from_utf8_lossy(&resumed_recv.stderr)
    );
    assert_eq!(sha256_file(&dst), expected_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pipelined_no_resume_failure_cleans_part_and_bundle_dir() {
    let relay = TestRelay::start(4, 16 * 1024 * 1024).await;
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let host = relay.base_url();

    let f1 = tmp.path().join("part1.bin");
    let f2 = tmp.path().join("part2.bin");
    write_test_file(&f1, 600_000);
    write_test_file(&f2, 600_000);

    let send_out = run_cli(
        &[
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--host",
            &host,
            "--no-tor",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    assert!(send_out.status.success());
    let share_url = serde_json::from_slice::<Value>(&send_out.stdout).unwrap()["url"]
        .as_str()
        .unwrap()
        .to_string();

    let get_proxy = FailAfterNProxy::start(relay.addr, "GET /v1/drops/", 2);
    let proxy_url = share_url.replace(&host, &get_proxy.base_url());
    let out_dir = tmp.path().join("no_resume_bundle");

    let recv_out = run_cli(
        &[
            "receive",
            &proxy_url,
            "-o",
            out_dir.to_str().unwrap(),
            "--no-tor",
            "--no-resume",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    assert!(!recv_out.status.success());
    assert!(
        !out_dir.exists(),
        "newly created bundle dir and .part files must be removed on --no-resume failure"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pipelined_mid_transfer_tampered_chunk_cleans_part_files() {
    let data_dir = TempDir::new().expect("temp data dir");
    let cfg = RelayConfig {
        data_dir: data_dir.path().to_path_buf(),
        pow_difficulty: 4,
        pow_adaptive_threshold: 10_000,
        pow_max_difficulty: 8,
        max_batch_chunks: 4,
        max_drop_bytes: 16 * 1024 * 1024,
        disable_ip_rate_limit: true,
        ..RelayConfig::default()
    };
    cfg.validate().expect("valid config");
    let state = AppState::new(cfg, Arc::new(SystemClock)).expect("AppState::new");

    // Middleware that flips 1 byte in the 2nd GET batch response (start=4&count=4)
    let router = build_router(state).layer(middleware::from_fn(
        move |req: Request, next: Next| async move {
            let tamper = req.method() == axum::http::Method::GET
                && req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().contains("/chunks?start=4&count=4"))
                    .unwrap_or(false);
            let resp = next.run(req).await;
            if tamper && resp.status().is_success() {
                let (parts, body) = resp.into_parts();
                let mut bytes = axum::body::to_bytes(body, 2 * 1024 * 1024)
                    .await
                    .unwrap()
                    .to_vec();
                if bytes.len() > 20 {
                    bytes[20] ^= 0xFF;
                }
                let mut new_resp = Response::from_parts(parts, Body::from(bytes));
                new_resp.headers_mut().remove("content-length");
                return new_resp;
            }
            resp
        },
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = rx.await;
        })
        .await;
    });

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("tamper_src.bin");
    let dst = tmp.path().join("tamper_dst.bin");
    write_test_file(&src, 1_500_000);
    let host = format!("http://{addr}");

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &host,
            "--no-tor",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    assert!(send_out.status.success());
    let share_url = serde_json::from_slice::<Value>(&send_out.stdout).unwrap()["url"]
        .as_str()
        .unwrap()
        .to_string();

    let recv_out = run_cli(
        &[
            "receive",
            &share_url,
            "-o",
            dst.to_str().unwrap(),
            "--no-tor",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    let _ = tx.send(());

    assert_eq!(
        recv_out.status.code(),
        Some(4),
        "tampered chunk must exit 4"
    );
    assert!(!dst.exists(), "final target file must not exist");
    let part_files: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".part"))
        .collect();
    assert!(
        part_files.is_empty(),
        "all .part files must be unlinked on FormatError, found: {part_files:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pipelined_mid_upload_source_truncation_unlinks_state() {
    let data_dir = TempDir::new().expect("temp data dir");
    let cfg = RelayConfig {
        data_dir: data_dir.path().to_path_buf(),
        pow_difficulty: 4,
        pow_adaptive_threshold: 10_000,
        pow_max_difficulty: 8,
        max_batch_chunks: 4,
        max_drop_bytes: 16 * 1024 * 1024,
        disable_ip_rate_limit: true,
        ..RelayConfig::default()
    };
    cfg.validate().expect("valid config");
    let state = AppState::new(cfg, Arc::new(SystemClock)).expect("AppState::new");

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("truncate_src.bin");
    // ~2 MiB => 32+ chunks => 8+ batches of 4 so producer is still reading when batch 0 hits relay
    write_test_file(&src, 2_000_000);
    let src_to_trunc = src.clone();

    let router = build_router(state).layer(middleware::from_fn(move |req: Request, next: Next| {
        let p = src_to_trunc.clone();
        async move {
            if req.method() == axum::http::Method::PUT
                && req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().contains("/chunks?start=0&count=4"))
                    .unwrap_or(false)
            {
                let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
                f.set_len(1024).unwrap();
            }
            next.run(req).await
        }
    }));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = rx.await;
        })
        .await;
    });

    let host = format!("http://{addr}");
    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &host,
            "--no-tor",
            "--batch-size",
            "4",
            "--json",
        ],
        &state_dir,
    );
    let _ = tx.send(());

    assert!(
        !send_out.status.success(),
        "truncated source file must fail upload"
    );
    let leftover_states: Vec<_> = std::fs::read_dir(&state_dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
        .collect();
    assert!(
        leftover_states.is_empty(),
        "UploadState (DEK) must be unlinked on local source truncation, found: {leftover_states:?}"
    );
}
