//! Integration tests for NullDrop v1.5.0 GB-scale CLI features:
//! - Throttled state writes (every 64 chunks instead of every chunk)
//! - Fail-fast max_drop_bytes check before PoW / chunk upload
//! - --no-resume skips state file creation and SHA-256 pre-hash
//! - 409 CHUNK_OUT_OF_ORDER recovery using expected_index multi-chunk jump
//! - Resumed download inline SHA-256 + X-Drop-Expires-At renewal

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use nulldrop_relay::{build_router, AppState, RelayConfig, SystemClock};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");

struct TestRelay {
    addr: SocketAddr,
    _data_dir: TempDir,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl TestRelay {
    async fn start(mut config: RelayConfig) -> Self {
        let data_dir = TempDir::new().expect("temp data dir");
        config.data_dir = data_dir.path().to_path_buf();
        let clock: Arc<dyn nulldrop_relay::Clock> = Arc::new(SystemClock);
        let state = AppState::new(config, clock).expect("relay AppState::new");
        let router = build_router(state);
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
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn fast_relay_config() -> RelayConfig {
    RelayConfig {
        pow_difficulty: 8,
        pow_adaptive_threshold: 10_000,
        pow_max_difficulty: 8,
        max_batch_chunks: 1,
        ..RelayConfig::default()
    }
}

fn write_deterministic_file(path: &Path, size: usize) -> String {
    let mut f = File::create(path).expect("create test file");
    let mut hasher = Sha256::new();
    let mut remaining = size;
    let mut counter: u64 = 0;
    let mut buf = vec![0u8; 65_536];
    while remaining > 0 {
        let n = remaining.min(buf.len());
        for (i, b) in buf[..n].iter_mut().enumerate() {
            let v = counter.wrapping_mul(37).wrapping_add(i as u64);
            *b = (v ^ (v >> 8) ^ (v >> 16)) as u8;
        }
        counter = counter.wrapping_add(1);
        f.write_all(&buf[..n]).expect("write test file");
        hasher.update(&buf[..n]);
        remaining -= n;
    }
    hex::encode(hasher.finalize())
}

fn sha256_file(path: &Path) -> String {
    let mut f = File::open(path).expect("open file for sha256");
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = f.read(&mut buf).expect("read file");
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    hex::encode(hasher.finalize())
}

fn read_single_state_json(state_dir: &Path) -> Option<serde_json::Value> {
    let entries = fs::read_dir(state_dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            let raw = fs::read_to_string(&path).ok()?;
            return serde_json::from_str(&raw).ok();
        }
    }
    None
}

/// Minimal HTTP/1.1 forwarding proxy with a per-request inspection hook.
struct InspectProxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl InspectProxy {
    fn start<F>(upstream: SocketAddr, on_request_line: F) -> Self
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let addr = listener.local_addr().expect("proxy addr");
        listener
            .set_nonblocking(true)
            .expect("set_nonblocking proxy");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let hook = Arc::new(on_request_line);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let hook_c = Arc::clone(&hook);
                        thread::spawn(move || {
                            let _ = handle_conn(client, upstream, hook_c.as_ref());
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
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

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for InspectProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_conn<F>(
    mut client: TcpStream,
    upstream_addr: SocketAddr,
    on_request_line: &F,
) -> std::io::Result<()>
where
    F: Fn(&str) -> bool,
{
    let _ = client.set_nonblocking(false);
    let mut reader = BufReader::new(client.try_clone()?);
    loop {
        let mut req_line = String::new();
        let n = reader.read_line(&mut req_line)?;
        if n == 0 {
            return Ok(());
        }
        let mut headers = Vec::new();
        let mut content_length: usize = 0;
        loop {
            let mut line = String::new();
            let hn = reader.read_line(&mut line)?;
            if hn == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse().unwrap_or(0);
                }
            }
            headers.push(line);
        }
        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut body)?;
        }

        // Hook returns false to drop the connection (fault injection).
        if !on_request_line(req_line.trim()) {
            return Ok(());
        }

        let mut upstream = TcpStream::connect(upstream_addr)?;
        upstream.write_all(req_line.as_bytes())?;
        for h in &headers {
            if !h.to_ascii_lowercase().starts_with("connection:") {
                upstream.write_all(h.as_bytes())?;
            }
        }
        upstream.write_all(b"Connection: close\r\n\r\n")?;
        if !body.is_empty() {
            upstream.write_all(&body)?;
        }
        upstream.flush()?;

        let mut resp_bytes = Vec::new();
        upstream.read_to_end(&mut resp_bytes)?;
        client.write_all(&resp_bytes)?;
        client.flush()?;
        return Ok(());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn state_write_throttled() {
    let relay = TestRelay::start(fast_relay_config()).await;
    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let state_path_for_hook = state_dir.path().to_path_buf();

    // 13 MiB -> ~208 chunks (well above 64-chunk state write interval).
    let file_path = work.path().join("big-200chunks.bin");
    let _expected_sha = write_deterministic_file(&file_path, 13 * 1024 * 1024);

    let observed_at_100 = Arc::new(AtomicUsize::new(usize::MAX));
    let observed_at_150 = Arc::new(AtomicUsize::new(usize::MAX));
    let obs100 = Arc::clone(&observed_at_100);
    let obs150 = Arc::clone(&observed_at_150);

    let proxy = InspectProxy::start(relay.addr, move |req_line| {
        if req_line.contains("/chunks/100 ") {
            if let Some(v) = read_single_state_json(&state_path_for_hook) {
                if let Some(idx) = v.get("next_chunk_index").and_then(|x| x.as_u64()) {
                    obs100.store(idx as usize, Ordering::SeqCst);
                }
            }
        } else if req_line.contains("/chunks/150 ") {
            if let Some(v) = read_single_state_json(&state_path_for_hook) {
                if let Some(idx) = v.get("next_chunk_index").and_then(|x| x.as_u64()) {
                    obs150.store(idx as usize, Ordering::SeqCst);
                }
            }
        }
        true
    });

    let proxy_url = proxy.base_url();
    let state_env = state_dir.path().to_path_buf();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(CLI_BIN)
            .args(["send", "--host", &proxy_url, "--no-qr", "--json"])
            .arg(&file_path)
            .env("NULLDROP_STATE_DIR", &state_env)
            .output()
            .expect("run nulldrop send")
    })
    .await
    .expect("join");

    assert!(
        out.status.success(),
        "send failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // With 64-chunk throttling, when chunk 100 is about to be sent, the persisted
    // state file should be at 64 (not 100), and at chunk 150 it should be at 128 (not 150).
    let at_100 = observed_at_100.load(Ordering::SeqCst);
    let at_150 = observed_at_150.load(Ordering::SeqCst);
    assert_eq!(
        at_100, 64,
        "expected throttled state next_chunk_index=64 at chunk 100"
    );
    assert_eq!(
        at_150, 128,
        "expected throttled state next_chunk_index=128 at chunk 150"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_fast_max_drop_bytes() {
    let mut cfg = fast_relay_config();
    cfg.max_drop_bytes = 1_048_576; // 1 MiB
    let relay = TestRelay::start(cfg).await;

    let chunk_puts = Arc::new(AtomicUsize::new(0));
    let drop_posts = Arc::new(AtomicUsize::new(0));
    let cp = Arc::clone(&chunk_puts);
    let dp = Arc::clone(&drop_posts);

    let proxy = InspectProxy::start(relay.addr, move |req_line| {
        if req_line.starts_with("PUT ") && req_line.contains("/chunks/") {
            cp.fetch_add(1, Ordering::SeqCst);
        }
        if req_line.starts_with("POST /v1/drops ") {
            dp.fetch_add(1, Ordering::SeqCst);
        }
        true
    });

    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let file_path = work.path().join("too-big-2mb.bin");
    let _ = write_deterministic_file(&file_path, 2 * 1024 * 1024);

    let proxy_url = proxy.base_url();
    let state_env = state_dir.path().to_path_buf();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(CLI_BIN)
            .args(["send", "--host", &proxy_url, "--no-qr"])
            .arg(&file_path)
            .env("NULLDROP_STATE_DIR", &state_env)
            .output()
            .expect("run nulldrop send")
    })
    .await
    .expect("join");

    assert_eq!(out.status.code(), Some(6), "expected EXIT_LIMIT (6)");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("DROP_TOO_LARGE") && stderr.contains("NULLDROP_MAX_DROP_BYTES"),
        "unexpected stderr: {stderr}"
    );
    assert_eq!(
        chunk_puts.load(Ordering::SeqCst),
        0,
        "expected zero chunk PUTs"
    );
    assert_eq!(
        drop_posts.load(Ordering::SeqCst),
        0,
        "expected zero POST /v1/drops"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn skip_sha256_when_no_resume() {
    let relay = TestRelay::start(fast_relay_config()).await;
    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let file_path = work.path().join("no-resume.bin");
    let expected_sha = write_deterministic_file(&file_path, 200_000);

    let base_url = relay.base_url();
    let state_env = state_dir.path().to_path_buf();
    let send_out = tokio::task::spawn_blocking(move || {
        Command::new(CLI_BIN)
            .args([
                "send",
                "--host",
                &base_url,
                "--no-qr",
                "--no-resume",
                "--json",
            ])
            .arg(&file_path)
            .env("NULLDROP_STATE_DIR", &state_env)
            .output()
            .expect("run send")
    })
    .await
    .expect("join");

    assert!(
        send_out.status.success(),
        "send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    assert!(
        read_single_state_json(state_dir.path()).is_none(),
        "--no-resume must not create state files"
    );

    let send_json: serde_json::Value =
        serde_json::from_slice(&send_out.stdout).expect("parse send json");
    let share_url = send_json["url"].as_str().expect("url").to_string();

    let out_path = work.path().join("received.bin");
    let out_path_c = out_path.clone();
    let recv_out = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(CLI_BIN)
            .args(["receive", "--no-resume", "--json", "-o"])
            .arg(&out_path_c)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn receive");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(format!("{share_url}\n").as_bytes())
            .expect("write url");
        child.wait_with_output().expect("wait receive")
    })
    .await
    .expect("join");

    assert!(
        recv_out.status.success(),
        "receive failed: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    let recv_json: serde_json::Value =
        serde_json::from_slice(&recv_out.stdout).expect("parse recv json");
    assert_eq!(recv_json["sha256"].as_str(), Some(expected_sha.as_str()));
    assert_eq!(sha256_file(&out_path), expected_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conflict_409_expected_index_resume() {
    let work = TempDir::new().expect("work dir");
    let file_path = work.path().join("multi-jump.bin");
    // ~10 chunks
    let expected_sha = write_deterministic_file(&file_path, 600_000);

    let relay2 = TestRelay::start(fast_relay_config()).await;
    let state_dir2 = TempDir::new().expect("state dir 2");
    let drop_chunk5 = Arc::new(AtomicBool::new(true));
    let dc5 = Arc::clone(&drop_chunk5);
    let proxy2 = InspectProxy::start(relay2.addr, move |req_line| {
        if dc5.load(Ordering::SeqCst) && req_line.contains("/chunks/5") {
            return false;
        }
        true
    });

    let p2_url = proxy2.base_url();
    let s2_env = state_dir2.path().to_path_buf();
    let fp2 = file_path.clone();
    let fail_out = tokio::task::spawn_blocking(move || {
        Command::new(CLI_BIN)
            .args(["send", "--host", &p2_url, "--no-qr"])
            .arg(&fp2)
            .env("NULLDROP_STATE_DIR", &s2_env)
            .output()
            .expect("run interrupted send 2")
    })
    .await
    .expect("join");
    assert!(!fail_out.status.success());

    // Force persisted next_chunk_index back to 0 so resume must jump 0 -> 5 via 409 expected_index!
    let sf2 = fs::read_dir(state_dir2.path())
        .expect("read state dir 2")
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .expect("state file 2");
    let mut st2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&sf2).expect("read state 2"))
            .expect("parse state 2");
    st2["next_chunk_index"] = serde_json::json!(0);
    fs::write(&sf2, serde_json::to_string_pretty(&st2).unwrap()).expect("write state 2");

    drop_chunk5.store(false, Ordering::SeqCst);

    let p2_url_b = proxy2.base_url();
    let s2_env_b = state_dir2.path().to_path_buf();
    let fp3 = file_path.clone();
    let resume_out = tokio::task::spawn_blocking(move || {
        Command::new(CLI_BIN)
            .args(["send", "--host", &p2_url_b, "--no-qr", "--json"])
            .arg(&fp3)
            .env("NULLDROP_STATE_DIR", &s2_env_b)
            .output()
            .expect("run resumed send")
    })
    .await
    .expect("join");

    assert!(
        resume_out.status.success(),
        "resumed send failed: {}",
        String::from_utf8_lossy(&resume_out.stderr)
    );
    let send_json: serde_json::Value =
        serde_json::from_slice(&resume_out.stdout).expect("parse send json");
    let share_url = send_json["url"].as_str().expect("url").to_string();

    // Receive and verify SHA-256 matches original file
    let out_path = work.path().join("jumped-received.bin");
    let out_path_c = out_path.clone();
    let recv_out = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(CLI_BIN)
            .args(["receive", "--no-resume", "--json", "-o"])
            .arg(&out_path_c)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn receive");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(format!("{share_url}\n").as_bytes())
            .expect("write url");
        child.wait_with_output().expect("wait receive")
    })
    .await
    .expect("join");

    assert!(
        recv_out.status.success(),
        "receive failed: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    assert_eq!(sha256_file(&out_path), expected_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn progress_offset_on_resume() {
    let relay = TestRelay::start(fast_relay_config()).await;
    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let file_path = work.path().join("resume-dl.bin");
    let expected_sha = write_deterministic_file(&file_path, 600_000);

    let drop_chunk4 = Arc::new(AtomicBool::new(false));
    let dc4 = Arc::clone(&drop_chunk4);
    let proxy = InspectProxy::start(relay.addr, move |req_line| {
        if dc4.load(Ordering::SeqCst)
            && req_line.starts_with("GET ")
            && req_line.contains("/chunks/4")
        {
            return false;
        }
        true
    });

    let p_url = proxy.base_url();
    let fp = file_path.clone();
    let send_out = tokio::task::spawn_blocking(move || {
        Command::new(CLI_BIN)
            .args(["send", "--host", &p_url, "--no-qr", "--no-resume", "--json"])
            .arg(&fp)
            .output()
            .expect("send")
    })
    .await
    .expect("join");
    assert!(send_out.status.success());
    let send_json: serde_json::Value =
        serde_json::from_slice(&send_out.stdout).expect("parse send json");
    let share_url = send_json["url"].as_str().expect("url").to_string();

    // Fail download on chunk 4
    drop_chunk4.store(true, Ordering::SeqCst);
    let out_path = work.path().join("resumed-out.bin");
    let out_path_c = out_path.clone();
    let share1 = share_url.clone();
    let s_env1 = state_dir.path().to_path_buf();
    let fail_recv = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(CLI_BIN)
            .args(["receive", "-o"])
            .arg(&out_path_c)
            .env("NULLDROP_STATE_DIR", &s_env1)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fail receive");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(format!("{share1}\n").as_bytes())
            .expect("write url");
        child.wait_with_output().expect("wait")
    })
    .await
    .expect("join");
    assert!(
        !fail_recv.status.success(),
        "receive should fail on chunk 4"
    );

    // Download state file must have been flushed on recoverable network error at chunk 4
    let st = read_single_state_json(state_dir.path()).expect("download state exists");
    assert_eq!(st["next_chunk_index"].as_u64(), Some(4));

    // Resume download and verify inline SHA-256 across resume matches original
    drop_chunk4.store(false, Ordering::SeqCst);
    let out_path_c2 = out_path.clone();
    let s_env2 = state_dir.path().to_path_buf();
    let ok_recv = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(CLI_BIN)
            .args(["receive", "--json", "-o"])
            .arg(&out_path_c2)
            .env("NULLDROP_STATE_DIR", &s_env2)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ok receive");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(format!("{share_url}\n").as_bytes())
            .expect("write url");
        child.wait_with_output().expect("wait")
    })
    .await
    .expect("join");

    assert!(
        ok_recv.status.success(),
        "resumed receive failed: {}",
        String::from_utf8_lossy(&ok_recv.stderr)
    );
    let recv_json: serde_json::Value =
        serde_json::from_slice(&ok_recv.stdout).expect("parse recv json");
    assert_eq!(recv_json["sha256"].as_str(), Some(expected_sha.as_str()));
    assert_eq!(sha256_file(&out_path), expected_sha);
}
