//! End-to-end integration tests for the `nulldrop` CLI binary.
//!
//! Spawns the real `nulldrop` binary (`CARGO_BIN_EXE_nulldrop`) against an
//! in-process `nulldrop-relay` backed by a real SQLite temp DB. Uses a
//! `std::net`-only fault-injecting TCP proxy for deterministic interrupt/resume
//! and crash-window testing with zero sleeps and zero production test hooks.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use nulldrop_relay::{build_router, AppState, Clock, FakeClock, RelayConfig, SystemClock};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");

struct TestRelay {
    addr: SocketAddr,
    _data_dir: TempDir,
    state: AppState,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl TestRelay {
    async fn start(mut config: RelayConfig) -> Self {
        let data_dir = TempDir::new().expect("temp data dir");
        config.data_dir = data_dir.path().to_path_buf();
        let clock: Arc<dyn nulldrop_relay::Clock> = Arc::new(SystemClock);
        Self::start_with_clock(config, data_dir, clock).await
    }

    async fn start_with_clock(
        mut config: RelayConfig,
        data_dir: TempDir,
        clock: Arc<dyn nulldrop_relay::Clock>,
    ) -> Self {
        config.data_dir = data_dir.path().to_path_buf();
        let state = AppState::new(config, clock).expect("relay AppState::new");
        let router = build_router(state.clone());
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
            state,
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

fn write_deterministic_file(path: &Path, size: usize) -> String {
    let mut f = File::create(path).expect("create test file");
    let mut hasher = Sha256::new();
    let mut remaining = size;
    let mut counter: u64 = 0;
    let mut buf = vec![0u8; 65_536];
    while remaining > 0 {
        let n = remaining.min(buf.len());
        for (i, b) in buf[..n].iter_mut().enumerate() {
            let v = counter.wrapping_mul(31).wrapping_add(i as u64);
            *b = (v ^ (v >> 8) ^ (v >> 16)) as u8;
        }
        counter = counter.wrapping_add(1);
        f.write_all(&buf[..n]).expect("write test file");
        hasher.update(&buf[..n]);
        remaining -= n;
    }
    f.flush().expect("flush test file");
    hex::encode(hasher.finalize())
}

fn run_cli(args: &[&str], state_dir: &Path) -> Output {
    Command::new(CLI_BIN)
        .args(args)
        .env("NULLDROP_STATE_DIR", state_dir)
        .env_remove("NULLDROP_HOST")
        .output()
        .expect("spawn nulldrop")
}

fn list_state_files(state_dir: &Path) -> Vec<PathBuf> {
    if !state_dir.exists() {
        return Vec::new();
    }
    fs::read_dir(state_dir)
        .expect("read state_dir")
        .filter_map(|e| e.ok().map(|de| de.path()))
        .collect()
}

// ---------------------------------------------------------------------------
// std::net-only fault-injecting TCP proxy
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum ProxyFault {
    /// Drop the connection (without forwarding) once `seen >= after_chunks` for
    /// requests matching `method` and containing `/chunks/`.
    DropAfterNChunks {
        method: &'static str,
        after_chunks: usize,
    },
    /// Forward the first request matching `method` + `/chunks/{target_chunk}` to
    /// the upstream relay, wait for its response, then drop the client socket
    /// without returning the response. Subsequent matching requests are dropped
    /// immediately without forwarding so the first CLI run exits cleanly with a
    /// network error while the relay already committed `target_chunk`.
    DropResponseAfterForward {
        method: &'static str,
        target_chunk: u32,
    },
    /// When the request matching `method` + `/chunks/{target_chunk}` arrives,
    /// forward it to the relay, notify `reached` (so the test can send SIGINT),
    /// and wait for `proceed` before returning the relay's 200 response.
    SignalOnChunk {
        method: &'static str,
        target_chunk: u32,
        reached: Arc<(Mutex<bool>, Condvar)>,
        proceed: Arc<(Mutex<bool>, Condvar)>,
    },
}

struct FaultProxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    fault_enabled: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl FaultProxy {
    fn start(upstream: SocketAddr, fault: ProxyFault) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let addr = listener.local_addr().expect("proxy local_addr");
        listener
            .set_nonblocking(true)
            .expect("proxy set_nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let fault_enabled = Arc::new(AtomicBool::new(true));
        let fault_enabled_bg = Arc::clone(&fault_enabled);
        let chunk_counter = Arc::new(AtomicUsize::new(0));
        let forwarded_once = Arc::new(AtomicBool::new(false));

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let _ = client.set_nonblocking(false);
                        let fault_c = fault.clone();
                        let enabled_c = Arc::clone(&fault_enabled_bg);
                        let counter_c = Arc::clone(&chunk_counter);
                        let fwd_c = Arc::clone(&forwarded_once);
                        thread::spawn(move || {
                            let _ = handle_proxy_conn(
                                client, upstream, fault_c, enabled_c, counter_c, fwd_c,
                            );
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::yield_now();
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            fault_enabled,
            handle: Some(handle),
        }
    }

    fn disable_fault(&self) {
        self.fault_enabled.store(false, Ordering::SeqCst);
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for FaultProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct RawHttpMessage {
    head: Vec<u8>,
    first_line: String,
    body: Vec<u8>,
}

fn read_http_message(reader: &mut BufReader<TcpStream>) -> io::Result<Option<RawHttpMessage>> {
    let mut head = Vec::new();
    let mut first_line = String::new();
    let n = reader.read_line(&mut first_line)?;
    if n == 0 {
        return Ok(None);
    }
    head.extend_from_slice(first_line.as_bytes());

    let mut content_len: usize = 0;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "eof in headers",
            ));
        }
        head.extend_from_slice(line.as_bytes());
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    Ok(Some(RawHttpMessage {
        head,
        first_line,
        body,
    }))
}

fn parse_chunk_index(path: &str) -> Option<u32> {
    let (_, rest) = path.split_once("/chunks/")?;
    let idx_part = rest.split('?').next().unwrap_or(rest);
    idx_part.parse::<u32>().ok()
}

fn handle_proxy_conn(
    client: TcpStream,
    upstream_addr: SocketAddr,
    fault: ProxyFault,
    fault_enabled: Arc<AtomicBool>,
    chunk_counter: Arc<AtomicUsize>,
    forwarded_once: Arc<AtomicBool>,
) -> io::Result<()> {
    let mut client_writer = client.try_clone()?;
    let mut client_reader = BufReader::new(client);

    loop {
        let Some(req) = read_http_message(&mut client_reader)? else {
            break;
        };
        let mut parts = req.first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");

        if fault_enabled.load(Ordering::SeqCst) {
            match &fault {
                ProxyFault::DropAfterNChunks {
                    method: target_m,
                    after_chunks,
                } => {
                    if method == *target_m && path.contains("/chunks/") {
                        let prev = chunk_counter.fetch_add(1, Ordering::SeqCst);
                        if prev >= *after_chunks {
                            // Drop connection immediately without forwarding.
                            return Ok(());
                        }
                    }
                }
                ProxyFault::DropResponseAfterForward {
                    method: target_m,
                    target_chunk,
                } => {
                    if method == *target_m && parse_chunk_index(path) == Some(*target_chunk) {
                        if forwarded_once.swap(true, Ordering::SeqCst) {
                            // Already forwarded once; drop retries without forwarding.
                            return Ok(());
                        }
                        // Forward to upstream, consume full response, then drop client.
                        let mut up = TcpStream::connect(upstream_addr)?;
                        up.write_all(&req.head)?;
                        up.write_all(&req.body)?;
                        up.flush()?;
                        let mut up_reader = BufReader::new(up);
                        let _ = read_http_message(&mut up_reader)?;
                        return Ok(());
                    }
                }
                ProxyFault::SignalOnChunk {
                    method: target_m,
                    target_chunk,
                    reached,
                    proceed,
                } => {
                    if method == *target_m && parse_chunk_index(path) == Some(*target_chunk) {
                        let mut up = TcpStream::connect(upstream_addr)?;
                        up.write_all(&req.head)?;
                        up.write_all(&req.body)?;
                        up.flush()?;
                        let mut up_reader = BufReader::new(up);
                        let resp = read_http_message(&mut up_reader)?;

                        {
                            let (lock, cv) = &**reached;
                            let mut guard = lock.lock().expect("reached lock");
                            *guard = true;
                            cv.notify_all();
                        }
                        {
                            let (lock, cv) = &**proceed;
                            let mut guard = lock.lock().expect("proceed lock");
                            while !*guard {
                                guard = cv.wait(guard).expect("proceed wait");
                            }
                        }

                        if let Some(resp) = resp {
                            client_writer.write_all(&resp.head)?;
                            client_writer.write_all(&resp.body)?;
                            client_writer.flush()?;
                        }
                        continue;
                    }
                }
            }
        }

        // Normal forward to upstream.
        let mut up = TcpStream::connect(upstream_addr)?;
        up.write_all(&req.head)?;
        up.write_all(&req.body)?;
        up.flush()?;
        let mut up_reader = BufReader::new(up);
        let Some(resp) = read_http_message(&mut up_reader)? else {
            break;
        };
        client_writer.write_all(&resp.head)?;
        client_writer.write_all(&resp.body)?;
        client_writer.flush()?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Integration tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roundtrip_100mb_default_limit_sha256_matches() {
    let cfg = fast_relay_config();
    // Explicitly assert we use the default 100 MiB (104,857,600 bytes) relay limit.
    assert_eq!(cfg.max_drop_bytes, 104_857_600);
    let relay = TestRelay::start(cfg).await;

    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("payload-100mb.bin");
    let output = work.path().join("received-100mb.bin");

    let expected_sha = write_deterministic_file(&input, 100_000_000);

    let send_out = run_cli(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &relay.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
    );
    assert!(
        send_out.status.success(),
        "send failed: status={:?}, stderr={}",
        send_out.status,
        String::from_utf8_lossy(&send_out.stderr)
    );
    let share_url = String::from_utf8(send_out.stdout)
        .expect("utf8 stdout")
        .trim()
        .to_string();
    assert!(share_url.contains("/d/") && share_url.contains('#'));
    assert!(
        list_state_files(state_dir.path()).is_empty(),
        "upload state must be deleted on completion"
    );

    let recv_out = run_cli(
        &["receive", &share_url, "-o", output.to_str().expect("utf8")],
        state_dir.path(),
    );
    assert!(
        recv_out.status.success(),
        "receive failed: status={:?}, stderr={}",
        recv_out.status,
        String::from_utf8_lossy(&recv_out.stderr)
    );
    assert!(
        list_state_files(state_dir.path()).is_empty(),
        "download state must be deleted on completion"
    );

    let actual_sha = sha256_file(&output);
    assert_eq!(actual_sha, expected_sha, "100 MB SHA-256 mismatch");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deterministic_50_percent_upload_interrupt_and_resume() {
    let relay = TestRelay::start(fast_relay_config()).await;
    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("upload-resume.bin");
    let output = work.path().join("upload-resume-out.bin");

    // 10 chunks (~640 KiB) -> interrupt after 5 chunks (50%).
    let expected_sha = write_deterministic_file(&input, 65_536 * 10);
    let proxy = FaultProxy::start(
        relay.addr,
        ProxyFault::DropAfterNChunks {
            method: "PUT",
            after_chunks: 5,
        },
    );

    // Run 1 through fault-injecting proxy: fails at 50%.
    let fail_out = run_cli(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &proxy.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
    );
    assert_eq!(
        fail_out.status.code(),
        Some(3),
        "expected network error exit 3, got {:?}, stderr={}",
        fail_out.status,
        String::from_utf8_lossy(&fail_out.stderr)
    );

    // Upload resume state must exist on disk with next_chunk_index == 5.
    let states = list_state_files(state_dir.path());
    assert_eq!(states.len(), 1, "expected 1 upload state file: {states:?}");
    let state_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&states[0]).expect("read state"))
            .expect("parse state");
    assert_eq!(state_json["next_chunk_index"], 5);

    // Disable fault and re-run `nulldrop send` against the same host -> resumes.
    proxy.disable_fault();
    let resume_out = run_cli(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &proxy.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
    );
    assert!(
        resume_out.status.success(),
        "resumed send failed: status={:?}, stderr={}",
        resume_out.status,
        String::from_utf8_lossy(&resume_out.stderr)
    );
    assert!(
        list_state_files(state_dir.path()).is_empty(),
        "upload state must be deleted on completion"
    );

    let share_url = String::from_utf8(resume_out.stdout)
        .expect("utf8 stdout")
        .trim()
        .to_string();

    let recv_out = run_cli(
        &["receive", &share_url, "-o", output.to_str().expect("utf8")],
        state_dir.path(),
    );
    assert!(
        recv_out.status.success(),
        "receive failed: status={:?}, stderr={}",
        recv_out.status,
        String::from_utf8_lossy(&recv_out.stderr)
    );
    assert_eq!(sha256_file(&output), expected_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deterministic_50_percent_download_interrupt_and_resume_no_dek_in_state() {
    let relay = TestRelay::start(fast_relay_config()).await;
    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("dl-resume.bin");
    let output = work.path().join("dl-resume-out.bin");

    // 10 chunks (~640 KiB) -> interrupt download after 5 chunks (50%).
    let expected_sha = write_deterministic_file(&input, 65_536 * 10);

    let send_out = run_cli(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &relay.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
    );
    assert!(send_out.status.success());
    let share_url = String::from_utf8(send_out.stdout)
        .expect("utf8 stdout")
        .trim()
        .to_string();
    let fragment = share_url.split_once('#').expect("fragment").1.to_string();

    let proxy = FaultProxy::start(
        relay.addr,
        ProxyFault::DropAfterNChunks {
            method: "GET",
            after_chunks: 5,
        },
    );

    // Run 1 through proxy: claims drop and downloads 5 chunks, then drops.
    let fail_out = run_cli(
        &[
            "receive",
            &share_url,
            "--host",
            &proxy.base_url(),
            "-o",
            output.to_str().expect("utf8"),
        ],
        state_dir.path(),
    );
    assert_eq!(
        fail_out.status.code(),
        Some(3),
        "expected network error exit 3, got {:?}, stderr={}",
        fail_out.status,
        String::from_utf8_lossy(&fail_out.stderr)
    );

    // Download resume state must exist and MUST NEVER contain the DEK.
    let states = list_state_files(state_dir.path());
    assert_eq!(
        states.len(),
        1,
        "expected 1 download state file: {states:?}"
    );
    let raw_state = fs::read_to_string(&states[0]).expect("read download state");
    assert!(
        !raw_state.contains(&fragment),
        "download state leaked DEK fragment!"
    );
    assert!(
        !raw_state.to_lowercase().contains("\"dek\""),
        "download state must not have a dek field!"
    );
    let state_json: serde_json::Value = serde_json::from_str(&raw_state).expect("parse state");
    assert_eq!(state_json["next_chunk_index"], 5);
    assert!(!output.exists(), "final output must not exist yet");

    // Disable fault and resume: skips POST /claim (which would return 410) and finishes.
    proxy.disable_fault();
    let resume_out = run_cli(
        &[
            "receive",
            &share_url,
            "--host",
            &proxy.base_url(),
            "-o",
            output.to_str().expect("utf8"),
        ],
        state_dir.path(),
    );
    assert!(
        resume_out.status.success(),
        "resumed receive failed: status={:?}, stderr={}",
        resume_out.status,
        String::from_utf8_lossy(&resume_out.stderr)
    );
    assert!(
        list_state_files(state_dir.path()).is_empty(),
        "download state must be deleted on completion"
    );
    assert_eq!(sha256_file(&output), expected_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crash_window_upload_resume_409_chunk_out_of_order() {
    let relay = TestRelay::start(fast_relay_config()).await;
    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("crash-window-nonfinal.bin");
    let output = work.path().join("crash-window-nonfinal-out.bin");

    // 6 chunks -> relay accepts chunk 2, proxy drops ack before CLI writes state.
    let expected_sha = write_deterministic_file(&input, 65_536 * 6);
    let proxy = FaultProxy::start(
        relay.addr,
        ProxyFault::DropResponseAfterForward {
            method: "PUT",
            target_chunk: 2,
        },
    );

    let fail_out = run_cli(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &proxy.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
    );
    assert_eq!(fail_out.status.code(), Some(3));

    // State still records next_chunk_index == 2, while relay expects chunk 3.
    let states = list_state_files(state_dir.path());
    assert_eq!(states.len(), 1);
    let state_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&states[0]).expect("read state"))
            .expect("parse state");
    assert_eq!(state_json["next_chunk_index"], 2);

    // Resume: CLI sends chunk 2 -> 409 CHUNK_OUT_OF_ORDER -> retries chunk 3 once -> succeeds.
    proxy.disable_fault();
    let resume_out = run_cli(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &proxy.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
    );
    assert!(
        resume_out.status.success(),
        "crash-window resume failed: status={:?}, stderr={}",
        resume_out.status,
        String::from_utf8_lossy(&resume_out.stderr)
    );
    assert!(list_state_files(state_dir.path()).is_empty());

    let share_url = String::from_utf8(resume_out.stdout)
        .expect("utf8 stdout")
        .trim()
        .to_string();
    let recv_out = run_cli(
        &["receive", &share_url, "-o", output.to_str().expect("utf8")],
        state_dir.path(),
    );
    assert!(recv_out.status.success());
    assert_eq!(sha256_file(&output), expected_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crash_window_upload_resume_409_final_chunk_drop_finalized() {
    let relay = TestRelay::start(fast_relay_config()).await;
    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("crash-window-final.bin");
    let output = work.path().join("crash-window-final-out.bin");

    // 100 KiB -> 2 chunks (indices 0 and 1, final chunk is 1).
    let expected_sha = write_deterministic_file(&input, 100_000);
    let proxy = FaultProxy::start(
        relay.addr,
        ProxyFault::DropResponseAfterForward {
            method: "PUT",
            target_chunk: 1,
        },
    );

    let fail_out = run_cli(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &proxy.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
    );
    assert_eq!(fail_out.status.code(), Some(3));

    // State still records next_chunk_index == 1 (final chunk), while relay is already ready.
    let states = list_state_files(state_dir.path());
    assert_eq!(states.len(), 1);
    let state_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&states[0]).expect("read state"))
            .expect("parse state");
    assert_eq!(state_json["next_chunk_index"], 1);
    assert_eq!(state_json["total_chunks"], 2);

    // Resume: CLI sends final chunk 1 -> 409 DROP_FINALIZED -> treated as complete,
    // prints share URL from state, deletes state, exits 0.
    proxy.disable_fault();
    let resume_out = run_cli(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &proxy.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
    );
    assert!(
        resume_out.status.success(),
        "final-chunk crash-window resume failed: status={:?}, stderr={}",
        resume_out.status,
        String::from_utf8_lossy(&resume_out.stderr)
    );
    assert!(list_state_files(state_dir.path()).is_empty());

    let share_url = String::from_utf8(resume_out.stdout)
        .expect("utf8 stdout")
        .trim()
        .to_string();
    let recv_out = run_cli(
        &["receive", &share_url, "-o", output.to_str().expect("utf8")],
        state_dir.path(),
    );
    assert!(recv_out.status.success());
    assert_eq!(sha256_file(&output), expected_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_state_lifecycle_cancel_expiry_and_format_error() {
    let data_dir = TempDir::new().expect("data dir");
    let fake_clock = Arc::new(FakeClock::new(1_700_000_000));
    let mut cfg = fast_relay_config();
    cfg.grace_secs = 60;
    let relay = TestRelay::start_with_clock(
        cfg,
        data_dir,
        Arc::clone(&fake_clock) as Arc<dyn nulldrop_relay::Clock>,
    )
    .await;

    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("lifecycle.bin");
    write_deterministic_file(&input, 65_536 * 4);

    // 1. Interrupted upload -> cancel deletes both remote drop and local state.
    let proxy = FaultProxy::start(
        relay.addr,
        ProxyFault::DropAfterNChunks {
            method: "PUT",
            after_chunks: 2,
        },
    );
    let fail_send = run_cli(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &proxy.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
    );
    assert_eq!(fail_send.status.code(), Some(3));
    let states = list_state_files(state_dir.path());
    assert_eq!(states.len(), 1);
    let st: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&states[0]).expect("read state")).unwrap();
    let drop_id = st["drop_id"].as_str().expect("drop_id").to_string();

    proxy.disable_fault();
    let cancel_out = run_cli(
        &["cancel", &drop_id, "--host", &proxy.base_url()],
        state_dir.path(),
    );
    assert!(
        cancel_out.status.success(),
        "cancel failed: {:?}",
        String::from_utf8_lossy(&cancel_out.stderr)
    );
    assert!(
        list_state_files(state_dir.path()).is_empty(),
        "cancel must remove matching upload state"
    );

    // 2. FormatError (wrong DEK) unlinks .part immediately and exits 4 with non-oracle message.
    let send_ok = run_cli(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &relay.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
    );
    assert!(send_ok.status.success());
    let share_url = String::from_utf8(send_ok.stdout)
        .unwrap()
        .trim()
        .to_string();
    let (base_part, _) = share_url.split_once('#').unwrap();
    // Valid 32-byte base64url DEK (all 0x42), wrong key.
    let wrong_dek = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI";
    let bad_url = format!("{base_part}#{wrong_dek}");
    let bad_out_path = work.path().join("bad-decrypt.bin");
    let bad_part_path = work.path().join("bad-decrypt.bin.nulldrop.part");

    let recv_bad = run_cli(
        &[
            "receive",
            &bad_url,
            "-o",
            bad_out_path.to_str().expect("utf8"),
        ],
        state_dir.path(),
    );
    assert_eq!(
        recv_bad.status.code(),
        Some(4),
        "expected crypto exit 4, got {:?}, stderr={}",
        recv_bad.status,
        String::from_utf8_lossy(&recv_bad.stderr)
    );
    let bad_stderr = String::from_utf8_lossy(&recv_bad.stderr);
    assert!(
        bad_stderr.contains("decryption failed: invalid key or corrupted stream"),
        "expected non-oracle message, got: {bad_stderr}"
    );
    assert!(
        !bad_stderr.contains(wrong_dek),
        "error message must never echo DEK fragment"
    );
    assert!(!bad_out_path.exists());
    assert!(
        !bad_part_path.exists(),
        ".part must be unlinked on FormatError"
    );
    assert!(
        list_state_files(state_dir.path()).is_empty(),
        "download state must be deleted on FormatError"
    );

    // 3. Expired drop after advancing FakeClock -> exits 5 and cleans up state.
    let send_exp = run_cli(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &relay.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
    );
    assert!(send_exp.status.success());
    let exp_url = String::from_utf8(send_exp.stdout)
        .unwrap()
        .trim()
        .to_string();

    // Advance clock past unclaimed TTL (48h = 172800s) and sweep.
    fake_clock.advance(180_000);
    relay
        .state
        .sweep_expired(fake_clock.now_secs())
        .expect("sweep");

    let exp_out_path = work.path().join("expired.bin");
    let recv_exp = run_cli(
        &[
            "receive",
            &exp_url,
            "-o",
            exp_out_path.to_str().expect("utf8"),
        ],
        state_dir.path(),
    );
    assert_eq!(recv_exp.status.code(), Some(5));
    assert!(list_state_files(state_dir.path()).is_empty());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigint_preserves_state_and_part_without_delete_exit_130() {
    let relay = TestRelay::start(fast_relay_config()).await;
    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("sigint-test.bin");
    let output = work.path().join("sigint-out.bin");
    let part_path = work.path().join("sigint-out.bin.nulldrop.part");

    let expected_sha = write_deterministic_file(&input, 65_536 * 6);
    let send_out = run_cli(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &relay.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
    );
    assert!(send_out.status.success());
    let share_url = String::from_utf8(send_out.stdout)
        .unwrap()
        .trim()
        .to_string();

    let reached = Arc::new((Mutex::new(false), Condvar::new()));
    let proceed = Arc::new((Mutex::new(false), Condvar::new()));
    let proxy = FaultProxy::start(
        relay.addr,
        ProxyFault::SignalOnChunk {
            method: "GET",
            target_chunk: 2,
            reached: Arc::clone(&reached),
            proceed: Arc::clone(&proceed),
        },
    );

    let child = Command::new(CLI_BIN)
        .args([
            "receive",
            &share_url,
            "--host",
            &proxy.base_url(),
            "-o",
            output.to_str().expect("utf8"),
        ])
        .env("NULLDROP_STATE_DIR", state_dir.path())
        .env_remove("NULLDROP_HOST")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nulldrop receive");

    // Wait deterministically until chunk 2 has been fetched from relay.
    {
        let (lock, cv) = &*reached;
        let mut guard = lock.lock().expect("reached lock");
        while !*guard {
            guard = cv.wait(guard).expect("reached wait");
        }
    }

    // Send SIGINT to the child process.
    let pid = child.id().to_string();
    let kill_status = Command::new("kill")
        .args(["-INT", &pid])
        .status()
        .expect("run kill -INT");
    assert!(kill_status.success(), "kill -INT failed");

    // Release the proxy response so the child finishes chunk 2 cleanly and observes SIGINT.
    {
        let (lock, cv) = &*proceed;
        let mut guard = lock.lock().expect("proceed lock");
        *guard = true;
        cv.notify_all();
    }

    let out = child.wait_with_output().expect("wait child");
    assert_eq!(
        out.status.code(),
        Some(130),
        "expected exit 130 on SIGINT, got {:?}, stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );

    // Resume state and .part must be preserved; drop must NOT have been deleted.
    assert_eq!(
        list_state_files(state_dir.path()).len(),
        1,
        "download state must be preserved on SIGINT"
    );
    assert!(part_path.exists(), ".part file must be preserved on SIGINT");
    assert!(!output.exists(), "final output must not exist after SIGINT");

    // Re-run receive to prove the drop was NOT deleted on the relay and resumes cleanly.
    proxy.disable_fault();
    let resume_out = run_cli(
        &[
            "receive",
            &share_url,
            "--host",
            &proxy.base_url(),
            "-o",
            output.to_str().expect("utf8"),
        ],
        state_dir.path(),
    );
    assert!(
        resume_out.status.success(),
        "resume after SIGINT failed: {:?}, stderr={}",
        resume_out.status,
        String::from_utf8_lossy(&resume_out.stderr)
    );
    assert_eq!(sha256_file(&output), expected_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exit_code_mapping_and_json_errors() {
    // Relay with tiny max_drop_bytes to test 413 -> exit 6.
    let mut cfg = fast_relay_config();
    cfg.max_drop_bytes = 128;
    let relay = TestRelay::start(cfg).await;

    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");

    // 1. Bad URL / missing fragment -> exit 2 (usage), structured --json error on stderr.
    let bad_url_out = run_cli(
        &[
            "receive",
            &format!("{}/d/AAAAAAAAAAAAAAAAAAAAAA", relay.base_url()),
            "--json",
        ],
        state_dir.path(),
    );
    assert_eq!(bad_url_out.status.code(), Some(2));
    let err_json: serde_json::Value =
        serde_json::from_slice(&bad_url_out.stderr).expect("json error on stderr");
    assert_eq!(err_json["ok"], false);
    assert_eq!(err_json["error"]["code"], "USAGE_ERROR");

    // 2. 404 DROP_NOT_FOUND -> exit 5.
    let not_found_out = run_cli(
        &[
            "receive",
            &format!(
                "{}/d/AAAAAAAAAAAAAAAAAAAAAA#QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI",
                relay.base_url()
            ),
            "--json",
        ],
        state_dir.path(),
    );
    assert_eq!(not_found_out.status.code(), Some(5));
    let err_json: serde_json::Value =
        serde_json::from_slice(&not_found_out.stderr).expect("json error on stderr");
    assert_eq!(err_json["error"]["code"], "DROP_NOT_FOUND");

    // 3. 413 DROP_TOO_LARGE -> exit 6.
    let too_big = work.path().join("too-big.bin");
    write_deterministic_file(&too_big, 4096);
    let too_big_out = run_cli(
        &[
            "send",
            too_big.to_str().expect("utf8"),
            "--host",
            &relay.base_url(),
            "--json",
        ],
        state_dir.path(),
    );
    assert_eq!(
        too_big_out.status.code(),
        Some(6),
        "expected exit 6 for 413, got {:?}, stderr={}",
        too_big_out.status,
        String::from_utf8_lossy(&too_big_out.stderr)
    );
    let err_json: serde_json::Value =
        serde_json::from_slice(&too_big_out.stderr).expect("json error on stderr");
    assert_eq!(err_json["error"]["code"], "DROP_TOO_LARGE");
}

#[test]
fn malicious_relay_invalid_drop_id_is_rejected_without_put_or_echo() {
    let malicious_ids = [
        "../x",
        "AAAAAAAAAAAAAAAAAA?q=1",
        "AAAAAAAAAAAAAAAAAA#abc",
        "AAAAAAAAAAAAAAAAAA xyz",
        "AAAAAAAAAAAAAAAA\x1b[31m",
    ];

    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("tiny.bin");
    write_deterministic_file(&input, 64);

    for bad_id in malicious_ids {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake relay");
        let addr = listener.local_addr().expect("fake relay addr");
        let put_seen = Arc::new(AtomicBool::new(false));
        let put_seen_bg = Arc::clone(&put_seen);
        let bad_id_owned = bad_id.to_string();

        let server = thread::spawn(move || {
            for _ in 0..4 {
                let Ok((stream, _)) = listener.accept() else {
                    break;
                };
                let mut writer = stream.try_clone().expect("clone stream");
                let mut reader = BufReader::new(stream);
                while let Ok(Some(req)) = read_http_message(&mut reader) {
                    let mut parts = req.first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    if method == "PUT" {
                        put_seen_bg.store(true, Ordering::SeqCst);
                        return;
                    }
                    let body = if method == "POST" && path == "/v1/pow/challenge" {
                        r#"{"data":{"nonce":"0000000000000000000000000000000000000000000000000000000000000000","difficulty":0,"expires_at":"2099-01-01T00:00:00Z"},"error":null,"meta":{}}"#.to_string()
                    } else if method == "POST" && path == "/v1/drops" {
                        serde_json::json!({
                            "data": { "drop_id": bad_id_owned, "upload_url": "/v1/drops/x" },
                            "error": null,
                            "meta": {}
                        })
                        .to_string()
                    } else {
                        return;
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = writer.write_all(resp.as_bytes());
                    let _ = writer.flush();
                    if path == "/v1/drops" {
                        return;
                    }
                }
            }
        });

        let out = run_cli(
            &[
                "send",
                input.to_str().expect("utf8"),
                "--host",
                &format!("http://{addr}"),
                "--no-qr",
            ],
            state_dir.path(),
        );
        let _ = TcpStream::connect(addr);
        let _ = server.join();

        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 for malicious drop_id {bad_id:?}, got {:?}",
            out.status
        );
        assert!(
            !put_seen.load(Ordering::SeqCst),
            "CLI must not send PUT with malicious drop_id {bad_id:?}"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(bad_id) && !stderr.contains(bad_id),
            "CLI echoed raw malicious drop_id {bad_id:?}: stdout={stdout:?}, stderr={stderr:?}"
        );
        assert!(!stderr.contains('\x1b'), "raw ESC leaked to stderr");
    }
}

#[test]
fn relay_302_redirect_is_not_followed_and_returns_exit_3() {
    let target_listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect target");
    let target_addr = target_listener.local_addr().expect("target addr");
    let target_hit = Arc::new(AtomicBool::new(false));
    let target_hit_bg = Arc::clone(&target_hit);
    let stop_target = Arc::new(AtomicBool::new(false));
    let stop_target_bg = Arc::clone(&stop_target);
    let target_server = thread::spawn(move || {
        while !stop_target_bg.load(Ordering::SeqCst) {
            if let Ok((mut s, _)) = target_listener.accept() {
                if stop_target_bg.load(Ordering::SeqCst) {
                    break;
                }
                target_hit_bg.store(true, Ordering::SeqCst);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        }
    });

    let relay_listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect relay");
    let relay_addr = relay_listener.local_addr().expect("relay addr");
    let relay_server = thread::spawn(move || {
        for _ in 0..4 {
            let Ok((stream, _)) = relay_listener.accept() else {
                break;
            };
            let mut writer = stream.try_clone().expect("clone stream");
            let mut reader = BufReader::new(stream);
            while let Ok(Some(req)) = read_http_message(&mut reader) {
                let mut parts = req.first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                if method == "POST" && path == "/v1/pow/challenge" {
                    let body = r#"{"data":{"nonce":"0000000000000000000000000000000000000000000000000000000000000000","difficulty":0,"expires_at":"2099-01-01T00:00:00Z"},"error":null,"meta":{}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = writer.write_all(resp.as_bytes());
                    let _ = writer.flush();
                } else if method == "POST" && path == "/v1/drops" {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = writer.write_all(resp.as_bytes());
                    let _ = writer.flush();
                    return;
                }
            }
        }
    });

    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("redir.bin");
    write_deterministic_file(&input, 64);

    let out = run_cli(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &format!("http://{relay_addr}"),
            "--no-qr",
        ],
        state_dir.path(),
    );

    stop_target.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(target_addr);
    let _ = TcpStream::connect(relay_addr);
    let _ = target_server.join();
    let _ = relay_server.join();

    assert_eq!(
        out.status.code(),
        Some(3),
        "expected network/transport exit 3 on 302 redirect, got {:?}, stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !target_hit.load(Ordering::SeqCst),
        "CLI must NEVER follow 302 redirects"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupted_download_state_preamble_cleans_up_part_and_state() {
    let relay = TestRelay::start(fast_relay_config()).await;
    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("corrupt-resume.bin");
    let output = work.path().join("corrupt-resume-out.bin");
    let part_path = work.path().join("corrupt-resume-out.bin.nulldrop.part");

    write_deterministic_file(&input, 65_536 * 4);
    let send_out = run_cli(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &relay.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
    );
    assert!(send_out.status.success());
    let share_url = String::from_utf8(send_out.stdout)
        .unwrap()
        .trim()
        .to_string();

    let proxy = FaultProxy::start(
        relay.addr,
        ProxyFault::DropAfterNChunks {
            method: "GET",
            after_chunks: 2,
        },
    );
    let fail_out = run_cli(
        &[
            "receive",
            &share_url,
            "--host",
            &proxy.base_url(),
            "-o",
            output.to_str().expect("utf8"),
        ],
        state_dir.path(),
    );
    assert_eq!(fail_out.status.code(), Some(3));
    assert!(part_path.exists());

    // Corrupt preamble_hex in the download state JSON.
    let states = list_state_files(state_dir.path());
    assert_eq!(states.len(), 1);
    let mut state_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&states[0]).expect("read state")).unwrap();
    state_json["preamble_hex"] = serde_json::Value::String("not-valid-hex!!!".to_string());
    fs::write(
        &states[0],
        serde_json::to_vec_pretty(&state_json).expect("serialize"),
    )
    .expect("write corrupted state");

    // Re-run receive: must fail with crypto exit 4 and remove both .part and state.
    proxy.disable_fault();
    let corrupt_out = run_cli(
        &[
            "receive",
            &share_url,
            "--host",
            &proxy.base_url(),
            "-o",
            output.to_str().expect("utf8"),
        ],
        state_dir.path(),
    );
    assert_eq!(
        corrupt_out.status.code(),
        Some(4),
        "expected crypto exit 4, got {:?}, stderr={}",
        corrupt_out.status,
        String::from_utf8_lossy(&corrupt_out.stderr)
    );
    assert!(
        !part_path.exists(),
        "stale .part must be removed on corrupted resume preamble"
    );
    assert!(
        list_state_files(state_dir.path()).is_empty(),
        "corrupted download state must be removed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn filename_preserved_sanitized_legacy_fallback_and_no_name_flag() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    let relay = TestRelay::start(fast_relay_config()).await;
    let work = TempDir::new().expect("work dir");
    let recv_dir = TempDir::new().expect("recv dir");
    let state_dir = TempDir::new().expect("state dir");

    let photo = work.path().join("photo.png");
    let expected_sha = write_deterministic_file(&photo, 4096);

    // 1. Default v2 send omits &n= from URL; receive without -o recovers photo.png from encrypted metadata
    let send_out = run_cli(
        &[
            "send",
            photo.to_str().expect("utf8"),
            "--host",
            &relay.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
    );
    assert!(
        send_out.status.success(),
        "send failed: {:?}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    let share_url = String::from_utf8(send_out.stdout)
        .expect("utf8")
        .trim()
        .to_string();
    assert!(
        !share_url.contains("&n="),
        "default v2 send URL must omit &n=: {share_url}"
    );

    let recv_out = Command::new(CLI_BIN)
        .args(["receive", &share_url])
        .current_dir(recv_dir.path())
        .env("NULLDROP_STATE_DIR", state_dir.path())
        .env_remove("NULLDROP_HOST")
        .output()
        .expect("spawn nulldrop receive");
    assert!(
        recv_out.status.success(),
        "receive failed: {:?}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    let saved_photo = recv_dir.path().join("photo.png");
    assert!(saved_photo.exists(), "expected photo.png in cwd");
    assert_eq!(sha256_file(&saved_photo), expected_sha);

    // 2. Malicious filename in v1 &n= (../../evil.png) is sanitized to evil.png in cwd (never escapes)
    let send2 = run_cli(
        &[
            "send",
            photo.to_str().expect("utf8"),
            "--host",
            &relay.base_url(),
            "--no-qr",
            "--wire-format",
            "v1",
            "--no-name-in-url",
        ],
        state_dir.path(),
    );
    assert!(send2.status.success());
    let legacy_url = String::from_utf8(send2.stdout)
        .expect("utf8")
        .trim()
        .to_string();
    assert!(
        !legacy_url.contains("&n="),
        "--no-name-in-url must omit &n=: {legacy_url}"
    );
    let evil_url = format!(
        "{legacy_url}&n={}",
        URL_SAFE_NO_PAD.encode(b"../../evil.png")
    );
    let recv_evil = Command::new(CLI_BIN)
        .args(["receive", &evil_url])
        .current_dir(recv_dir.path())
        .env("NULLDROP_STATE_DIR", state_dir.path())
        .env_remove("NULLDROP_HOST")
        .output()
        .expect("spawn nulldrop receive evil");
    assert!(recv_evil.status.success());
    let sanitized_path = recv_dir.path().join("evil.png");
    assert!(
        sanitized_path.exists(),
        "expected sanitized evil.png in cwd"
    );
    assert_eq!(sha256_file(&sanitized_path), expected_sha);

    // 3. Legacy URL without &n= falls back to nulldrop-<id8>.bin
    let send3 = run_cli(
        &[
            "send",
            photo.to_str().expect("utf8"),
            "--host",
            &relay.base_url(),
            "--no-qr",
            "--no-name-in-url",
        ],
        state_dir.path(),
    );
    assert!(send3.status.success());
    let legacy_url2 = String::from_utf8(send3.stdout)
        .expect("utf8")
        .trim()
        .to_string();
    let drop_id = legacy_url2
        .split("/d/")
        .nth(1)
        .expect("drop_id")
        .split('#')
        .next()
        .expect("id");
    let expected_fallback = recv_dir
        .path()
        .join(format!("nulldrop-{}.bin", &drop_id[..8]));

    let recv_legacy = Command::new(CLI_BIN)
        .args(["receive", &legacy_url2])
        .current_dir(recv_dir.path())
        .env("NULLDROP_STATE_DIR", state_dir.path())
        .env_remove("NULLDROP_HOST")
        .output()
        .expect("spawn nulldrop receive legacy");
    assert!(recv_legacy.status.success());
    assert!(
        expected_fallback.exists(),
        "expected legacy fallback {}",
        expected_fallback.display()
    );
    assert_eq!(sha256_file(&expected_fallback), expected_sha);
}
