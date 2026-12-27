//! Integration tests for NullDrop v2.0.0 encrypted metadata (wire format v2).

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use nulldrop_relay::{build_router, AppState, RelayConfig, SystemClock};
use serde_json::Value;
use tempfile::TempDir;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");

struct TestRelay {
    addr: SocketAddr,
    _data_dir: TempDir,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl TestRelay {
    async fn start() -> Self {
        let data_dir = TempDir::new().expect("temp data dir");
        let cfg = RelayConfig {
            data_dir: data_dir.path().to_path_buf(),
            pow_difficulty: 4,
            ..RelayConfig::default()
        };
        cfg.validate().expect("valid config");
        let clock: Arc<dyn nulldrop_relay::Clock> = Arc::new(SystemClock);
        let state = AppState::new(cfg, clock).expect("AppState::new");
        let router = build_router(state);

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

fn run_cli(args: &[&str], state_dir: &Path, cwd: Option<&Path>) -> Output {
    let mut cmd = Command::new(CLI_BIN);
    cmd.args(args)
        .env("NULLDROP_STATE_DIR", state_dir)
        .env_remove("NULLDROP_HOST");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.output().expect("run nulldrop")
}

/// Simple fault-injecting TCP proxy that drops traffic after `fail_after_bytes`
/// bytes forwarded to test CLI v2 upload/download resume (works with HTTP keep-alive).
struct FaultProxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    fail_after_bytes: Arc<AtomicUsize>,
    forwarded: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
}

impl FaultProxy {
    fn start(target: SocketAddr, fail_after_bytes: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("proxy addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let fail_after = Arc::new(AtomicUsize::new(fail_after_bytes));
        let fail_after_clone = Arc::clone(&fail_after);
        let forwarded = Arc::new(AtomicUsize::new(0));
        let forwarded_clone = Arc::clone(&forwarded);

        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut client, _)) => {
                        let limit = fail_after_clone.load(Ordering::SeqCst);
                        if limit > 0 && forwarded_clone.load(Ordering::SeqCst) >= limit {
                            drop(client);
                            continue;
                        }
                        let fail_ref = Arc::clone(&fail_after_clone);
                        let fwd_ref = Arc::clone(&forwarded_clone);
                        thread::spawn(move || {
                            let Ok(mut upstream) = TcpStream::connect(target) else {
                                return;
                            };
                            let _ = client.set_nonblocking(false);
                            let Ok(mut c_read) = client.try_clone() else {
                                return;
                            };
                            let Ok(mut u_write) = upstream.try_clone() else {
                                return;
                            };
                            let fail_c2u = Arc::clone(&fail_ref);
                            let fwd_c2u = Arc::clone(&fwd_ref);
                            let t = thread::spawn(move || {
                                let mut buf = [0u8; 8192];
                                while let Ok(k) = c_read.read(&mut buf) {
                                    if k == 0 {
                                        break;
                                    }
                                    let prev = fwd_c2u.fetch_add(k, Ordering::SeqCst);
                                    let lim = fail_c2u.load(Ordering::SeqCst);
                                    if lim > 0 && prev + k >= lim {
                                        let _ = u_write.shutdown(std::net::Shutdown::Both);
                                        break;
                                    }
                                    if u_write.write_all(&buf[..k]).is_err() {
                                        break;
                                    }
                                }
                                let _ = u_write.shutdown(std::net::Shutdown::Write);
                            });
                            let mut buf = [0u8; 8192];
                            while let Ok(k) = upstream.read(&mut buf) {
                                if k == 0 {
                                    break;
                                }
                                let prev = fwd_ref.fetch_add(k, Ordering::SeqCst);
                                let lim = fail_ref.load(Ordering::SeqCst);
                                if lim > 0 && prev + k >= lim {
                                    let _ = client.shutdown(std::net::Shutdown::Both);
                                    break;
                                }
                                if client.write_all(&buf[..k]).is_err() {
                                    break;
                                }
                            }
                            let _ = client.shutdown(std::net::Shutdown::Write);
                            let _ = t.join();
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
            fail_after_bytes: fail_after,
            forwarded,
            handle: Some(handle),
        }
    }

    fn set_fail_after(&self, n: usize) {
        self.forwarded.store(0, Ordering::SeqCst);
        self.fail_after_bytes.store(n, Ordering::SeqCst);
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for FaultProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_v2_default_omits_n_and_recovers_metadata_filename() {
    let relay = TestRelay::start().await;
    let work = TempDir::new().unwrap();
    let recv_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    let src = work.path().join("secret-report.pdf");
    let payload = b"confidential PDF payload for v2 test";
    fs::write(&src, payload).unwrap();

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--no-qr",
            "--json",
        ],
        state_dir.path(),
        None,
    );
    assert!(
        send_out.status.success(),
        "send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    let json: Value = serde_json::from_slice(&send_out.stdout).expect("valid json");
    assert_eq!(json["wire_version"], 2);
    let url = json["url"].as_str().expect("url");
    assert!(!url.contains("&n="), "v2 URL must not contain &n=: {url}");

    let recv_out = run_cli(&["receive", url], state_dir.path(), Some(recv_dir.path()));
    assert!(
        recv_out.status.success(),
        "receive failed: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    let saved = recv_dir.path().join("secret-report.pdf");
    assert!(saved.exists(), "metadata filename should be recovered");
    assert_eq!(fs::read(&saved).unwrap(), payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_v1_flag_emits_n_param_and_v2_receiver_reads_it() {
    let relay = TestRelay::start().await;
    let work = TempDir::new().unwrap();
    let recv_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    let src = work.path().join("legacy.txt");
    let payload = b"legacy v1 payload";
    fs::write(&src, payload).unwrap();

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--wire-format",
            "v1",
            "--no-qr",
            "--json",
        ],
        state_dir.path(),
        None,
    );
    assert!(send_out.status.success());
    let json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    assert_eq!(json["wire_version"], 1);
    let url = json["url"].as_str().unwrap();
    assert!(url.contains("&n="), "v1 URL should contain &n=: {url}");

    let recv_out = run_cli(&["receive", url], state_dir.path(), Some(recv_dir.path()));
    assert!(recv_out.status.success());
    let saved = recv_dir.path().join("legacy.txt");
    assert!(saved.exists());
    assert_eq!(fs::read(&saved).unwrap(), payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_v2_no_name_in_url_uses_default_fallback_name() {
    let relay = TestRelay::start().await;
    let work = TempDir::new().unwrap();
    let recv_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    let src = work.path().join("hidden.txt");
    fs::write(&src, b"no name metadata").unwrap();

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--no-name-in-url",
            "--no-qr",
            "--json",
        ],
        state_dir.path(),
        None,
    );
    assert!(send_out.status.success());
    let json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let url = json["url"].as_str().unwrap();
    let drop_id = json["drop_id"].as_str().unwrap();
    assert!(!url.contains("&n="));

    let recv_out = run_cli(&["receive", url], state_dir.path(), Some(recv_dir.path()));
    assert!(recv_out.status.success());
    assert!(!recv_dir.path().join("hidden.txt").exists());
    let fallback = recv_dir
        .path()
        .join(format!("nulldrop-{}.bin", &drop_id[..8]));
    assert!(fallback.exists(), "expected fallback {fallback:?}");
    assert_eq!(fs::read(&fallback).unwrap(), b"no name metadata");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_v2_protects_filename_and_omits_n_from_fragment() {
    let relay = TestRelay::start().await;
    let work = TempDir::new().unwrap();
    let recv_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    let src = work.path().join("top-secret-plan.docx");
    let payload = b"password-protected v2 payload";
    fs::write(&src, payload).unwrap();

    let pw_file = work.path().join("pw.txt");
    fs::write(&pw_file, "correct-horse-battery-staple\n").unwrap();

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--password-file",
            pw_file.to_str().unwrap(),
            "--no-qr",
            "--json",
        ],
        state_dir.path(),
        None,
    );
    assert!(send_out.status.success());
    let json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let url = json["url"].as_str().unwrap();
    assert!(url.contains("#p1."), "expected #p1. fragment: {url}");
    assert!(
        !url.contains("&n="),
        "password+v2 URL must not leak &n= in fragment: {url}"
    );
    assert!(!url.contains("top-secret"));

    let recv_out = run_cli(
        &["receive", url, "--password-file", pw_file.to_str().unwrap()],
        state_dir.path(),
        Some(recv_dir.path()),
    );
    assert!(
        recv_out.status.success(),
        "receive failed: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    let saved = recv_dir.path().join("top-secret-plan.docx");
    assert!(saved.exists());
    assert_eq!(fs::read(&saved).unwrap(), payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_v2_existing_target_without_force_errors_and_cleans_part() {
    let relay = TestRelay::start().await;
    let work = TempDir::new().unwrap();
    let recv_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    let src = work.path().join("collision.txt");
    fs::write(&src, b"new content").unwrap();

    // Pre-create collision.txt in receive directory
    let existing = recv_dir.path().join("collision.txt");
    fs::write(&existing, b"keep original").unwrap();

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--no-qr",
        ],
        state_dir.path(),
        None,
    );
    assert!(send_out.status.success());
    let url = String::from_utf8(send_out.stdout)
        .unwrap()
        .trim()
        .to_string();

    let recv_out = run_cli(&["receive", &url], state_dir.path(), Some(recv_dir.path()));
    assert!(!recv_out.status.success());
    let stderr = String::from_utf8_lossy(&recv_out.stderr);
    assert!(
        stderr.contains("already exists") && stderr.contains("claimed"),
        "expected clear exists+claimed error, got: {stderr}"
    );
    // Original file untouched and no .part file left behind
    assert_eq!(fs::read(&existing).unwrap(), b"keep original");
    let leftover_parts: Vec<_> = fs::read_dir(recv_dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
        .collect();
    assert!(leftover_parts.is_empty(), "leftover .part files found");

    // Subsequent receive fails (drop was already claimed/burned)
    let recv2 = run_cli(
        &["receive", &url, "--force"],
        state_dir.path(),
        Some(recv_dir.path()),
    );
    assert!(!recv2.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_future_version_v3_shows_update_hint() {
    let relay = TestRelay::start().await;
    let state_dir = TempDir::new().unwrap();
    let recv_dir = TempDir::new().unwrap();

    // Manually upload a stream with version byte 0x03 via HTTP to test HeaderVersion UX
    let client = ureq::AgentBuilder::new().build();
    let chal_str = client
        .post(&format!("{}/v1/pow/challenge", relay.base_url()))
        .call()
        .unwrap()
        .into_string()
        .unwrap();
    let chal: Value = serde_json::from_str(&chal_str).unwrap();
    let nonce_hex = chal["data"]["nonce"].as_str().unwrap();
    let diff = chal["data"]["difficulty"].as_u64().unwrap() as u32;
    let nonce_bytes = hex::decode(nonce_hex).unwrap();
    let mut counter = 0u64;
    loop {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(&nonce_bytes);
        h.update(counter.to_be_bytes());
        let d = h.finalize();
        let leading: u32 = d.iter().take_while(|&&b| b == 0).count() as u32 * 8
            + d.iter()
                .find(|&&b| b != 0)
                .map(|b| b.leading_zeros())
                .unwrap_or(0);
        if leading >= diff {
            break;
        }
        counter += 1;
    }

    let create_body = serde_json::json!({
        "pow": { "nonce": nonce_hex, "counter": counter }
    })
    .to_string();
    let create_str = client
        .post(&format!("{}/v1/drops", relay.base_url()))
        .set("Content-Type", "application/json")
        .send_string(&create_body)
        .unwrap()
        .into_string()
        .unwrap();
    let create: Value = serde_json::from_str(&create_str).unwrap();
    let drop_id = create["data"]["drop_id"].as_str().unwrap();

    let mut fake_v3 = vec![0u8; 40 + 32];
    fake_v3[0..4].copy_from_slice(b"NDRP");
    fake_v3[4] = 0x03; // future version 3
    fake_v3[5..8].copy_from_slice(&[0x01, 0x00, 0x00]);
    fake_v3[32..39].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7]);
    client
        .put(&format!(
            "{}/v1/drops/{drop_id}/chunks/0?final=true",
            relay.base_url()
        ))
        .set("Content-Type", "application/octet-stream")
        .send_bytes(&fake_v3)
        .unwrap();

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let dek_b64 = URL_SAFE_NO_PAD.encode([0x11u8; 32]);
    let url = format!("{}/d/{drop_id}#{dek_b64}", relay.base_url());

    let recv_out = run_cli(&["receive", &url], state_dir.path(), Some(recv_dir.path()));
    assert!(!recv_out.status.success());
    assert_eq!(recv_out.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&recv_out.stderr);
    assert!(
        stderr.contains("newer version") && stderr.contains("Update nulldrop"),
        "expected update hint, got: {stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_v2_upload_and_download_succeeds_with_correct_offset() {
    let relay = TestRelay::start().await;
    let work = TempDir::new().unwrap();
    let recv_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    // 400 KiB => 7 chunks (> 5 chunks) when --no-batch is used
    let payload: Vec<u8> = (0..400_000usize)
        .map(|i| ((i * 29 + 3) & 0xFF) as u8)
        .collect();
    let src = work.path().join("resumable-v2.bin");
    fs::write(&src, &payload).unwrap();

    // Fault proxy cuts after ~150 KiB (~2 chunks uploaded)
    let proxy = FaultProxy::start(relay.addr, 150_000);
    let send1 = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &proxy.base_url(),
            "--no-batch",
            "--no-qr",
        ],
        state_dir.path(),
        None,
    );
    assert!(!send1.status.success(), "first send should fail mid-upload");

    // Verify upload state file persisted wire_version=2 and metadata
    let state_files: Vec<_> = fs::read_dir(state_dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    assert_eq!(state_files.len(), 1, "expected 1 upload state file");
    let st_json: Value = serde_json::from_slice(&fs::read(state_files[0].path()).unwrap()).unwrap();
    assert_eq!(st_json["wire_version"], 2);
    assert!(st_json["metadata_len"].as_u64().unwrap() > 0);
    assert!(st_json["metadata_bytes"].as_str().is_some());

    // Disable fault injection on the same proxy and resume the v2 upload to completion
    proxy.set_fail_after(0);
    let send2 = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &proxy.base_url(),
            "--no-batch",
            "--no-qr",
        ],
        state_dir.path(),
        None,
    );
    assert!(
        send2.status.success(),
        "resumed v2 upload failed: {}",
        String::from_utf8_lossy(&send2.stderr)
    );
    let url = String::from_utf8(send2.stdout).unwrap().trim().to_string();
    assert!(!url.contains("&n="));

    // Download through proxy, interrupting after ~150 KiB (~2 chunks downloaded)
    let dl_proxy = FaultProxy::start(relay.addr, 150_000);
    let recv1 = run_cli(
        &[
            "receive",
            &url,
            "--host",
            &dl_proxy.base_url(),
            "--no-batch",
        ],
        state_dir.path(),
        Some(recv_dir.path()),
    );
    assert!(
        !recv1.status.success(),
        "first receive should fail mid-download"
    );

    // Re-enable proxy and resume the v2 download to completion
    dl_proxy.set_fail_after(0);
    let recv2 = run_cli(
        &[
            "receive",
            &url,
            "--host",
            &dl_proxy.base_url(),
            "--no-batch",
        ],
        state_dir.path(),
        Some(recv_dir.path()),
    );
    assert!(
        recv2.status.success(),
        "resumed v2 download failed: {}",
        String::from_utf8_lossy(&recv2.stderr)
    );
    let saved = recv_dir.path().join("resumable-v2.bin");
    assert!(saved.exists(), "expected resumed file resumable-v2.bin");
    assert_eq!(fs::read(&saved).unwrap(), payload);
}
