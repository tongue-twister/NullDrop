//! Integration tests for NullDrop v2.1.0 CLI Multi-File Bundles.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nulldrop_crypto::{generate_file_key, StreamSealer};
use nulldrop_license::{
    generate_keypair, generate_license_id, load_keypair_from_pkcs8_der, sign_blob, LicensePayload,
};
use nulldrop_relay::{build_router, AppState, RelayConfig, SystemClock};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");

struct TestRelay {
    addr: SocketAddr,
    _data_dir: TempDir,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl TestRelay {
    async fn start() -> Self {
        Self::start_with_config(RelayConfig::default()).await
    }

    async fn start_with_config(mut cfg: RelayConfig) -> Self {
        let data_dir = TempDir::new().expect("temp data dir");
        cfg.data_dir = data_dir.path().to_path_buf();
        cfg.pow_difficulty = 4;
        cfg.pow_adaptive_threshold = 10_000;
        cfg.pow_max_difficulty = 4;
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

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn make_signed_license(priv_der: &[u8], max_ttl_secs: u64, max_drop_bytes: u64) -> String {
    let kp = load_keypair_from_pkcs8_der(priv_der).expect("kp");
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let nb = OffsetDateTime::from_unix_timestamp(now - 60)
        .unwrap()
        .format(&Rfc3339)
        .unwrap();
    let exp = OffsetDateTime::from_unix_timestamp(now + 3600)
        .unwrap()
        .format(&Rfc3339)
        .unwrap();
    let payload = LicensePayload {
        v: 1,
        id: generate_license_id().unwrap(),
        tier: "pro".to_string(),
        max_ttl_secs,
        max_drop_bytes,
        max_uses: 1,
        not_before: nb,
        expires_at: exp,
    };
    sign_blob(&payload, &kp).unwrap()
}

/// Uploads a raw crafted v2 stream (with arbitrary metadata JSON and payload)
/// to the relay and returns the share URL.
fn upload_crafted_v2_stream(
    relay_base_url: &str,
    metadata_bytes: &[u8],
    payload: &[u8],
    corrupt_final_chunk: bool,
) -> (String, String) {
    let client = ureq::Agent::new();
    let pow_str = client
        .post(&format!("{relay_base_url}/v1/pow/challenge"))
        .call()
        .unwrap()
        .into_string()
        .unwrap();
    let pow: Value = serde_json::from_str(&pow_str).unwrap();
    let nonce_hex = pow["data"]["nonce"].as_str().unwrap();
    let diff = pow["data"]["difficulty"].as_u64().unwrap() as u32;
    let nonce_bytes = hex::decode(nonce_hex).unwrap();
    let mut counter = 0u64;
    loop {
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
        .post(&format!("{relay_base_url}/v1/drops"))
        .set("Content-Type", "application/json")
        .send_string(&create_body)
        .unwrap()
        .into_string()
        .unwrap();
    let create: Value = serde_json::from_str(&create_str).unwrap();
    let drop_id = create["data"]["drop_id"].as_str().unwrap().to_string();

    let dek = generate_file_key();
    let mut sealer = StreamSealer::new_v2(&dek, payload.len() as u64, metadata_bytes).unwrap();
    let mut offset = 0usize;
    while !sealer.is_done() {
        let idx = sealer.current_chunk_index();
        let need = sealer.next_plaintext_needed();
        let slice = &payload[offset..offset + need];
        offset += need;
        let (mut wire_chunk, is_final) = sealer.seal_next_chunk(slice).unwrap();
        if is_final && corrupt_final_chunk {
            // Truncate final chunk so AEAD tag authentication fails.
            let new_len = wire_chunk.len().saturating_sub(5);
            wire_chunk.truncate(new_len);
        }
        let url = if is_final {
            format!("{relay_base_url}/v1/drops/{drop_id}/chunks/{idx}?final=true")
        } else {
            format!("{relay_base_url}/v1/drops/{drop_id}/chunks/{idx}")
        };
        client
            .put(&url)
            .set("Content-Type", "application/octet-stream")
            .send_bytes(&wire_chunk)
            .unwrap();
    }

    let dek_b64 = URL_SAFE_NO_PAD.encode(dek);
    let share_url = format!("{relay_base_url}/d/{drop_id}#{dek_b64}");
    (drop_id, share_url)
}

/// Fault-injecting TCP proxy that drops traffic after `fail_after_bytes`.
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

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn allow_all(&self) {
        self.fail_after_bytes.store(0, Ordering::SeqCst);
        self.forwarded.store(0, Ordering::SeqCst);
    }

    fn set_limit(&self, bytes: usize) {
        self.forwarded.store(0, Ordering::SeqCst);
        self.fail_after_bytes.store(bytes, Ordering::SeqCst);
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
async fn bundle_roundtrip_three_files_including_zero_byte() {
    let relay = TestRelay::start().await;
    let src_dir = TempDir::new().unwrap();
    let recv_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    let data_a: Vec<u8> = (0..100_000usize)
        .map(|i| ((i * 17 + 5) & 0xFF) as u8)
        .collect();
    let data_b: Vec<u8> = Vec::new(); // 0-byte file
    let data_c: Vec<u8> = (0..75_000usize)
        .map(|i| ((i * 31 + 11) & 0xFF) as u8)
        .collect();

    let f_a = src_dir.path().join("alpha.bin");
    let f_b = src_dir.path().join("empty.txt");
    let f_c = src_dir.path().join("gamma.dat");
    fs::write(&f_a, &data_a).unwrap();
    fs::write(&f_b, &data_b).unwrap();
    fs::write(&f_c, &data_c).unwrap();

    let send_out = run_cli(
        &[
            "send",
            f_a.to_str().unwrap(),
            f_b.to_str().unwrap(),
            f_c.to_str().unwrap(),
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
    let sv: Value = serde_json::from_slice(&send_out.stdout).expect("valid send json");
    assert_eq!(sv["ok"], true);
    assert_eq!(sv["wire_version"], 2);
    assert_eq!(
        sv["bytes"],
        (data_a.len() + data_b.len() + data_c.len()) as u64
    );
    let drop_id = sv["drop_id"].as_str().unwrap();
    let share_url = sv["url"].as_str().unwrap();
    assert!(!share_url.contains("&n="), "v2 bundle URL must omit &n=");
    let send_bfiles = sv["bundle_files"].as_array().expect("send bundle_files");
    assert_eq!(send_bfiles.len(), 3);
    assert_eq!(send_bfiles[0]["name"], "alpha.bin");
    assert_eq!(send_bfiles[1]["name"], "empty.txt");
    assert_eq!(send_bfiles[1]["size"], 0);
    assert_eq!(send_bfiles[2]["name"], "gamma.dat");

    let recv_out = run_cli(
        &["receive", share_url, "--json"],
        state_dir.path(),
        Some(recv_dir.path()),
    );
    assert!(
        recv_out.status.success(),
        "receive failed: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    let rv: Value = serde_json::from_slice(&recv_out.stdout).expect("valid receive json");
    assert_eq!(rv["ok"], true);
    let expected_dir = format!("nulldrop-{}", &drop_id[..8]);
    assert_eq!(rv["output"], expected_dir);
    let recv_bfiles = rv["bundle_files"].as_array().expect("recv bundle_files");
    assert_eq!(recv_bfiles.len(), 3);
    assert_eq!(recv_bfiles[0]["sha256"], sha256_hex(&data_a));
    assert_eq!(recv_bfiles[1]["sha256"], sha256_hex(&data_b));
    assert_eq!(recv_bfiles[2]["sha256"], sha256_hex(&data_c));

    let out_dir = recv_dir.path().join(&expected_dir);
    assert_eq!(fs::read(out_dir.join("alpha.bin")).unwrap(), data_a);
    assert_eq!(fs::read(out_dir.join("empty.txt")).unwrap(), data_b);
    assert_eq!(fs::read(out_dir.join("gamma.dat")).unwrap(), data_c);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundle_no_name_in_url_uses_synthetic_names() {
    let relay = TestRelay::start().await;
    let src_dir = TempDir::new().unwrap();
    let recv_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    let f1 = src_dir.path().join("secret-one.txt");
    let f2 = src_dir.path().join("secret-two.txt");
    fs::write(&f1, b"first secret").unwrap();
    fs::write(&f2, b"second secret").unwrap();

    let send_out = run_cli(
        &[
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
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
    let sv: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let url = sv["url"].as_str().unwrap();
    let send_files = sv["bundle_files"].as_array().unwrap();
    assert_eq!(send_files[0]["name"], "file-01.bin");
    assert_eq!(send_files[1]["name"], "file-02.bin");

    let target = recv_dir.path().join("extracted");
    let recv_out = run_cli(
        &["receive", url, "-o", target.to_str().unwrap()],
        state_dir.path(),
        None,
    );
    assert!(
        recv_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    assert_eq!(
        fs::read(target.join("file-01.bin")).unwrap(),
        b"first secret"
    );
    assert_eq!(
        fs::read(target.join("file-02.bin")).unwrap(),
        b"second secret"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundle_single_license_send_and_receive() {
    let (priv_der, pubkey) = generate_keypair().unwrap();
    let relay = TestRelay::start_with_config(RelayConfig {
        license_pubkey: Some(pubkey),
        require_license: true,
        ..RelayConfig::default()
    })
    .await;

    let src_dir = TempDir::new().unwrap();
    let recv_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    let f1 = src_dir.path().join("doc1.txt");
    let f2 = src_dir.path().join("doc2.txt");
    fs::write(&f1, b"licensed doc 1").unwrap();
    fs::write(&f2, b"licensed doc 2").unwrap();

    let lic = make_signed_license(&priv_der, 7_776_000, 10_000_000);
    let send_out = run_cli(
        &[
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--license",
            &lic,
            "--no-qr",
            "--json",
        ],
        state_dir.path(),
        None,
    );
    assert!(
        send_out.status.success(),
        "licensed bundle send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    let sv: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    assert_eq!(sv["ok"], true);
    assert_eq!(sv["licensed"], true);
    assert_eq!(sv["tier"], "pro");
    let url = sv["url"].as_str().unwrap();

    let out_dir = recv_dir.path().join("lic_out");
    let recv_out = run_cli(
        &["receive", url, "-o", out_dir.to_str().unwrap()],
        state_dir.path(),
        None,
    );
    assert!(recv_out.status.success());
    assert_eq!(
        fs::read(out_dir.join("doc1.txt")).unwrap(),
        b"licensed doc 1"
    );
    assert_eq!(
        fs::read(out_dir.join("doc2.txt")).unwrap(),
        b"licensed doc 2"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn separate_flag_creates_independent_drops_and_rejects_license() {
    let relay = TestRelay::start().await;
    let dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();
    let f1 = dir.path().join("sep1.txt");
    let f2 = dir.path().join("sep2.txt");
    fs::write(&f1, b"one").unwrap();
    fs::write(&f2, b"two").unwrap();

    let out = run_cli(
        &[
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--separate",
            "--host",
            &relay.base_url(),
            "--no-resume",
            "--json",
        ],
        state_dir.path(),
        None,
    );
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    let drops = v["drops"].as_array().unwrap();
    assert_eq!(drops.len(), 2);
    assert_ne!(drops[0]["drop_id"], drops[1]["drop_id"]);

    // --separate + --license rejected before network (exit code 2)
    let rej = run_cli(
        &[
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--separate",
            "--host",
            "http://127.0.0.1:1",
            "--license",
            "ndl1.dummy.sig",
        ],
        state_dir.path(),
        None,
    );
    assert_eq!(rej.status.code(), Some(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_interrupted_mid_bundle_upload_and_download() {
    let relay = TestRelay::start().await;
    let src_dir = TempDir::new().unwrap();
    let recv_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    // 3 files totaling ~400 KiB => 7 chunks (> 2 chunks) with --no-batch
    let data1: Vec<u8> = (0..180_000usize)
        .map(|i| ((i * 13 + 7) & 0xFF) as u8)
        .collect();
    let data2: Vec<u8> = Vec::new(); // 0-byte middle file
    let data3: Vec<u8> = (0..220_000usize)
        .map(|i| ((i * 23 + 19) & 0xFF) as u8)
        .collect();

    let f1 = src_dir.path().join("part1.bin");
    let f2 = src_dir.path().join("middle-empty.bin");
    let f3 = src_dir.path().join("part3.bin");
    fs::write(&f1, &data1).unwrap();
    fs::write(&f2, &data2).unwrap();
    fs::write(&f3, &data3).unwrap();

    // Interrupt upload after ~150 KiB (~2 chunks)
    let proxy = FaultProxy::start(relay.addr, 150_000);
    let send1 = run_cli(
        &[
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            f3.to_str().unwrap(),
            "--host",
            &proxy.base_url(),
            "--no-batch",
            "--no-qr",
        ],
        state_dir.path(),
        None,
    );
    assert!(
        !send1.status.success(),
        "first upload should fail mid-bundle"
    );

    // Allow all traffic and resume upload
    proxy.allow_all();
    let send2 = run_cli(
        &[
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            f3.to_str().unwrap(),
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
        "resumed upload failed: {}",
        String::from_utf8_lossy(&send2.stderr)
    );
    assert!(
        String::from_utf8_lossy(&send2.stderr).contains("Resuming bundle upload"),
        "expected resume notice in stderr: {}",
        String::from_utf8_lossy(&send2.stderr)
    );
    let url = String::from_utf8_lossy(&send2.stdout).trim().to_string();

    // Interrupt download mid-bundle (after ~200 KiB, crossing from file 1 into file 3)
    proxy.set_limit(200_000);
    let out_dir = recv_dir.path().join("resumed_bundle");
    let recv1 = run_cli(
        &[
            "receive",
            &url,
            "-o",
            out_dir.to_str().unwrap(),
            "--no-batch",
        ],
        state_dir.path(),
        None,
    );
    assert!(
        !recv1.status.success(),
        "first receive should fail mid-bundle"
    );

    // Allow all traffic and resume download
    proxy.allow_all();
    let recv2 = run_cli(
        &[
            "receive",
            &url,
            "-o",
            out_dir.to_str().unwrap(),
            "--no-batch",
        ],
        state_dir.path(),
        None,
    );
    assert!(
        recv2.status.success(),
        "resumed receive failed: {}",
        String::from_utf8_lossy(&recv2.stderr)
    );
    assert!(
        String::from_utf8_lossy(&recv2.stderr).contains("Resuming download"),
        "expected resume notice in stderr: {}",
        String::from_utf8_lossy(&recv2.stderr)
    );
    assert_eq!(fs::read(out_dir.join("part1.bin")).unwrap(), data1);
    assert_eq!(fs::read(out_dir.join("middle-empty.bin")).unwrap(), data2);
    assert_eq!(fs::read(out_dir.join("part3.bin")).unwrap(), data3);
}

#[test]
fn send_rejects_case_insensitive_duplicate_filenames_and_metadata_overflow() {
    let dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();
    let sub1 = dir.path().join("d1");
    let sub2 = dir.path().join("d2");
    fs::create_dir_all(&sub1).unwrap();
    fs::create_dir_all(&sub2).unwrap();
    let f1 = sub1.join("Report.txt");
    let f2 = sub2.join("report.txt");
    fs::write(&f1, b"a").unwrap();
    fs::write(&f2, b"b").unwrap();

    // Case-insensitive duplicate rejected before any network call (exit code 2)
    let dup_out = run_cli(
        &[
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--host",
            "http://127.0.0.1:1",
        ],
        state_dir.path(),
        None,
    );
    assert_eq!(dup_out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&dup_out.stderr);
    assert!(
        stderr.to_ascii_lowercase().contains("duplicate"),
        "stderr={stderr}"
    );

    // Metadata > 4 KiB limit rejected before network (exit code 2)
    let many_dir = dir.path().join("many");
    fs::create_dir_all(&many_dir).unwrap();
    let mut args = vec!["send".to_string()];
    for i in 0..80 {
        let name = format!("long-filename-padding-{i:03}-{}.bin", "x".repeat(45));
        let p = many_dir.join(&name);
        fs::write(&p, b"x").unwrap();
        args.push(p.to_string_lossy().to_string());
    }
    args.push("--host".to_string());
    args.push("http://127.0.0.1:1".to_string());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let over_out = run_cli(&arg_refs, state_dir.path(), None);
    assert_eq!(over_out.status.code(), Some(2));
    let over_stderr = String::from_utf8_lossy(&over_out.stderr);
    assert!(
        over_stderr.contains("bundle metadata exceeds 4 KiB limit"),
        "stderr={over_stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_rejects_malicious_bundle_manifests() {
    let relay = TestRelay::start().await;
    let state_dir = TempDir::new().unwrap();

    // 1. Path traversal "../evil"
    {
        let recv_dir = TempDir::new().unwrap();
        let meta = br#"{"kind":"bundle","files":[{"name":"../evil","size":4}]}"#;
        let (_, url) = upload_crafted_v2_stream(&relay.base_url(), meta, b"data", false);
        let target = recv_dir.path().join("out");
        let res = run_cli(
            &["receive", &url, "-o", target.to_str().unwrap()],
            state_dir.path(),
            None,
        );
        assert_eq!(res.status.code(), Some(4));
        assert!(!recv_dir.path().join("evil").exists());
        assert!(!target.exists());
    }

    // 2. Case-insensitive duplicate filenames
    {
        let recv_dir = TempDir::new().unwrap();
        let meta =
            br#"{"kind":"bundle","files":[{"name":"A.txt","size":2},{"name":"a.txt","size":2}]}"#;
        let (_, url) = upload_crafted_v2_stream(&relay.base_url(), meta, b"1234", false);
        let target = recv_dir.path().join("out");
        let res = run_cli(
            &["receive", &url, "-o", target.to_str().unwrap()],
            state_dir.path(),
            None,
        );
        assert_eq!(res.status.code(), Some(4));
        assert!(!target.exists());
    }

    // 3. Size-sum mismatch (manifest says 10 bytes, stream has 4 bytes)
    {
        let recv_dir = TempDir::new().unwrap();
        let meta = br#"{"kind":"bundle","files":[{"name":"a.txt","size":10}]}"#;
        let (_, url) = upload_crafted_v2_stream(&relay.base_url(), meta, b"1234", false);
        let target = recv_dir.path().join("out");
        let res = run_cli(
            &["receive", &url, "-o", target.to_str().unwrap()],
            state_dir.path(),
            None,
        );
        assert_eq!(res.status.code(), Some(4));
        assert!(!target.exists());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn truncated_final_chunk_unlinks_all_part_files_and_removes_new_dir() {
    let relay = TestRelay::start().await;
    let recv_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    // Multi-chunk bundle (200 KiB across 2 files -> 4 chunks); final chunk truncated.
    let f1_len = 90_000usize;
    let f2_len = 110_000usize;
    let payload = vec![0x5Au8; f1_len + f2_len];
    let meta = format!(
        r#"{{"kind":"bundle","files":[{{"name":"first.bin","size":{f1_len}}},{{"name":"second.bin","size":{f2_len}}}]}}"#
    );
    let (_, url) = upload_crafted_v2_stream(&relay.base_url(), meta.as_bytes(), &payload, true);

    let target = recv_dir.path().join("should_be_removed");
    let res = run_cli(
        &[
            "receive",
            &url,
            "-o",
            target.to_str().unwrap(),
            "--no-batch",
        ],
        state_dir.path(),
        None,
    );
    assert_eq!(res.status.code(), Some(4));
    assert!(
        !target.exists(),
        "newly created target dir and all .part files must be removed on FormatError"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_refuses_non_empty_dir_without_force_and_allows_with_force() {
    let relay = TestRelay::start().await;
    let src_dir = TempDir::new().unwrap();
    let recv_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    let f1 = src_dir.path().join("x.txt");
    let f2 = src_dir.path().join("y.txt");
    fs::write(&f1, b"xxx").unwrap();
    fs::write(&f2, b"yyy").unwrap();

    // Send bundle 1
    let s1 = run_cli(
        &[
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--no-qr",
            "--json",
        ],
        state_dir.path(),
        None,
    );
    assert!(s1.status.success());
    let url1 = serde_json::from_slice::<Value>(&s1.stdout).unwrap()["url"]
        .as_str()
        .unwrap()
        .to_string();

    let target = recv_dir.path().join("nonempty");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("existing.txt"), b"keep").unwrap();

    // Without --force: refused
    let r1 = run_cli(
        &["receive", &url1, "-o", target.to_str().unwrap()],
        state_dir.path(),
        None,
    );
    assert!(!r1.status.success());
    assert!(!target.join("x.txt").exists());

    // With --force: allowed (since pre-claim refused before burning the drop!)
    let r2 = run_cli(
        &["receive", &url1, "-o", target.to_str().unwrap(), "--force"],
        state_dir.path(),
        None,
    );
    assert!(
        r2.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&r2.stderr)
    );
    assert_eq!(fs::read(target.join("x.txt")).unwrap(), b"xxx");
    assert_eq!(fs::read(target.join("y.txt")).unwrap(), b"yyy");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_rejects_stdout_for_bundles() {
    let relay = TestRelay::start().await;
    let src_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    let f1 = src_dir.path().join("a.txt");
    let f2 = src_dir.path().join("b.txt");
    fs::write(&f1, b"aaa").unwrap();
    fs::write(&f2, b"bbb").unwrap();

    let send_out = run_cli(
        &[
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--no-qr",
            "--json",
        ],
        state_dir.path(),
        None,
    );
    assert!(send_out.status.success());
    let url = serde_json::from_slice::<Value>(&send_out.stdout).unwrap()["url"]
        .as_str()
        .unwrap()
        .to_string();

    let recv_out = run_cli(&["receive", &url, "-o", "-"], state_dir.path(), None);
    assert_eq!(recv_out.status.code(), Some(2));
    assert!(
        recv_out.stdout.is_empty(),
        "must not write bundle bytes to stdout"
    );
    let stderr = String::from_utf8_lossy(&recv_out.stderr);
    assert!(stderr.contains("stdout"), "stderr={stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unicode_case_insensitive_duplicate_rejected_on_send_and_receive() {
    let relay = TestRelay::start().await;
    let dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    // Send-side rejection: Ü.txt vs ü.txt
    let sub1 = dir.path().join("u1");
    let sub2 = dir.path().join("u2");
    fs::create_dir_all(&sub1).unwrap();
    fs::create_dir_all(&sub2).unwrap();
    let f1 = sub1.join("Ü.txt");
    let f2 = sub2.join("ü.txt");
    fs::write(&f1, b"upper").unwrap();
    fs::write(&f2, b"lower").unwrap();

    let send_out = run_cli(
        &[
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--host",
            "http://127.0.0.1:1",
        ],
        state_dir.path(),
        None,
    );
    assert_eq!(send_out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&send_out.stderr);
    assert!(
        stderr.to_ascii_lowercase().contains("duplicate"),
        "expected duplicate error on send, stderr={stderr}"
    );

    // Receive-side rejection: crafted manifest with Ü.txt and ü.txt
    let recv_dir = TempDir::new().unwrap();
    let meta = r#"{"kind":"bundle","files":[{"name":"Ü.txt","size":2},{"name":"ü.txt","size":2}]}"#
        .as_bytes();
    let (_, url) = upload_crafted_v2_stream(&relay.base_url(), meta, b"1234", false);
    let target = recv_dir.path().join("out");
    let recv_out = run_cli(
        &["receive", &url, "-o", target.to_str().unwrap()],
        state_dir.path(),
        None,
    );
    assert_eq!(recv_out.status.code(), Some(4));
    assert!(!target.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_resume_cleans_up_part_files_and_dir_on_mid_download_network_error() {
    let relay = TestRelay::start().await;
    let src_dir = TempDir::new().unwrap();
    let recv_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    // 2 files totaling ~250 KiB (~4 chunks) so chunk 0 succeeds and a later chunk fails.
    let data1 = vec![0x41u8; 120_000];
    let data2 = vec![0x42u8; 130_000];
    let f1 = src_dir.path().join("first.bin");
    let f2 = src_dir.path().join("second.bin");
    fs::write(&f1, &data1).unwrap();
    fs::write(&f2, &data2).unwrap();

    let send_out = run_cli(
        &[
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--no-qr",
            "--json",
        ],
        state_dir.path(),
        None,
    );
    assert!(send_out.status.success());
    let sv: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let share_url = sv["url"].as_str().unwrap();

    // Route receive through FaultProxy that drops connection after ~100 KiB (mid-download).
    let proxy = FaultProxy::start(relay.addr, 100_000);
    let proxy_url = share_url.replacen(&relay.base_url(), &proxy.base_url(), 1);
    let target = recv_dir.path().join("no_resume_bundle");
    let recv_out = run_cli(
        &[
            "receive",
            &proxy_url,
            "-o",
            target.to_str().unwrap(),
            "--no-batch",
            "--no-resume",
        ],
        state_dir.path(),
        None,
    );
    assert!(
        !recv_out.status.success(),
        "receive should fail on mid-download network error"
    );
    assert!(
        !target.exists(),
        "newly created bundle dir and all .part files must be cleaned up under --no-resume"
    );
    // Ensure zero .part files anywhere in recv_dir.
    for entry in fs::read_dir(recv_dir.path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            !name.ends_with(".part"),
            "unexpected leftover .part file: {name}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_rejects_symlink_target_dir_and_part_file() {
    let relay = TestRelay::start().await;
    let src_dir = TempDir::new().unwrap();
    let recv_dir = TempDir::new().unwrap();
    let state_dir = TempDir::new().unwrap();

    let f1 = src_dir.path().join("a.txt");
    let f2 = src_dir.path().join("b.txt");
    fs::write(&f1, b"alpha").unwrap();
    fs::write(&f2, b"beta").unwrap();

    // Helper to create symlinks cross-platform; skip gracefully on Windows without symlink privilege.
    let create_dir_symlink = |orig: &Path, link: &Path| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(orig, link)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_dir(orig, link)
        }
    };
    let create_file_symlink = |orig: &Path, link: &Path| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(orig, link)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(orig, link)
        }
    };

    // 1. Symlink target directory must be rejected.
    let real_dir = recv_dir.path().join("real_dir");
    fs::create_dir_all(&real_dir).unwrap();
    let link_dir = recv_dir.path().join("link_dir");
    if let Err(e) = create_dir_symlink(&real_dir, &link_dir) {
        #[cfg(windows)]
        {
            eprintln!("skipping symlink test on Windows without symlink privilege: {e}");
            return;
        }
        #[cfg(not(windows))]
        panic!("failed to create dir symlink: {e}");
    }

    let send1 = run_cli(
        &[
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--no-qr",
            "--json",
        ],
        state_dir.path(),
        None,
    );
    assert!(send1.status.success());
    let url1 = serde_json::from_slice::<Value>(&send1.stdout).unwrap()["url"]
        .as_str()
        .unwrap()
        .to_string();

    let res1 = run_cli(
        &["receive", &url1, "-o", link_dir.to_str().unwrap()],
        state_dir.path(),
        None,
    );
    assert!(
        !res1.status.success(),
        "symlink target_dir must be rejected"
    );
    let stderr1 = String::from_utf8_lossy(&res1.stderr);
    assert!(
        stderr1.to_ascii_lowercase().contains("symlink"),
        "expected symlink error, stderr={stderr1}"
    );
    assert!(
        fs::read_dir(&real_dir).unwrap().next().is_none(),
        "must not write any files through symlink target_dir"
    );

    // 2. Pre-existing symlink .part file must be rejected.
    let victim = recv_dir.path().join("victim.txt");
    fs::write(&victim, b"untouched").unwrap();
    let target_dir = recv_dir.path().join("part_symlink_dir");
    fs::create_dir_all(&target_dir).unwrap();
    let part_link = target_dir.join("a.txt.nulldrop.part");
    if let Err(e) = create_file_symlink(&victim, &part_link) {
        #[cfg(windows)]
        {
            eprintln!("skipping file symlink test on Windows without symlink privilege: {e}");
            return;
        }
        #[cfg(not(windows))]
        panic!("failed to create file symlink: {e}");
    }

    let send2 = run_cli(
        &[
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--no-qr",
            "--json",
        ],
        state_dir.path(),
        None,
    );
    assert!(send2.status.success());
    let url2 = serde_json::from_slice::<Value>(&send2.stdout).unwrap()["url"]
        .as_str()
        .unwrap()
        .to_string();

    let res2 = run_cli(
        &[
            "receive",
            &url2,
            "-o",
            target_dir.to_str().unwrap(),
            "--force",
        ],
        state_dir.path(),
        None,
    );
    assert!(
        !res2.status.success(),
        "symlink .part file must be rejected"
    );
    let stderr2 = String::from_utf8_lossy(&res2.stderr);
    assert!(
        stderr2.to_ascii_lowercase().contains("symlink"),
        "expected symlink error, stderr={stderr2}"
    );
    assert_eq!(
        fs::read(&victim).unwrap(),
        b"untouched",
        "symlink target file must not be overwritten"
    );
}
