//! Integration tests for Phase 05 Tor SOCKS5h transport and fail-closed rules.
//!
//! Uses an in-process `std::net`-only fake SOCKS5 server (no new crate, zero
//! sleeps, zero production test hooks) and the real `nulldrop` CLI binary
//! against an in-process `nulldrop-relay` with a real SQLite temp DB.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use nulldrop_relay::{build_router, AppState, RelayConfig, SystemClock};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");
const TEST_ONION_HOST: &str = "nulldropv3testaddressaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";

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
            pow_difficulty: 8,
            pow_adaptive_threshold: 10_000,
            pow_max_difficulty: 8,
            ..RelayConfig::default()
        };
        let clock: Arc<dyn nulldrop_relay::Clock> = Arc::new(SystemClock);
        let state = AppState::new(cfg, clock).expect("AppState::new");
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
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

#[derive(Debug, Clone)]
struct SocksConnectRecord {
    atyp: u8,
    host: String,
    port: u16,
}

/// Minimal RFC 1928 SOCKS5 server using `std::net` only.
/// Records every CONNECT `(atyp, host, port)` and tunnels accepted connections
/// to `upstream` (the in-process `nulldrop-relay`).
struct FakeSocks5Server {
    addr: SocketAddr,
    records: Arc<Mutex<Vec<SocksConnectRecord>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl FakeSocks5Server {
    fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake socks5");
        let addr = listener.local_addr().expect("socks5 local_addr");
        listener
            .set_nonblocking(true)
            .expect("socks5 set_nonblocking");

        let records = Arc::new(Mutex::new(Vec::new()));
        let records_bg = Arc::clone(&records);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let _ = client.set_nonblocking(false);
                        let recs = Arc::clone(&records_bg);
                        thread::spawn(move || {
                            let _ = handle_socks5_client(client, upstream, recs);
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
            records,
            stop,
            handle: Some(handle),
        }
    }

    fn records(&self) -> Vec<SocksConnectRecord> {
        self.records.lock().expect("records lock").clone()
    }
}

impl Drop for FakeSocks5Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_socks5_client(
    mut client: TcpStream,
    upstream: SocketAddr,
    records: Arc<Mutex<Vec<SocksConnectRecord>>>,
) -> io::Result<()> {
    // 1. Greeting: VER(1) | NMETHODS(1) | METHODS(NMETHODS)
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr)?;
    if hdr[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    client.read_exact(&mut methods)?;
    // Reply: VER=5, METHOD=0x00 (no auth)
    client.write_all(&[0x05, 0x00])?;
    client.flush()?;

    // 2. Request: VER(1) | CMD(1) | RSV(1) | ATYP(1) | DST.ADDR | DST.PORT(2)
    let mut req = [0u8; 4];
    client.read_exact(&mut req)?;
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        return Ok(());
    }
    let atyp = req[3];
    let host = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            client.read_exact(&mut b)?;
            format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len)?;
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain)?;
            String::from_utf8_lossy(&domain).to_string()
        }
        0x04 => {
            let mut b = [0u8; 16];
            client.read_exact(&mut b)?;
            format!("{b:x?}")
        }
        _ => {
            let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            return Ok(());
        }
    };
    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes)?;
    let port = u16::from_be_bytes(port_bytes);

    records
        .lock()
        .expect("records lock")
        .push(SocksConnectRecord { atyp, host, port });

    // Connect upstream to the real in-process relay and reply success.
    let mut up = TcpStream::connect(upstream)?;
    client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])?;
    client.flush()?;

    // Bidirectional tunnel
    let mut client_r = client.try_clone()?;
    let mut up_w = up.try_clone()?;
    let c2u = thread::spawn(move || {
        let _ = io::copy(&mut client_r, &mut up_w);
        let _ = up_w.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut up, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = c2u.join();
    Ok(())
}

/// Counting TCP listener that records any direct TCP connection attempts.
struct CountingListener {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl CountingListener {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind counting listener");
        let addr = listener.local_addr().expect("counting local_addr");
        listener.set_nonblocking(true).expect("set_nonblocking");
        let connections = Arc::new(AtomicUsize::new(0));
        let conns_bg = Arc::clone(&connections);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((_s, _)) => {
                        if !stop_bg.load(Ordering::SeqCst) {
                            conns_bg.fetch_add(1, Ordering::SeqCst);
                        }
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
            connections,
            stop,
            handle: Some(handle),
        }
    }

    fn count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for CountingListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn sha256_file(path: &Path) -> String {
    let mut f = File::open(path).expect("open");
    let mut h = Sha256::new();
    let mut buf = [0u8; 16_384];
    loop {
        let n = f.read(&mut buf).expect("read");
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    hex::encode(h.finalize())
}

fn write_sample(path: &Path, len: usize) -> String {
    let data: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
    let mut f = File::create(path).expect("create");
    f.write_all(&data).expect("write");
    hex::encode(Sha256::digest(&data))
}

fn run_cli_with_env(args: &[&str], state_dir: &Path, envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(CLI_BIN);
    cmd.args(args)
        .env("NULLDROP_STATE_DIR", state_dir)
        .env_remove("NULLDROP_HOST")
        .env_remove("NULLDROP_TOR_PROXY");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn nulldrop")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tor_onion_send_receive_cancel_roundtrip_uses_atyp_domain() {
    let relay = TestRelay::start().await;
    let socks = FakeSocks5Server::start(relay.addr);
    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("onion-sample.bin");
    let output = work.path().join("onion-received.bin");
    let expected_sha = write_sample(&input, 100_000);

    let onion_base = format!("http://{TEST_ONION_HOST}:8080");
    let proxy_bare = socks.addr.to_string();

    // 1. Send using --tor-proxy bare host:port (implies Tor mode without --tor).
    let send_out = run_cli_with_env(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &onion_base,
            "--tor-proxy",
            &proxy_bare,
            "--no-qr",
        ],
        state_dir.path(),
        &[],
    );
    assert!(
        send_out.status.success(),
        "onion send failed: {:?}, stderr={}",
        send_out.status,
        String::from_utf8_lossy(&send_out.stderr)
    );
    let send_stderr = String::from_utf8_lossy(&send_out.stderr);
    assert!(
        !send_stderr.contains("Warning: using cleartext http://"),
        ".onion host must NOT emit cleartext warning, got: {send_stderr}"
    );
    let share_url = String::from_utf8(send_out.stdout)
        .expect("utf8")
        .trim()
        .to_string();
    assert!(share_url.starts_with(&format!("{onion_base}/d/")));

    // 2. Receive using NULLDROP_TOR_PROXY env var (implies Tor mode without --tor).
    let proxy_url = format!("socks5h://{}", socks.addr);
    let recv_out = run_cli_with_env(
        &["receive", &share_url, "-o", output.to_str().expect("utf8")],
        state_dir.path(),
        &[("NULLDROP_TOR_PROXY", &proxy_url)],
    );
    assert!(
        recv_out.status.success(),
        "onion receive failed: {:?}, stderr={}",
        recv_out.status,
        String::from_utf8_lossy(&recv_out.stderr)
    );
    assert_eq!(sha256_file(&output), expected_sha);

    // 3. Send a second drop and cancel it via --tor --tor-proxy.
    let send2 = run_cli_with_env(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &onion_base,
            "--tor",
            "--tor-proxy",
            &proxy_url,
            "--no-qr",
        ],
        state_dir.path(),
        &[],
    );
    assert!(send2.status.success());
    let share_url2 = String::from_utf8(send2.stdout)
        .expect("utf8")
        .trim()
        .to_string();

    let cancel_out = run_cli_with_env(
        &["cancel", &share_url2, "--tor-proxy", &proxy_url],
        state_dir.path(),
        &[],
    );
    assert!(
        cancel_out.status.success(),
        "onion cancel failed: {:?}, stderr={}",
        cancel_out.status,
        String::from_utf8_lossy(&cancel_out.stderr)
    );

    // Assert every SOCKS5 CONNECT used ATYP=0x03 (domain resolution over proxy) for the .onion host.
    let recs = socks.records();
    assert!(!recs.is_empty(), "expected SOCKS5 CONNECT records");
    for rec in &recs {
        assert_eq!(
            rec.atyp, 0x03,
            "expected ATYP=0x03 (socks5h remote DNS), got {rec:?}"
        );
        assert_eq!(rec.host, TEST_ONION_HOST);
        assert_eq!(rec.port, 8080);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tor_clearnet_hostname_uses_atyp_domain_and_warns_cleartext() {
    let relay = TestRelay::start().await;
    let socks = FakeSocks5Server::start(relay.addr);
    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("clearnet.bin");
    write_sample(&input, 1024);

    let proxy_url = format!("socks5h://{}", socks.addr);
    let send_out = run_cli_with_env(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            "http://relay.example.test:8080",
            "--tor-proxy",
            &proxy_url,
            "--no-qr",
        ],
        state_dir.path(),
        &[],
    );
    assert!(
        send_out.status.success(),
        "clearnet tor send failed: {:?}, stderr={}",
        send_out.status,
        String::from_utf8_lossy(&send_out.stderr)
    );
    let stderr = String::from_utf8_lossy(&send_out.stderr);
    assert!(
        stderr.contains("Warning: using cleartext http://"),
        "expected cleartext warning for non-.onion http://, got: {stderr}"
    );

    let recs = socks.records();
    assert!(!recs.is_empty());
    for rec in &recs {
        assert_eq!(rec.atyp, 0x03, "expected ATYP=0x03 for clearnet hostname");
        assert_eq!(rec.host, "relay.example.test");
        assert_eq!(rec.port, 8080);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tor_fail_closed_closed_proxy_port_exits_3_with_zero_direct_relay_connections() {
    // Obtain a guaranteed-closed local port by binding and dropping immediately.
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        l.local_addr().expect("addr").port()
    };
    let closed_proxy = format!("socks5h://127.0.0.1:{closed_port}");
    let counting_relay = CountingListener::start();
    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("failclosed.bin");
    write_sample(&input, 512);

    let out = run_cli_with_env(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &format!("http://{}", counting_relay.addr),
            "--tor-proxy",
            &closed_proxy,
            "--no-qr",
        ],
        state_dir.path(),
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(3),
        "expected exit 3 when Tor proxy unreachable, got {:?}, stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Tor proxy unreachable") && stderr.contains(&closed_proxy),
        "expected 'Tor proxy unreachable' naming proxy address, got: {stderr}"
    );
    assert_eq!(
        counting_relay.count(),
        0,
        "fail-closed violated: direct TCP connection attempted to relay!"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onion_without_tor_exits_2_with_zero_connections_and_ignores_ambient_proxy() {
    let counting_proxy = CountingListener::start();
    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("onion-no-tor.bin");
    write_sample(&input, 256);

    let ambient = format!("socks5h://{}", counting_proxy.addr);
    let ambient_envs = [
        ("HTTP_PROXY", ambient.as_str()),
        ("HTTPS_PROXY", ambient.as_str()),
        ("ALL_PROXY", ambient.as_str()),
    ];

    // send
    let out_send = run_cli_with_env(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &format!("http://{TEST_ONION_HOST}"),
            "--no-qr",
        ],
        state_dir.path(),
        &ambient_envs,
    );
    assert_eq!(out_send.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_send.stderr).contains("*.onion URLs require Tor (--tor)"));

    // receive
    let onion_url = format!(
        "http://{TEST_ONION_HOST}/d/AAAAAAAAAAAAAAAAAAAAAA#QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI"
    );
    let out_recv = run_cli_with_env(&["receive", &onion_url], state_dir.path(), &ambient_envs);
    assert_eq!(out_recv.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_recv.stderr).contains("*.onion URLs require Tor (--tor)"));

    // cancel
    let out_cancel = run_cli_with_env(&["cancel", &onion_url], state_dir.path(), &ambient_envs);
    assert_eq!(out_cancel.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out_cancel.stderr).contains("*.onion URLs require Tor (--tor)")
    );

    // trailing-dot .onion FQDN without Tor must also exit 2 with zero connections
    let out_send_fqdn = run_cli_with_env(
        &[
            "send",
            input.to_str().expect("utf8"),
            "--host",
            &format!("http://{TEST_ONION_HOST}."),
            "--no-qr",
        ],
        state_dir.path(),
        &ambient_envs,
    );
    assert_eq!(out_send_fqdn.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out_send_fqdn.stderr).contains("*.onion URLs require Tor (--tor)")
    );

    let onion_fqdn_url = format!(
        "http://{TEST_ONION_HOST}./d/AAAAAAAAAAAAAAAAAAAAAA#QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI"
    );
    let out_recv_fqdn = run_cli_with_env(
        &["receive", &onion_fqdn_url],
        state_dir.path(),
        &ambient_envs,
    );
    assert_eq!(out_recv_fqdn.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out_recv_fqdn.stderr).contains("*.onion URLs require Tor (--tor)")
    );

    assert_eq!(
        counting_proxy.count(),
        0,
        "ambient proxy or network connection must not be touched"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tor_rejects_non_socks5h_schemes_with_exit_2() {
    let counting = CountingListener::start();
    let work = TempDir::new().expect("work dir");
    let state_dir = TempDir::new().expect("state dir");
    let input = work.path().join("bad-scheme.bin");
    write_sample(&input, 64);

    for bad_proxy in [
        format!("socks5://{}", counting.addr),
        format!("http://{}", counting.addr),
        format!("https://{}", counting.addr),
        format!("socks4://{}", counting.addr),
    ] {
        let out = run_cli_with_env(
            &[
                "send",
                input.to_str().expect("utf8"),
                "--tor-proxy",
                &bad_proxy,
                "--no-qr",
            ],
            state_dir.path(),
            &[],
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for --tor-proxy {bad_proxy}, got {:?}",
            out.status
        );

        let out_env = run_cli_with_env(
            &["send", input.to_str().expect("utf8"), "--no-qr"],
            state_dir.path(),
            &[("NULLDROP_TOR_PROXY", &bad_proxy)],
        );
        assert_eq!(
            out_env.status.code(),
            Some(2),
            "expected exit 2 for NULLDROP_TOR_PROXY={bad_proxy}, got {:?}",
            out_env.status
        );
    }

    assert_eq!(counting.count(), 0);
}
