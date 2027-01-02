//! Integration tests for Phase 25B blind quota credits (`nulldrop credits` & `send --credits`).
//!
//! Spawns the real `nulldrop` binary (`CARGO_BIN_EXE_nulldrop`) against an
//! in-process `nulldrop-relay` (real SQLite temp DB) and an in-process
//! `nulldrop-vending` (`demo` provider) sharing an Ed25519 keypair.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nulldrop_license::{der_to_pem, generate_keypair};
use nulldrop_relay::{build_router as build_relay_router, AppState, RelayConfig, SystemClock};
use nulldrop_vending::config::{default_tiers, ProviderKind, VendingConfig};
use nulldrop_vending::handlers::build_router as build_vending_router;
use serde_json::Value;
use tempfile::TempDir;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");

struct TestRelay {
    addr: SocketAddr,
    _data_dir: TempDir,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl TestRelay {
    async fn start(ed_pubkey: [u8; 32]) -> Self {
        let data_dir = TempDir::new().expect("temp relay data dir");
        let cfg = RelayConfig {
            data_dir: data_dir.path().to_path_buf(),
            pow_difficulty: 4,
            disable_ip_rate_limit: true,
            license_pubkey: Some(ed_pubkey),
            licensed_max_drop_bytes: 10 * 1024 * 1024 * 1024,
            ..RelayConfig::default()
        };
        cfg.validate().expect("valid relay config");
        let clock: Arc<dyn nulldrop_relay::Clock> = Arc::new(SystemClock);
        let state = AppState::new(cfg, clock).expect("relay AppState::new");
        let router = build_relay_router(state);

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

struct TestVending {
    addr: SocketAddr,
    _data_dir: TempDir,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl TestVending {
    async fn start(ed_priv_der: &[u8], public_url: &str) -> Self {
        let data_dir = TempDir::new().expect("temp vending data dir");
        let priv_pem = der_to_pem("PRIVATE KEY", ed_priv_der);
        let priv_path = data_dir.path().join("privkey.pem");
        fs::write(&priv_path, priv_pem.as_bytes()).expect("write vending privkey");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind vending");
        let addr = listener.local_addr().expect("vending local_addr");

        let cfg = VendingConfig {
            bind: addr.to_string(),
            data_dir: data_dir.path().to_path_buf(),
            privkey_path: priv_path,
            provider: ProviderKind::Demo,
            public_url: public_url.to_string(),
            tiers: default_tiers(),
            order_ttl_secs: 3600,
            trust_proxy: false,
            btcpay_url: None,
            btcpay_store_id: None,
            btcpay_api_key: None,
            btcpay_webhook_secret: None,
        };
        let state = nulldrop_vending::build_state(cfg).expect("vending build_state");
        let router = build_vending_router(state);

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

impl Drop for TestVending {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn http_post(addr: SocketAddr, path: &str, json_body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect test server");
    let body = json_body.unwrap_or("");
    let req = if json_body.is_some() {
        format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    } else {
        format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    };
    stream
        .write_all(req.as_bytes())
        .expect("write http request");
    stream.flush().expect("flush http request");

    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read http response");
    let (head, resp_body) = raw
        .split_once("\r\n\r\n")
        .expect("valid HTTP response separator");
    let status_line = head.lines().next().expect("HTTP status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    (status, resp_body.to_string())
}

fn run_cli(args: &[&str], state_dir: &Path) -> Output {
    Command::new(CLI_BIN)
        .args(args)
        .env("NULLDROP_STATE_DIR", state_dir)
        .env_remove("NULLDROP_HOST")
        .env_remove("NULLDROP_CREDITS_WALLET")
        .env_remove("NULLDROP_LICENSE_PUBKEY")
        .output()
        .expect("spawn nulldrop")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credits_buy_claim_balance_send_receive_and_credit_used_halt() {
    let (ed_priv_der, ed_pubkey) = generate_keypair().expect("ed25519 keygen");
    let pub_b64 = URL_SAFE_NO_PAD.encode(ed_pubkey);
    let relay = TestRelay::start(ed_pubkey).await;
    let vending = TestVending::start(&ed_priv_der, &relay.base_url()).await;

    let tmp = TempDir::new().expect("temp dir");
    let state_dir = tmp.path().join("state");
    let wallet_path = tmp.path().join("wallet.ndcredits");
    let pubkey_arg = format!("--pubkey={pub_b64}");

    // 1. `nulldrop credits buy` -> reads invoice_id from stderr while polling -> settles via /buy/demo-settle/<id>
    let mut buy_child = Command::new(CLI_BIN)
        .args([
            "--host",
            &relay.base_url(),
            "--no-tor",
            "--json",
            "credits",
            "buy",
            "--vending-url",
            &format!("{}/buy", vending.base_url()),
            "--tier",
            "plus",
            "--wallet",
            wallet_path.to_str().unwrap(),
            &pubkey_arg,
        ])
        .env("NULLDROP_STATE_DIR", &state_dir)
        .env_remove("NULLDROP_HOST")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn credits buy");

    let stderr_pipe = buy_child.stderr.take().expect("stderr pipe");
    let mut stderr_reader = BufReader::new(stderr_pipe);
    let mut invoice_id = String::new();
    let mut checkout_url = String::new();
    let mut stderr_lines = Vec::new();
    let mut line = String::new();
    while stderr_reader.read_line(&mut line).expect("read stderr") > 0 {
        let trimmed = line.trim().to_string();
        if let Some(id) = trimmed.strip_prefix("invoice_id: ") {
            invoice_id = id.trim().to_string();
        } else if let Some(url) = trimmed.strip_prefix("checkout_url: ") {
            checkout_url = url.trim().to_string();
            stderr_lines.push(trimmed);
            break;
        }
        stderr_lines.push(trimmed);
        line.clear();
    }
    assert!(
        invoice_id.starts_with("demo_"),
        "expected invoice_id on stderr before polling, got lines: {stderr_lines:?}"
    );
    assert!(
        checkout_url.starts_with(&vending.base_url()),
        "expected absolute clickable checkout_url starting with {}, got: {checkout_url}",
        vending.base_url()
    );

    let (settle_status, _) = http_post(
        vending.addr,
        &format!("/buy/demo-settle/{invoice_id}"),
        None,
    );
    assert_eq!(settle_status, 200);

    // Drain remaining stderr on background thread so child never blocks on pipe buffer
    let stderr_drain = std::thread::spawn(move || {
        let mut rest = String::new();
        let _ = stderr_reader.read_to_string(&mut rest);
        rest
    });

    let buy_out = buy_child.wait_with_output().expect("wait credits buy");
    let rest_stderr = stderr_drain.join().unwrap_or_default();
    assert!(
        buy_out.status.success(),
        "credits buy failed: stdout={} stderr={rest_stderr}",
        String::from_utf8_lossy(&buy_out.stdout)
    );
    let buy_json: Value = serde_json::from_slice(&buy_out.stdout).expect("parse buy json");
    assert_eq!(buy_json["ok"], true);
    assert_eq!(buy_json["tier"], "plus");
    assert_eq!(buy_json["credits_added"], 20);
    assert_eq!(buy_json["total_credits"], 20);
    assert_eq!(buy_json["gib_30d"], 5.0);
    assert_eq!(buy_json["gib_90d"], 2.5);

    // Verify 0600 wallet permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&wallet_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "wallet must have 0600 permissions");
    }

    // 2. `nulldrop credits balance` (100% offline, zero network flags/args)
    let bal_out = run_cli(
        &[
            "--json",
            "credits",
            "balance",
            "--wallet",
            wallet_path.to_str().unwrap(),
        ],
        &state_dir,
    );
    assert!(bal_out.status.success());
    let bal_json: Value = serde_json::from_slice(&bal_out.stdout).expect("parse balance json");
    assert_eq!(bal_json["active_credits"], 20);
    assert_eq!(bal_json["gib_30d"], 5.0);
    assert_eq!(bal_json["gib_90d"], 2.5);

    // 3. `nulldrop credits claim --secret-stdin` on a separately created & settled order
    let (co_status, co_body) = http_post(vending.addr, "/buy/checkout", Some(r#"{"tier":"plus"}"#));
    assert_eq!(co_status, 200);
    let co_json: Value = serde_json::from_str(&co_body).unwrap();
    let inv2 = co_json["data"]["invoice_id"].as_str().unwrap().to_string();
    let sec2 = co_json["data"]["claim_secret"]
        .as_str()
        .unwrap()
        .to_string();
    let (s2, _) = http_post(vending.addr, &format!("/buy/demo-settle/{inv2}"), None);
    assert_eq!(s2, 200);

    let wallet2_path = tmp.path().join("wallet2.ndcredits");
    let mut claim_child = Command::new(CLI_BIN)
        .args([
            "--no-tor",
            "--json",
            "credits",
            "claim",
            "--vending-url",
            &vending.base_url(),
            "--invoice",
            &inv2,
            "--secret-stdin",
            "--wallet",
            wallet2_path.to_str().unwrap(),
            &pubkey_arg,
        ])
        .env("NULLDROP_STATE_DIR", &state_dir)
        .env_remove("NULLDROP_HOST")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn credits claim");
    claim_child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{sec2}\n").as_bytes())
        .unwrap();
    let claim_out = claim_child.wait_with_output().expect("wait credits claim");
    assert!(
        claim_out.status.success(),
        "credits claim failed: {}",
        String::from_utf8_lossy(&claim_out.stderr)
    );
    let claim_json: Value = serde_json::from_slice(&claim_out.stdout).unwrap();
    assert_eq!(claim_json["credits_added"], 20);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode2 = fs::metadata(&wallet2_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode2, 0o600, "claimed wallet must have 0600 permissions");
    }

    // Back up wallet_path BEFORE spending so we can test 403 CREDIT_USED replay later
    let stale_wallet_copy = tmp.path().join("wallet_stale_copy.ndcredits");
    fs::copy(&wallet_path, &stale_wallet_copy).unwrap();

    // 4. `send --credits` Drop 1 using default wallet via NULLDROP_CREDITS_WALLET
    let file1 = tmp.path().join("drop1.bin");
    let data1 = b"phase 25b blind credit drop 1 payload".repeat(2500);
    fs::write(&file1, &data1).unwrap();

    let send1_out = Command::new(CLI_BIN)
        .args([
            "--host",
            &relay.base_url(),
            "--no-tor",
            "--json",
            "send",
            file1.to_str().unwrap(),
            "--credits",
            "--no-qr",
        ])
        .env("NULLDROP_STATE_DIR", &state_dir)
        .env("NULLDROP_CREDITS_WALLET", &wallet_path)
        .env_remove("NULLDROP_HOST")
        .output()
        .expect("run send1");
    assert!(
        send1_out.status.success(),
        "send1 failed: {}",
        String::from_utf8_lossy(&send1_out.stderr)
    );
    let send1_json: Value = serde_json::from_slice(&send1_out.stdout).unwrap();
    assert_eq!(send1_json["ok"], true);
    assert_eq!(send1_json["licensed"], true);
    assert_eq!(send1_json["tier"], "credits");
    let url1 = send1_json["url"].as_str().unwrap().to_string();

    // Verify remaining balance is 19
    let bal1_out = run_cli(
        &[
            "--json",
            "credits",
            "balance",
            "--wallet",
            wallet_path.to_str().unwrap(),
        ],
        &state_dir,
    );
    assert!(bal1_out.status.success());
    let bal1_json: Value = serde_json::from_slice(&bal1_out.stdout).unwrap();
    assert_eq!(bal1_json["active_credits"], 19);

    // 5. `send --credits-file` Drop 2
    let file2 = tmp.path().join("drop2.bin");
    let data2 = b"phase 25b blind credit drop 2 payload".repeat(3000);
    fs::write(&file2, &data2).unwrap();

    let send2_out = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "--json",
            "send",
            file2.to_str().unwrap(),
            "--credits-file",
            wallet_path.to_str().unwrap(),
            "--no-qr",
        ],
        &state_dir,
    );
    assert!(
        send2_out.status.success(),
        "send2 failed: {}",
        String::from_utf8_lossy(&send2_out.stderr)
    );
    let send2_json: Value = serde_json::from_slice(&send2_out.stdout).unwrap();
    let url2 = send2_json["url"].as_str().unwrap().to_string();

    // Verify remaining balance is 18
    let bal2_out = run_cli(
        &[
            "--json",
            "credits",
            "balance",
            "--wallet",
            wallet_path.to_str().unwrap(),
        ],
        &state_dir,
    );
    let bal2_json: Value = serde_json::from_slice(&bal2_out.stdout).unwrap();
    assert_eq!(bal2_json["active_credits"], 18);

    // 6. Receive both drops and verify byte-for-byte match
    let out1 = tmp.path().join("recv1.bin");
    let out2 = tmp.path().join("recv2.bin");
    let recv1 = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "receive",
            &url1,
            "-o",
            out1.to_str().unwrap(),
        ],
        &state_dir,
    );
    assert!(
        recv1.status.success(),
        "recv1 failed: {}",
        String::from_utf8_lossy(&recv1.stderr)
    );
    assert_eq!(fs::read(&out1).unwrap(), data1);

    let recv2 = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "receive",
            &url2,
            "-o",
            out2.to_str().unwrap(),
        ],
        &state_dir,
    );
    assert!(
        recv2.status.success(),
        "recv2 failed: {}",
        String::from_utf8_lossy(&recv2.stderr)
    );
    assert_eq!(fs::read(&out2).unwrap(), data2);

    // 7. 403 CREDIT_USED halts immediately without probing subsequent unspent credits
    let file3 = tmp.path().join("drop3.bin");
    fs::write(&file3, b"should halt on spent token").unwrap();

    let replay_out = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "send",
            file3.to_str().unwrap(),
            "--credits-file",
            stale_wallet_copy.to_str().unwrap(),
            "--no-qr",
        ],
        &state_dir,
    );
    assert_eq!(replay_out.status.code(), Some(2));
    let replay_stderr = String::from_utf8_lossy(&replay_out.stderr);
    assert!(
        replay_stderr.contains("CREDIT_USED"),
        "expected CREDIT_USED error, got: {replay_stderr}"
    );
    assert!(
        replay_stderr.contains("auto-skipping") || replay_stderr.contains("Tor"),
        "expected privacy warning in stderr, got: {replay_stderr}"
    );

    // Confirm stale_wallet_copy still holds all 20 lines (not mutated) and unspent token #3
    // (index 2, since #0 and #1 were spent by Drop 1 and Drop 2) is STILL unspent on relay!
    let stale_contents = fs::read_to_string(&stale_wallet_copy).unwrap();
    let stale_tokens: Vec<&str> = stale_contents
        .lines()
        .filter(|l| l.starts_with("ndc1."))
        .collect();
    assert_eq!(stale_tokens.len(), 20);
    let cert_line = stale_contents
        .lines()
        .find(|l| l.starts_with("# epoch_cert:"))
        .expect("epoch_cert line");
    let single_unspent_wallet = tmp.path().join("single_unspent.ndcredits");
    let mut f = File::create(&single_unspent_wallet).unwrap();
    writeln!(f, "# NullDrop Quota Credits").unwrap();
    writeln!(f, "{cert_line}").unwrap();
    writeln!(f, "{}", stale_tokens[2]).unwrap();
    drop(f);

    let probe_check = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "--json",
            "send",
            file3.to_str().unwrap(),
            "--credits-file",
            single_unspent_wallet.to_str().unwrap(),
            "--no-qr",
        ],
        &state_dir,
    );
    assert!(
        probe_check.status.success(),
        "token #3 must NOT have been probed/burned during CREDIT_USED halt: {}",
        String::from_utf8_lossy(&probe_check.stderr)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credits_long_ttl_uses_2x_multiplier_and_rejects_insufficient_balance() {
    let (ed_priv_der, ed_pubkey) = generate_keypair().expect("ed25519 keygen");
    let pub_b64 = URL_SAFE_NO_PAD.encode(ed_pubkey);
    let relay = TestRelay::start(ed_pubkey).await;
    let vending = TestVending::start(&ed_priv_der, &relay.base_url()).await;

    let tmp = TempDir::new().expect("temp dir");
    let state_dir = tmp.path().join("state");
    let wallet_path = tmp.path().join("wallet.ndcredits");

    let (co_status, co_body) = http_post(vending.addr, "/buy/checkout", Some(r#"{"tier":"plus"}"#));
    assert_eq!(co_status, 200);
    let co_json: Value = serde_json::from_str(&co_body).unwrap();
    let inv = co_json["data"]["invoice_id"].as_str().unwrap().to_string();
    let sec = co_json["data"]["claim_secret"]
        .as_str()
        .unwrap()
        .to_string();
    let (s, _) = http_post(vending.addr, &format!("/buy/demo-settle/{inv}"), None);
    assert_eq!(s, 200);

    let pubkey_arg = format!("--pubkey={pub_b64}");
    let claim_out = run_cli(
        &[
            "--no-tor",
            "credits",
            "claim",
            "--vending-url",
            &vending.base_url(),
            "--invoice",
            &inv,
            "--secret",
            &sec,
            "--wallet",
            wallet_path.to_str().unwrap(),
            &pubkey_arg,
        ],
        &state_dir,
    );
    assert!(
        claim_out.status.success(),
        "claim stderr: {}",
        String::from_utf8_lossy(&claim_out.stderr)
    );

    // 1. Send with --ttl 90d consumes 2 credits (20 -> 18)
    let file = tmp.path().join("long_ttl.bin");
    fs::write(&file, b"90d credit drop").unwrap();
    let send_90d = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "--json",
            "send",
            file.to_str().unwrap(),
            "--credits-file",
            wallet_path.to_str().unwrap(),
            "--ttl",
            "90d",
            "--no-qr",
        ],
        &state_dir,
    );
    assert!(
        send_90d.status.success(),
        "send 90d failed: {}",
        String::from_utf8_lossy(&send_90d.stderr)
    );

    let bal_out = run_cli(
        &[
            "--json",
            "credits",
            "balance",
            "--wallet",
            wallet_path.to_str().unwrap(),
        ],
        &state_dir,
    );
    let bal_json: Value = serde_json::from_slice(&bal_out.stdout).unwrap();
    assert_eq!(bal_json["active_credits"], 18);

    // 2. Wallet with only 1 credit attempting --ttl 90d fails upfront before PoW/drop creation
    let one_credit_wallet = tmp.path().join("one.ndcredits");
    let full_text = fs::read_to_string(&wallet_path).unwrap();
    let cert_line = full_text
        .lines()
        .find(|l| l.starts_with("# epoch_cert:"))
        .unwrap();
    let first_tok = full_text.lines().find(|l| l.starts_with("ndc1.")).unwrap();
    fs::write(
        &one_credit_wallet,
        format!("# NullDrop Quota Credits\n{cert_line}\n{first_tok}\n"),
    )
    .unwrap();

    let insuf = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "send",
            file.to_str().unwrap(),
            "--credits-file",
            one_credit_wallet.to_str().unwrap(),
            "--ttl",
            "90d",
            "--no-qr",
        ],
        &state_dir,
    );
    assert_eq!(insuf.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&insuf.stderr).contains("insufficient credits"));
}

#[derive(Clone, Default)]
struct MockOddResumeRelayState {
    attached_count: Arc<Mutex<u32>>,
    attach_batches: Arc<Mutex<Vec<usize>>>,
    fail_next_attach: Arc<Mutex<bool>>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credits_odd_attached_90d_resume_requests_only_remaining_one_credit() {
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::{get, post, put};
    use axum::{Json, Router};
    use serde_json::json;

    let state = MockOddResumeRelayState::default();
    let app = Router::new()
        .route(
            "/v1/capabilities",
            get(|| async {
                Json(json!({
                    "data": {
                        "require_license": false,
                        "free_max_ttl_secs": 172_800u64,
                        "licensed_max_ttl_secs": 7_776_000u64,
                        "max_drop_bytes": 1024u64,
                        "max_total_bytes": 10_737_418_240u64,
                        "max_batch_chunks": 1u32,
                        "credits_enabled": true,
                        "credit_unit_bytes": 65_536u64,
                        "max_credits_per_drop": 200u32,
                        "credit_ttl_long_multiplier": 2u32
                    },
                    "error": null,
                    "meta": {}
                }))
            }),
        )
        .route(
            "/v1/credits/epochs",
            get(|| async {
                Json(json!({
                    "data": {
                        "epochs": [{
                            "kid": "2099-01",
                            "spki_sha256": "aa".repeat(32),
                            "expires_at": "2099-04-01T00:00:00Z"
                        }]
                    },
                    "error": null,
                    "meta": {}
                }))
            }),
        )
        .route(
            "/v1/pow/challenge",
            post(|| async {
                Json(json!({
                    "data": {
                        "nonce": "00".repeat(32),
                        "difficulty": 0u8,
                        "expires_at": "2099-01-01T00:00:00Z"
                    },
                    "error": null,
                    "meta": {}
                }))
            }),
        )
        .route(
            "/v1/drops",
            post(|State(st): State<MockOddResumeRelayState>, Json(body): Json<Value>| async move {
                let credits_len = body["credits"].as_array().map(|a| a.len()).unwrap_or(0) as u32;
                *st.attached_count.lock().unwrap() = credits_len;
                Json(json!({
                    "data": {
                        "drop_id": "AAAAAAAAAAAAAAAAAAAAAA",
                        "expires_at": "2099-04-01T00:00:00Z",
                        "max_batch_chunks": 1u32,
                        "licensed": true,
                        "tier": "credits"
                    },
                    "error": null,
                    "meta": {}
                }))
            }),
        )
        .route(
            "/v1/drops/:id/credits",
            post(|State(st): State<MockOddResumeRelayState>, Json(body): Json<Value>| async move {
                let batch_len = body["credits"].as_array().map(|a| a.len()).unwrap_or(0);
                let mut attached = st.attached_count.lock().unwrap();
                let mut fail_next = st.fail_next_attach.lock().unwrap();
                if *attached >= 3 && *fail_next {
                    *fail_next = false;
                    return (
                        StatusCode::PAYMENT_REQUIRED,
                        Json(json!({
                            "data": null,
                            "error": { "code": "TRANSIENT_HALT", "message": "halt before 4th credit" },
                            "meta": {}
                        })),
                    );
                }
                st.attach_batches.lock().unwrap().push(batch_len);
                *attached += batch_len as u32;
                let max_drop_bytes = if *attached >= 4 { 136_192u64 } else { 70_144u64 };
                (
                    StatusCode::OK,
                    Json(json!({
                        "data": {
                            "credits_attached": *attached,
                            "max_drop_bytes": max_drop_bytes
                        },
                        "error": null,
                        "meta": {}
                    })),
                )
            }),
        )
        .route(
            "/v1/drops/:id/chunks/:idx",
            put(|| async {
                Json(json!({
                    "data": { "index": 0u32, "bytes": 0u64, "finalized": true },
                    "error": null,
                    "meta": {}
                }))
            }),
        )
        .with_state(state.clone());

    *state.fail_next_attach.lock().unwrap() = true;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock relay");
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });
    let base_url = format!("http://{addr}");

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let wallet_path = tmp.path().join("odd_resume.ndcredits");
    let mk_tok = |kid: &str, fill: u8| {
        format!(
            "ndc1.{kid}.{}.{}",
            URL_SAFE_NO_PAD.encode([fill; 64]),
            URL_SAFE_NO_PAD.encode([fill.wrapping_add(1); 256])
        )
    };
    let mk_cert = |kid: &str| {
        format!(
            "ndec1.{}.{}",
            URL_SAFE_NO_PAD.encode(format!(r#"{{"v":1,"kid":"{kid}"}}"#).as_bytes()),
            URL_SAFE_NO_PAD.encode([0x55u8; 64])
        )
    };
    fs::write(
        &wallet_path,
        format!(
            "# NullDrop Quota Credits\n# epoch_cert:2099-02:{}\n# epoch_cert:2099-03:{}\n{}\n{}\n{}\n{}\n",
            mk_cert("2099-02"),
            mk_cert("2099-03"),
            mk_tok("2099-01", 0x11),
            mk_tok("2099-01", 0x12),
            mk_tok("2099-02", 0x21),
            mk_tok("2099-03", 0x31),
        ),
    )
    .unwrap();

    // 72,000 bytes -> actual wire > 72,000 > 70,144 (1 unit of 65,536) -> requires 2 units = 4 credits at 90d (2x)
    let file = tmp.path().join("odd_resume.bin");
    fs::write(&file, vec![0x7au8; 72_000]).unwrap();

    // Run 1: attaches 2 initial + 1 unpinned (credits_attached = 3), then halts on 2nd unpinned batch
    let run1 = run_cli(
        &[
            "--host",
            &base_url,
            "--no-tor",
            "send",
            file.to_str().unwrap(),
            "--credits-file",
            wallet_path.to_str().unwrap(),
            "--ttl",
            "90d",
            "--no-qr",
        ],
        &state_dir,
    );
    assert!(
        !run1.status.success(),
        "run1 must halt on simulated 402 before 4th credit"
    );

    // Wallet must have exactly 1 credit left (2099-03) and UploadState must record credits_attached=3
    let bal_mid = run_cli(
        &[
            "--json",
            "credits",
            "balance",
            "--wallet",
            wallet_path.to_str().unwrap(),
        ],
        &state_dir,
    );
    let bal_mid_json: Value = serde_json::from_slice(&bal_mid.stdout).unwrap();
    assert_eq!(bal_mid_json["active_credits"], 1);

    let state_files: Vec<PathBuf> = fs::read_dir(&state_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|d| d.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    assert_eq!(state_files.len(), 1);
    let saved_state: Value = serde_json::from_slice(&fs::read(&state_files[0]).unwrap()).unwrap();
    assert_eq!(saved_state["credits_attached"], 3);
    assert_eq!(saved_state["ttl_multiplier"], 2);
    assert!(saved_state["in_flight_credits"].is_null());

    // Run 2: resumes with odd credits_attached=3 and 1 remaining credit in wallet -> must request only 1 credit
    let run2 = run_cli(
        &[
            "--host",
            &base_url,
            "--no-tor",
            "--json",
            "send",
            file.to_str().unwrap(),
            "--credits-file",
            wallet_path.to_str().unwrap(),
            "--ttl",
            "90d",
            "--no-qr",
        ],
        &state_dir,
    );
    assert!(
        run2.status.success(),
        "odd-credits resume must succeed with 1 remaining credit; stderr: {}",
        String::from_utf8_lossy(&run2.stderr)
    );
    assert_eq!(*state.attach_batches.lock().unwrap(), vec![1, 1]);
    assert_eq!(*state.attached_count.lock().unwrap(), 4);

    let _ = tx.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credits_wallet_in_preexisting_dir_and_temp_dir_preserves_dir_mode() {
    let (ed_priv_der, ed_pubkey) = generate_keypair().expect("ed25519 keygen");
    let pub_b64 = URL_SAFE_NO_PAD.encode(ed_pubkey);
    let relay = TestRelay::start(ed_pubkey).await;
    let vending = TestVending::start(&ed_priv_der, &relay.base_url()).await;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let preexisting_dir = tmp.path().join("shared_dir");
    fs::create_dir(&preexisting_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&preexisting_dir, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let wallet_path = preexisting_dir.join("custom.ndcredits");
    let (co_status, co_body) = http_post(vending.addr, "/buy/checkout", Some(r#"{"tier":"plus"}"#));
    assert_eq!(co_status, 200);
    let co_json: Value = serde_json::from_str(&co_body).unwrap();
    let inv = co_json["data"]["invoice_id"].as_str().unwrap().to_string();
    let sec = co_json["data"]["claim_secret"]
        .as_str()
        .unwrap()
        .to_string();
    let (s, _) = http_post(vending.addr, &format!("/buy/demo-settle/{inv}"), None);
    assert_eq!(s, 200);

    let pubkey_arg = format!("--pubkey={pub_b64}");
    let claim_out = run_cli(
        &[
            "--no-tor",
            "credits",
            "claim",
            "--vending-url",
            &vending.base_url(),
            "--invoice",
            &inv,
            "--secret",
            &sec,
            "--wallet",
            wallet_path.to_str().unwrap(),
            &pubkey_arg,
        ],
        &state_dir,
    );
    assert!(
        claim_out.status.success(),
        "claim into pre-existing 0755 dir failed: {}",
        String::from_utf8_lossy(&claim_out.stderr)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&preexisting_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&wallet_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            dir_mode, 0o755,
            "pre-existing directory permissions must NOT be altered to 0700"
        );
        assert_eq!(file_mode, 0o600, "wallet file must remain 0600");
    }

    let bal_out = run_cli(
        &[
            "--json",
            "credits",
            "balance",
            "--wallet",
            wallet_path.to_str().unwrap(),
        ],
        &state_dir,
    );
    assert!(bal_out.status.success());

    let payload = tmp.path().join("preexisting_send.bin");
    fs::write(&payload, b"send from preexisting 0755 wallet dir").unwrap();
    let send_out = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "--json",
            "send",
            payload.to_str().unwrap(),
            "--credits-file",
            wallet_path.to_str().unwrap(),
            "--no-qr",
        ],
        &state_dir,
    );
    assert!(
        send_out.status.success(),
        "send from preexisting dir failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );

    // Also test a wallet directly inside std::env::temp_dir() (/tmp)
    struct TempWalletGuard(PathBuf);
    impl Drop for TempWalletGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let tmp_wallet = TempWalletGuard(std::env::temp_dir().join(format!(
        "nulldrop-test-wallet-{}.ndcredits",
        std::process::id()
    )));
    let (co2_status, co2_body) =
        http_post(vending.addr, "/buy/checkout", Some(r#"{"tier":"plus"}"#));
    assert_eq!(co2_status, 200);
    let co2_json: Value = serde_json::from_str(&co2_body).unwrap();
    let inv2 = co2_json["data"]["invoice_id"].as_str().unwrap().to_string();
    let sec2 = co2_json["data"]["claim_secret"]
        .as_str()
        .unwrap()
        .to_string();
    let (s2, _) = http_post(vending.addr, &format!("/buy/demo-settle/{inv2}"), None);
    assert_eq!(s2, 200);

    let tmp_claim = run_cli(
        &[
            "--no-tor",
            "credits",
            "claim",
            "--vending-url",
            &vending.base_url(),
            "--invoice",
            &inv2,
            "--secret",
            &sec2,
            "--wallet",
            tmp_wallet.0.to_str().unwrap(),
            &pubkey_arg,
        ],
        &state_dir,
    );
    assert!(
        tmp_claim.status.success(),
        "claim directly into temp_dir failed: {}",
        String::from_utf8_lossy(&tmp_claim.stderr)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = fs::metadata(&tmp_wallet.0).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
    }
}
