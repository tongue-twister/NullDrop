//! Integration tests for CLI v1.7.0 license and TTL support.

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nulldrop_license::{
    generate_keypair, generate_license_id, load_keypair_from_pkcs8_der, sign_blob, LicensePayload,
};
use nulldrop_relay::{build_router, AppState, RelayConfig, SystemClock};
use serde_json::Value;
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
    async fn start(mut cfg: RelayConfig) -> Self {
        let data_dir = TempDir::new().expect("temp data dir");
        cfg.data_dir = data_dir.path().to_path_buf();
        cfg.pow_difficulty = 4;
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

fn make_signed_license(
    priv_der: &[u8],
    max_ttl_secs: u64,
    max_drop_bytes: u64,
    not_before_offset: i64,
    expires_offset: i64,
) -> String {
    let kp = load_keypair_from_pkcs8_der(priv_der).expect("kp");
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let nb = OffsetDateTime::from_unix_timestamp(now + not_before_offset)
        .unwrap()
        .format(&Rfc3339)
        .unwrap();
    let exp = OffsetDateTime::from_unix_timestamp(now + expires_offset)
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

fn run_cli(args: &[&str], state_dir: &Path) -> Output {
    Command::new(CLI_BIN)
        .args(args)
        .env("NULLDROP_STATE_DIR", state_dir)
        .output()
        .expect("run nulldrop")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn license_from_file_flag() {
    let (priv_der, pubkey) = generate_keypair().unwrap();
    let relay = TestRelay::start(RelayConfig {
        license_pubkey: Some(pubkey),
        require_license: true,
        ..RelayConfig::default()
    })
    .await;

    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("hello.bin");
    fs::write(&file, b"licensed from file").unwrap();
    let lic_path = tmp.path().join("lic.txt");
    let blob = make_signed_license(&priv_der, 7_776_000, 10_000_000, -60, 3600);
    fs::write(&lic_path, format!("{blob}\n")).unwrap();
    let lic_arg = format!("@{}", lic_path.display());

    let out = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "--json",
            "send",
            file.to_str().unwrap(),
            "--license",
            &lic_arg,
            "--no-qr",
        ],
        tmp.path(),
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], Value::Bool(true));
    assert_eq!(v["licensed"], Value::Bool(true));
    assert_eq!(v["tier"], Value::String("pro".to_string()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn license_from_string_flag() {
    let (priv_der, pubkey) = generate_keypair().unwrap();
    let relay = TestRelay::start(RelayConfig {
        license_pubkey: Some(pubkey),
        require_license: true,
        ..RelayConfig::default()
    })
    .await;

    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("hello.bin");
    fs::write(&file, b"licensed from string").unwrap();
    let blob = make_signed_license(&priv_der, 7_776_000, 10_000_000, -60, 3600);

    let out = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "send",
            file.to_str().unwrap(),
            "--license",
            &blob,
            "--no-qr",
        ],
        tmp.path(),
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Licensed drop (tier: pro)."),
        "stderr: {stderr}"
    );
}

#[test]
fn license_parse_failure_before_network() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("hello.bin");
    fs::write(&file, b"payload").unwrap();

    // Unreachable host — must fail locally with exit 2 before attempting any network call.
    let out = run_cli(
        &[
            "--host",
            "http://127.0.0.1:1",
            "--no-tor",
            "send",
            file.to_str().unwrap(),
            "--license",
            "not-a-valid-license-blob",
        ],
        tmp.path(),
    );
    assert_eq!(out.status.code(), Some(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ttl_flag_parsing() {
    let relay = TestRelay::start(RelayConfig {
        unclaimed_ttl_secs: 7_776_000,
        ..RelayConfig::default()
    })
    .await;

    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("ttl.bin");
    fs::write(&file, b"ttl test").unwrap();

    for dur in ["30d", "2160h", "7776000s"] {
        let out = run_cli(
            &[
                "--host",
                &relay.base_url(),
                "--no-tor",
                "--json",
                "send",
                file.to_str().unwrap(),
                "--ttl",
                dur,
                "--no-resume",
                "--no-qr",
            ],
            tmp.path(),
        );
        assert!(
            out.status.success(),
            "dur={dur} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 0s must be rejected with exit 2 before network
    let out_zero = run_cli(
        &[
            "--host",
            "http://127.0.0.1:1",
            "--no-tor",
            "send",
            file.to_str().unwrap(),
            "--ttl",
            "0s",
        ],
        tmp.path(),
    );
    assert_eq!(out_zero.status.code(), Some(2));
}

#[test]
fn license_check_valid_returns_0() {
    let (priv_der, pubkey) = generate_keypair().unwrap();
    let blob = make_signed_license(&priv_der, 7_776_000, 10_000_000, -60, 3600);
    let pub_b64 = URL_SAFE_NO_PAD.encode(pubkey);
    let tmp = TempDir::new().unwrap();

    let pubkey_arg = format!("--pubkey={pub_b64}");
    let out = run_cli(&["license", "check", &blob, &pubkey_arg], tmp.path());
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("VALID"));

    let out_json = run_cli(
        &["--json", "license", "check", &blob, &pubkey_arg],
        tmp.path(),
    );
    assert_eq!(out_json.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(v["valid"], Value::Bool(true));
    assert_eq!(v["payload"]["tier"], Value::String("pro".to_string()));
}

#[test]
fn license_check_invalid_returns_1() {
    let (priv_der, _) = generate_keypair().unwrap();
    let (_, wrong_pubkey) = generate_keypair().unwrap();
    let blob = make_signed_license(&priv_der, 7_776_000, 10_000_000, -60, 3600);
    let wrong_pub_b64 = URL_SAFE_NO_PAD.encode(wrong_pubkey);
    let tmp = TempDir::new().unwrap();

    let wrong_pubkey_arg = format!("--pubkey={wrong_pub_b64}");
    let out = run_cli(&["license", "check", &blob, &wrong_pubkey_arg], tmp.path());
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("INVALID"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn license_required_401_exits_2_with_hint() {
    let (_, pubkey) = generate_keypair().unwrap();
    let relay = TestRelay::start(RelayConfig {
        license_pubkey: Some(pubkey),
        require_license: true,
        ..RelayConfig::default()
    })
    .await;

    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("req.bin");
    fs::write(&file, b"need license").unwrap();

    let out = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "send",
            file.to_str().unwrap(),
            "--no-qr",
        ],
        tmp.path(),
    );
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("LICENSE_REQUIRED"), "stderr: {stderr}");
    assert!(stderr.contains("--license"), "stderr: {stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn license_used_403_exits_2() {
    let (priv_der, pubkey) = generate_keypair().unwrap();
    let relay = TestRelay::start(RelayConfig {
        license_pubkey: Some(pubkey),
        require_license: true,
        ..RelayConfig::default()
    })
    .await;

    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("reuse.bin");
    fs::write(&file, b"first use").unwrap();
    let blob = make_signed_license(&priv_der, 7_776_000, 10_000_000, -60, 3600);

    let out1 = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "send",
            file.to_str().unwrap(),
            "--license",
            &blob,
            "--no-resume",
            "--no-qr",
        ],
        tmp.path(),
    );
    assert!(out1.status.success());

    let out2 = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "send",
            file.to_str().unwrap(),
            "--license",
            &blob,
            "--no-resume",
            "--no-qr",
        ],
        tmp.path(),
    );
    assert_eq!(out2.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out2.stderr).contains("LICENSE_USED"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn licensed_upload_uses_license_max_drop_bytes_precheck() {
    let (priv_der, pubkey) = generate_keypair().unwrap();
    // Relay free-tier max_drop_bytes is tiny (100 bytes), but license allows 100 KiB.
    let relay = TestRelay::start(RelayConfig {
        license_pubkey: Some(pubkey),
        max_drop_bytes: 100,
        ..RelayConfig::default()
    })
    .await;

    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("bigger.bin");
    fs::write(&file, vec![0x55u8; 2048]).unwrap();
    let blob = make_signed_license(&priv_der, 86_400, 100_000, -60, 3600);

    let out = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "--json",
            "send",
            file.to_str().unwrap(),
            "--license",
            &blob,
            "--no-qr",
        ],
        tmp.path(),
    );
    assert!(
        out.status.success(),
        "licensed upload must bypass free-tier challenge.max_drop_bytes pre-check; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["licensed"], Value::Bool(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_rejects_license_flag_on_unlicensed_drop() {
    let (priv_der, pubkey) = generate_keypair().unwrap();
    let relay = TestRelay::start(RelayConfig {
        license_pubkey: Some(pubkey),
        ..RelayConfig::default()
    })
    .await;

    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("resume.bin");
    let data = vec![0x33u8; 128];
    fs::write(&file, &data).unwrap();
    let canonical = fs::canonicalize(&file).unwrap();

    // Seed an existing unlicensed upload state for (host, canonical_path)
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"upload");
    h.update([0u8]);
    h.update(relay.base_url().as_bytes());
    h.update([0u8]);
    h.update(canonical.to_string_lossy().as_bytes());
    let state_key = hex::encode(h.finalize());

    let mut fh = Sha256::new();
    fh.update(&data);
    let file_sha256 = hex::encode(fh.finalize());

    let state_json = serde_json::json!({
        "host": relay.base_url(),
        "drop_id": "AAAAAAAAAAAAAAAAAAAAAA",
        "dek": URL_SAFE_NO_PAD.encode([0x42u8; 32]),
        "salt": hex::encode([0x11u8; 20]),
        "nonce_prefix": hex::encode([0x22u8; 7]),
        "file_size": data.len(),
        "file_sha256": file_sha256,
        "next_chunk_index": 0,
        "total_chunks": 1,
        "created_at": 1_780_000_000i64,
        "licensed": false
    });
    fs::write(
        tmp.path().join(format!("{state_key}.json")),
        serde_json::to_vec(&state_json).unwrap(),
    )
    .unwrap();

    let blob = make_signed_license(&priv_der, 86_400, 100_000, -60, 3600);
    let out = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "send",
            file.to_str().unwrap(),
            "--license",
            &blob,
            "--no-qr",
        ],
        tmp.path(),
    );
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Cannot add license on resumed upload"),
        "stderr: {stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_output_includes_licensed_and_tier() {
    let (priv_der, pubkey) = generate_keypair().unwrap();
    let relay = TestRelay::start(RelayConfig {
        license_pubkey: Some(pubkey),
        ..RelayConfig::default()
    })
    .await;

    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("json.bin");
    fs::write(&file, b"json output check").unwrap();
    let blob = make_signed_license(&priv_der, 7_776_000, 10_000_000, -60, 3600);

    let out = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "--json",
            "send",
            file.to_str().unwrap(),
            "--license",
            &blob,
            "--no-qr",
        ],
        tmp.path(),
    );
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["licensed"], Value::Bool(true));
    assert_eq!(v["tier"], Value::String("pro".to_string()));
}

#[test]
fn cli_license_help_still_prints_help_when_arg_follows() {
    let tmp = TempDir::new().unwrap();

    // Without allow_hyphen_values, `--license --help` must NOT swallow `--help` as a license blob;
    // clap rejects it as a missing value for `--license` (not a license parse error).
    let out_send = run_cli(&["send", "dummy.bin", "--license", "--help"], tmp.path());
    assert_eq!(out_send.status.code(), Some(2));
    let stderr_send = String::from_utf8_lossy(&out_send.stderr);
    assert!(
        stderr_send.contains("a value is required for '--license"),
        "expected clap missing-value error, got: {stderr_send}"
    );
    assert!(
        !stderr_send.contains("invalid --license blob"),
        "clap must not swallow --help as a license value: {stderr_send}"
    );

    // `nulldrop send --help` and `nulldrop license check --help` must print help (exit 0).
    let out_send_help = run_cli(&["send", "--help"], tmp.path());
    assert_eq!(out_send_help.status.code(), Some(0));
    let stdout_send_help = String::from_utf8_lossy(&out_send_help.stdout);
    assert!(
        stdout_send_help.contains("Usage:") && stdout_send_help.contains("--license"),
        "expected send help output, got: {stdout_send_help}"
    );

    let out_check = run_cli(&["license", "check", "--help"], tmp.path());
    assert_eq!(
        out_check.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_check.stderr)
    );
    let stdout_check = String::from_utf8_lossy(&out_check.stdout);
    assert!(
        stdout_check.contains("Usage:") && stdout_check.contains("--pubkey"),
        "expected license check help output, got: {stdout_check}"
    );
}
