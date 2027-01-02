//! Integration tests for Phase 27 (`v2.9.0`) CLI quick wins:
//! - `nulldrop revoke` (URL with `#fragment` stripped + bare `drop_id` + 404 + zero fragment echo)
//! - Folder send (`nulldrop send ./folder`) recursive bundle roundtrip
//! - Symlink rejection and empty directory rejection

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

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
        let data_dir = TempDir::new().expect("temp relay data dir");
        let cfg = RelayConfig {
            data_dir: data_dir.path().to_path_buf(),
            pow_difficulty: 4,
            disable_ip_rate_limit: true,
            ..RelayConfig::default()
        };
        cfg.validate().expect("valid relay config");
        let clock: Arc<dyn nulldrop_relay::Clock> = Arc::new(SystemClock);
        let state = AppState::new(cfg, clock).expect("relay AppState::new");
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

fn run_cli(args: &[&str], state_dir: &Path) -> Output {
    Command::new(CLI_BIN)
        .args(args)
        .env("NULLDROP_STATE_DIR", state_dir)
        .env_remove("NULLDROP_HOST")
        .output()
        .expect("spawn nulldrop")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_by_url_and_bare_id_deletes_drop_and_never_echoes_fragment() {
    let relay = TestRelay::start().await;
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");

    // 1. Send Drop 1 and revoke via full share URL (carrying #fragment)
    let f1 = tmp.path().join("revoke1.txt");
    fs::write(&f1, b"burn me via full url").unwrap();
    let send1 = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "--json",
            "send",
            f1.to_str().unwrap(),
            "--no-qr",
        ],
        &state_dir,
    );
    assert!(send1.status.success());
    let s1_json: Value = serde_json::from_slice(&send1.stdout).unwrap();
    let url1 = s1_json["url"].as_str().unwrap().to_string();
    let drop_id1 = s1_json["drop_id"].as_str().unwrap().to_string();
    let frag1 = url1.split('#').nth(1).unwrap().to_string();

    let rev1 = run_cli(
        &["--no-tor", "--json", "revoke", &url1, "--yes"],
        &state_dir,
    );
    assert!(
        rev1.status.success(),
        "revoke1 failed: {}",
        String::from_utf8_lossy(&rev1.stderr)
    );
    let r1_json: Value = serde_json::from_slice(&rev1.stdout).unwrap();
    assert_eq!(r1_json["ok"], true);
    assert_eq!(r1_json["drop_id"], drop_id1);
    assert_eq!(r1_json["revoked"], true);
    assert!(!String::from_utf8_lossy(&rev1.stdout).contains(&frag1));
    assert!(!String::from_utf8_lossy(&rev1.stderr).contains(&frag1));

    // Subsequent revoke of already-deleted drop returns 404 (exit 4) and NEVER echoes #fragment!
    let rev1_again = run_cli(&["--no-tor", "revoke", &url1], &state_dir);
    assert!(!rev1_again.status.success());
    assert!(
        !String::from_utf8_lossy(&rev1_again.stderr).contains(&frag1),
        "revoke error must NEVER echo #fragment"
    );
    assert!(
        !String::from_utf8_lossy(&rev1_again.stdout).contains(&frag1),
        "revoke stdout must NEVER echo #fragment"
    );

    // 2. Send Drop 2 and revoke via bare drop_id + --host
    let f2 = tmp.path().join("revoke2.txt");
    fs::write(&f2, b"burn me via bare id").unwrap();
    let send2 = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "--json",
            "send",
            f2.to_str().unwrap(),
            "--no-qr",
        ],
        &state_dir,
    );
    assert!(send2.status.success());
    let s2_json: Value = serde_json::from_slice(&send2.stdout).unwrap();
    let url2 = s2_json["url"].as_str().unwrap().to_string();
    let drop_id2 = s2_json["drop_id"].as_str().unwrap().to_string();

    let rev2 = run_cli(
        &["--host", &relay.base_url(), "--no-tor", "revoke", &drop_id2],
        &state_dir,
    );
    assert!(rev2.status.success());

    // Claiming Drop 2 must now fail (deleted)
    let out2 = tmp.path().join("out2.txt");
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
    assert!(!recv2.status.success());

    // 3. Leading-hyphen base64url drop_id must be accepted by clap (relay 404 DROP_NOT_FOUND -> exit 5, NOT clap exit 2)
    let rev_hyphen = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "revoke",
            "-AAAAAAAAAAAAAAAAAAAAA",
        ],
        &state_dir,
    );
    let rev_hyphen_stderr = String::from_utf8_lossy(&rev_hyphen.stderr);
    assert_eq!(
        rev_hyphen.status.code(),
        Some(5),
        "leading-hyphen drop_id should reach relay (exit 5 / DROP_NOT_FOUND), got code {:?}, stderr: {}",
        rev_hyphen.status.code(),
        rev_hyphen_stderr
    );
    assert!(
        rev_hyphen_stderr.contains("DROP_NOT_FOUND"),
        "expected relay DROP_NOT_FOUND, got stderr: {}",
        rev_hyphen_stderr
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn folder_send_bundles_nested_files_and_rejects_empty_dir_and_symlinks() {
    let relay = TestRelay::start().await;
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");

    // 1. Empty directory rejected before network
    let empty_dir = tmp.path().join("empty_folder");
    fs::create_dir_all(&empty_dir).unwrap();
    let empty_out = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "send",
            empty_dir.to_str().unwrap(),
            "--no-qr",
        ],
        &state_dir,
    );
    assert_eq!(empty_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&empty_out.stderr).contains("no regular files"));

    // 2. Folder with nested files (including colliding basenames) bundles cleanly into 1 drop
    let folder = tmp.path().join("project_dir");
    let sub_a = folder.join("alpha");
    let sub_b = folder.join("beta");
    fs::create_dir_all(&sub_a).unwrap();
    fs::create_dir_all(&sub_b).unwrap();
    fs::write(sub_a.join("notes.txt"), b"alpha notes").unwrap();
    fs::write(sub_b.join("notes.txt"), b"beta notes").unwrap();
    fs::write(folder.join("readme.md"), b"root readme").unwrap();

    let send_out = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "--json",
            "send",
            folder.to_str().unwrap(),
            "--no-qr",
        ],
        &state_dir,
    );
    assert!(
        send_out.status.success(),
        "folder send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    let send_json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let url = send_json["url"].as_str().unwrap().to_string();
    let bundle_files = send_json["bundle_files"]
        .as_array()
        .expect("folder send produces a bundle");
    assert_eq!(bundle_files.len(), 3);

    // Receive bundle into output directory and verify all 3 files match byte-for-byte
    let recv_dir = tmp.path().join("received_folder");
    let recv_out = run_cli(
        &[
            "--host",
            &relay.base_url(),
            "--no-tor",
            "receive",
            &url,
            "-o",
            recv_dir.to_str().unwrap(),
        ],
        &state_dir,
    );
    assert!(
        recv_out.status.success(),
        "folder receive failed: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    assert_eq!(
        fs::read(recv_dir.join("notes.txt")).unwrap(),
        b"alpha notes"
    );
    assert_eq!(
        fs::read(recv_dir.join("beta_notes.txt")).unwrap(),
        b"beta notes"
    );
    assert_eq!(
        fs::read(recv_dir.join("readme.md")).unwrap(),
        b"root readme"
    );

    // 3. Symlink inside directory rejected (Unix)
    #[cfg(unix)]
    {
        let sym_dir = tmp.path().join("sym_folder");
        fs::create_dir_all(&sym_dir).unwrap();
        let outside = tmp.path().join("secret_outside.txt");
        fs::write(&outside, b"do not exfiltrate").unwrap();
        std::os::unix::fs::symlink(&outside, sym_dir.join("leak.txt")).unwrap();

        let sym_out = run_cli(
            &[
                "--host",
                &relay.base_url(),
                "--no-tor",
                "send",
                sym_dir.to_str().unwrap(),
                "--no-qr",
            ],
            &state_dir,
        );
        assert_eq!(sym_out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&sym_out.stderr).contains("symlink"));

        // 4. Root directory symlink passed with a trailing '/' must also be rejected (POSIX lstat trap)
        let target_dir = tmp.path().join("outside_target_dir");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("secret.txt"), b"must not traverse").unwrap();
        let dir_symlink = tmp.path().join("link_to_target");
        std::os::unix::fs::symlink(&target_dir, &dir_symlink).unwrap();
        let trailing_slash_arg = format!("{}/", dir_symlink.display());
        let trailing_out = run_cli(
            &[
                "--host",
                &relay.base_url(),
                "--no-tor",
                "send",
                &trailing_slash_arg,
                "--no-qr",
            ],
            &state_dir,
        );
        assert_eq!(trailing_out.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&trailing_out.stderr).contains("symlink"),
            "expected symlink rejection for trailing-slash dir symlink, got: {}",
            String::from_utf8_lossy(&trailing_out.stderr)
        );
    }
}
