//! Integration tests for `nulldrop license keygen|issue|check` subcommands
//! (merged into the single `nulldrop` binary in v1.8.0).

use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");

#[test]
fn license_keygen_issue_check_and_global_json_flag() {
    let dir = TempDir::new().expect("temp dir");
    let priv_path = dir.path().join("privkey.pem");
    let pub_path = dir.path().join("pubkey.txt");
    let lic_path = dir.path().join("license.txt");

    // 1. keygen
    let kg = Command::new(CLI_BIN)
        .args(["license", "keygen", "--out-priv"])
        .arg(&priv_path)
        .arg("--out-pub")
        .arg(&pub_path)
        .output()
        .expect("run keygen");
    assert!(
        kg.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&kg.stderr)
    );
    assert!(priv_path.exists());
    assert!(pub_path.exists());

    // 2. issue
    let iss = Command::new(CLI_BIN)
        .args(["license", "issue", "--privkey"])
        .arg(&priv_path)
        .args([
            "--tier",
            "pro",
            "--max-ttl",
            "90d",
            "--max-drop-bytes",
            "26843545600",
            "--valid-days",
            "30",
            "--out",
        ])
        .arg(&lic_path)
        .output()
        .expect("run issue");
    assert!(
        iss.status.success(),
        "issue failed: {}",
        String::from_utf8_lossy(&iss.stderr)
    );
    assert!(lic_path.exists());

    // 3. check valid -> exit 0
    let chk_ok = Command::new(CLI_BIN)
        .args([
            "license",
            "check",
            &format!("@{}", lic_path.display()),
            "--pubkey",
            &format!("@{}", pub_path.display()),
        ])
        .output()
        .expect("run check ok");
    assert_eq!(chk_ok.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&chk_ok.stdout).contains("VALID"));

    // 4. check with global --json -> exit 0 + valid JSON
    let chk_json = Command::new(CLI_BIN)
        .args([
            "--json",
            "license",
            "check",
            &format!("@{}", lic_path.display()),
            "--pubkey",
            &format!("@{}", pub_path.display()),
        ])
        .output()
        .expect("run check --json");
    assert_eq!(chk_json.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&chk_json.stdout).expect("parse check json");
    assert_eq!(v["valid"], true);
    assert_eq!(v["payload"]["tier"], "pro");

    // 5. check invalid -> exit 1
    let chk_bad = Command::new(CLI_BIN)
        .args([
            "license",
            "check",
            "ndl1.invalid.blob",
            "--pubkey",
            &format!("@{}", pub_path.display()),
        ])
        .output()
        .expect("run check invalid");
    assert_eq!(chk_bad.status.code(), Some(1));
}
