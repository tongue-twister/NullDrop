//! Operator subcommands `nulldrop license keygen|issue|check`
//! (merged from standalone `nulldrop-license` binary in v1.8.0).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nulldrop_license::{
    decode_id_bytes, decode_pubkey, der_to_pem, generate_keypair, generate_license_id,
    load_keypair_from_pkcs8_der, parse_duration_secs, pem_to_der, sign_blob, verify_blob,
    LicensePayload,
};
use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::Zeroizing;

const EXIT_OK: u8 = 0;
const EXIT_VERIFY_FAILED: u8 = 1;
const EXIT_USAGE: u8 = 2;

#[derive(Debug, Serialize)]
struct CheckJsonOut {
    valid: bool,
    payload: Option<LicensePayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn read_value_or_file(arg: &str) -> Result<String, String> {
    if let Some(path) = arg.strip_prefix('@') {
        if path.is_empty() {
            return Err("empty file path after '@'".to_string());
        }
        fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .map_err(|e| format!("failed to read '{path}': {e}"))
    } else {
        Ok(arg.trim().to_string())
    }
}

pub fn write_owner_only(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to open '{}' for writing: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(format!(
                "failed to set mode 0600 on '{}': {e}",
                path.display()
            ));
        }
    }
    file.write_all(data)
        .map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
    Ok(())
}

fn warn_if_privkey_permissive(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mode = meta.permissions().mode();
            if (mode & 0o077) != 0 {
                eprintln!(
                    "warning: private key '{}' has permissive mode {:04o}; recommend chmod 0600",
                    path.display(),
                    mode & 0o7777
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub fn run_keygen(out_priv: &Path, out_pub: &Path) -> ExitCode {
    let (pkcs8_der, pubkey) = match generate_keypair() {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let pem = Zeroizing::new(der_to_pem("PRIVATE KEY", &pkcs8_der));
    if let Err(err) = write_owner_only(out_priv, pem.as_bytes()) {
        eprintln!("error: {err}");
        return ExitCode::from(EXIT_USAGE);
    }

    let pub_b64 = URL_SAFE_NO_PAD.encode(pubkey);
    if let Err(err) = fs::write(out_pub, format!("{pub_b64}\n")) {
        eprintln!("error: failed to write '{}': {err}", out_pub.display());
        return ExitCode::from(EXIT_USAGE);
    }

    println!("pubkey: {pub_b64}");
    ExitCode::from(EXIT_OK)
}

pub struct IssueArgs<'a> {
    pub privkey_path: &'a Path,
    pub tier: String,
    pub max_ttl: &'a str,
    pub max_drop_bytes: u64,
    pub valid_days: u64,
    pub max_uses: u32,
    pub id: Option<String>,
    pub out: Option<&'a Path>,
}

pub fn run_issue(args: IssueArgs<'_>) -> ExitCode {
    if args.valid_days == 0 {
        eprintln!("error: --valid-days must be >= 1");
        return ExitCode::from(EXIT_USAGE);
    }
    let max_ttl_secs = match parse_duration_secs(args.max_ttl) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    warn_if_privkey_permissive(args.privkey_path);
    let raw_key = match fs::read(args.privkey_path) {
        Ok(b) => Zeroizing::new(b),
        Err(err) => {
            eprintln!(
                "error: failed to read private key '{}': {err}",
                args.privkey_path.display()
            );
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let der = if raw_key.starts_with(b"-----BEGIN") {
        let pem_str = match std::str::from_utf8(&raw_key) {
            Ok(s) => s,
            Err(_) => {
                eprintln!("error: private key PEM is not valid UTF-8");
                return ExitCode::from(EXIT_USAGE);
            }
        };
        match pem_to_der(pem_str) {
            Ok(d) => Zeroizing::new(d),
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(EXIT_USAGE);
            }
        }
    } else {
        raw_key
    };

    let keypair = match load_keypair_from_pkcs8_der(&der) {
        Ok(kp) => kp,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let license_id = match args.id {
        Some(explicit) => {
            if let Err(err) = decode_id_bytes(&explicit) {
                eprintln!("error: invalid --id: {err}");
                return ExitCode::from(EXIT_USAGE);
            }
            explicit
        }
        None => match generate_license_id() {
            Ok(g) => g,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(EXIT_USAGE);
            }
        },
    };

    let now = OffsetDateTime::now_utc();
    let now_trunc = OffsetDateTime::from_unix_timestamp(now.unix_timestamp()).unwrap_or(now);
    let Some(valid_secs) = i64::try_from(args.valid_days)
        .ok()
        .and_then(|d| d.checked_mul(86_400))
    else {
        eprintln!("error: --valid-days overflow");
        return ExitCode::from(EXIT_USAGE);
    };
    let expires_dt = match OffsetDateTime::from_unix_timestamp(
        now_trunc.unix_timestamp().saturating_add(valid_secs),
    ) {
        Ok(dt) => dt,
        Err(_) => {
            eprintln!("error: expiration timestamp out of range");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let not_before = match now_trunc.format(&Rfc3339) {
        Ok(s) => s,
        Err(_) => {
            eprintln!("error: failed to format not_before");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let expires_at = match expires_dt.format(&Rfc3339) {
        Ok(s) => s,
        Err(_) => {
            eprintln!("error: failed to format expires_at");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let payload = LicensePayload {
        v: 1,
        id: license_id,
        tier: args.tier,
        max_ttl_secs,
        max_drop_bytes: args.max_drop_bytes,
        max_uses: args.max_uses,
        not_before,
        expires_at,
    };

    let blob = match sign_blob(&payload, &keypair) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    if let Some(out_path) = args.out {
        if let Err(err) = fs::write(out_path, format!("{blob}\n")) {
            eprintln!("error: failed to write '{}': {err}", out_path.display());
            return ExitCode::from(EXIT_USAGE);
        }
    } else {
        println!("{blob}");
    }
    ExitCode::from(EXIT_OK)
}

pub fn run_check(blob_arg: &str, pubkey_arg: &str, json: bool) -> ExitCode {
    let blob = match read_value_or_file(blob_arg) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let pubkey_str = match read_value_or_file(pubkey_arg) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let pubkey = match decode_pubkey(&pubkey_str) {
        Ok(pk) => pk,
        Err(err) => {
            eprintln!("error: invalid public key: {err}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let now_unix = u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0);
    match verify_blob(&blob, &pubkey, now_unix) {
        Ok(payload) => {
            if json {
                let out = CheckJsonOut {
                    valid: true,
                    payload: Some(payload),
                    error: None,
                };
                if let Ok(line) = serde_json::to_string(&out) {
                    println!("{line}");
                }
            } else {
                println!("v:              {}", payload.v);
                println!("id:             {}", payload.id);
                println!("tier:           {}", payload.tier);
                println!("max_ttl_secs:   {}", payload.max_ttl_secs);
                println!("max_drop_bytes: {}", payload.max_drop_bytes);
                println!("max_uses:       {}", payload.max_uses);
                println!("not_before:     {}", payload.not_before);
                println!("expires_at:     {}", payload.expires_at);
                println!("VALID");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            if json {
                let out = CheckJsonOut {
                    valid: false,
                    payload: None,
                    error: Some(err.to_string()),
                };
                if let Ok(line) = serde_json::to_string(&out) {
                    println!("{line}");
                }
            } else {
                eprintln!("error: {err}");
                println!("INVALID");
            }
            ExitCode::from(EXIT_VERIFY_FAILED)
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn write_owner_only_does_not_leave_permissive_window() {
        let dir =
            std::env::temp_dir().join(format!("nulldrop-license-perm-test-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("privkey.pem");

        fs::write(&path, b"old").expect("seed file");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

        write_owner_only(&path, b"secret-key-material").expect("write_owner_only");

        let mode = fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected mode 0600, got {mode:04o}");
        assert_eq!(fs::read(&path).expect("read"), b"secret-key-material");

        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(&dir);
    }
}
