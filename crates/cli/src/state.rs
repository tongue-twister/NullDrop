//! Owner-only (0700 dir / 0600 files), atomically written resume state and
//! per-key exclusive lock files (docs/THREAT_MODEL.md §5, harness/phase-04-cli-client.md §4).
//!
//! Upload state transiently holds the DEK and is unlinked on completion, cancel,
//! expiry, or unrecoverable error. Download state NEVER holds the DEK.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::CliError;

static STATE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleUploadFileState {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadState {
    pub host: String,
    pub drop_id: String,
    pub dek: String,
    pub salt: String,
    pub nonce_prefix: String,
    pub file_size: u64,
    pub file_sha256: String,
    pub next_chunk_index: u32,
    pub total_chunks: u32,
    pub created_at: i64,
    #[serde(default)]
    pub max_batch_chunks: Option<u32>,
    #[serde(default)]
    pub licensed: Option<bool>,
    #[serde(default)]
    pub license_max_drop_bytes: Option<u64>,
    #[serde(default)]
    pub wire_version: Option<u8>,
    #[serde(default)]
    pub metadata_len: Option<u32>,
    #[serde(default)]
    pub metadata_bytes: Option<String>,
    #[serde(default)]
    pub omit_filename: Option<bool>,
    #[serde(default)]
    pub bundle_files: Option<Vec<BundleUploadFileState>>,
}

impl Drop for UploadState {
    fn drop(&mut self) {
        self.dek.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadState {
    pub host: String,
    pub drop_id_hash: String,
    pub expires_at: i64,
    pub chunk_count: u64,
    pub total_ciphertext_bytes: u64,
    pub next_chunk_index: u32,
    pub preamble_hex: String,
    pub declared_len: Option<u64>,
    pub emitted_file_bytes: u64,
    pub total_decrypted_bytes: u64,
    pub part_path: String,
    pub target_path: String,
    #[serde(default)]
    pub max_batch_chunks: Option<u32>,
    #[serde(default)]
    pub wire_version: Option<u8>,
    #[serde(default)]
    pub metadata_len: Option<u32>,
    #[serde(default)]
    pub metadata_bytes: Option<String>,
    #[serde(default)]
    pub is_bundle: Option<bool>,
    #[serde(default)]
    pub bundle_created_dir: Option<bool>,
    #[serde(default)]
    pub bundle_file_index: Option<usize>,
    #[serde(default)]
    pub bundle_file_offset: Option<u64>,
}

/// Resolves the state directory:
/// `NULLDROP_STATE_DIR` > `$XDG_STATE_HOME/nulldrop` > `~/.local/state/nulldrop` (Unix)
/// or `%LOCALAPPDATA%\nulldrop\state` (Windows).
pub fn resolve_state_dir() -> Result<PathBuf, CliError> {
    if let Ok(override_dir) = std::env::var("NULLDROP_STATE_DIR") {
        if !override_dir.trim().is_empty() {
            return Ok(PathBuf::from(override_dir));
        }
    }
    #[cfg(unix)]
    {
        if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
            if !xdg.trim().is_empty() {
                return Ok(PathBuf::from(xdg).join("nulldrop"));
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return Ok(PathBuf::from(home)
                    .join(".local")
                    .join("state")
                    .join("nulldrop"));
            }
        }
        Err(CliError::General(
            "cannot determine state directory (set XDG_STATE_HOME or HOME)".to_string(),
        ))
    }
    #[cfg(windows)]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            if !local_app_data.trim().is_empty() {
                return Ok(PathBuf::from(local_app_data).join("nulldrop").join("state"));
            }
        }
        Err(CliError::General(
            "cannot determine state directory (set LOCALAPPDATA or NULLDROP_STATE_DIR)".to_string(),
        ))
    }
}

/// Derives a deterministic 64-char hex state key from
/// `SHA-256(direction || 0x00 || host || 0x00 || subject)`.
pub fn derive_state_key(direction: &str, host: &str, subject: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(direction.as_bytes());
    hasher.update([0u8]);
    hasher.update(host.as_bytes());
    hasher.update([0u8]);
    hasher.update(subject.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn hash_drop_id_for_state(drop_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"nulldrop/v1/cli-state-drop-id");
    hasher.update(drop_id.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn state_file_path(state_dir: &Path, key: &str) -> PathBuf {
    state_dir.join(format!("{key}.json"))
}

pub fn lock_file_path(state_dir: &Path, key: &str) -> PathBuf {
    state_dir.join(format!("{key}.lock"))
}

pub fn ensure_state_dir(dir: &Path) -> Result<(), CliError> {
    fs::create_dir_all(dir)
        .map_err(|e| CliError::General(format!("failed to create state dir: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| CliError::General(format!("failed to set state dir permissions: {e}")))?;
    }
    Ok(())
}

/// Per-key exclusive lock guard backed by `OpenOptions::create_new(true)`.
pub struct StateLock {
    path: PathBuf,
}

impl StateLock {
    pub fn acquire(state_dir: &Path, key: &str) -> Result<Self, CliError> {
        ensure_state_dir(state_dir)?;
        let path = lock_file_path(state_dir, key);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
        }
        match opts.open(&path) {
            Ok(mut f) => {
                let _ = writeln!(f, "{}", std::process::id());
                Ok(Self { path })
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(CliError::General(
                "another nulldrop process is already using this transfer state".to_string(),
            )),
            Err(e) => Err(CliError::General(format!(
                "failed to acquire state lock: {e}"
            ))),
        }
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Atomically writes an owner-only (`0600`) JSON state file via temp file + sync + rename.
pub fn write_state_atomic<T: Serialize>(
    state_dir: &Path,
    key: &str,
    value: &T,
) -> Result<(), CliError> {
    ensure_state_dir(state_dir)?;
    let bytes = Zeroizing::new(
        serde_json::to_vec_pretty(value)
            .map_err(|e| CliError::General(format!("failed to serialize state: {e}")))?,
    );
    let seq = STATE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = state_dir.join(format!("{key}.tmp.{}.{seq}", std::process::id()));
    let final_path = state_file_path(state_dir, key);

    let mut file = create_new_owner_only_file(&tmp_path)?;
    if let Err(e) = file.write_all(&bytes) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::General(format!(
            "failed to write temp state: {e}"
        )));
    }
    if let Err(e) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::General(format!("failed to sync temp state: {e}")));
    }
    drop(file);

    #[cfg(windows)]
    {
        if final_path.exists() {
            let _ = fs::remove_file(&final_path);
        }
    }
    if let Err(e) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::General(format!(
            "failed to commit state file: {e}"
        )));
    }
    Ok(())
}

pub fn read_state<T: for<'de> Deserialize<'de>>(
    state_dir: &Path,
    key: &str,
) -> Result<Option<T>, CliError> {
    let path = state_file_path(state_dir, key);
    match fs::read(&path) {
        Ok(raw) => {
            let bytes = Zeroizing::new(raw);
            let parsed = serde_json::from_slice(&bytes)
                .map_err(|e| CliError::General(format!("corrupted resume state file: {e}")))?;
            Ok(Some(parsed))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CliError::General(format!("failed to read state file: {e}"))),
    }
}

pub fn remove_state(state_dir: &Path, key: &str) {
    let _ = fs::remove_file(state_file_path(state_dir, key));
}

/// Best-effort removal of any local upload or download state matching `host` + `drop_id`.
pub fn remove_states_for_drop(state_dir: &Path, host: &str, drop_id: &str) {
    let dl_key = derive_state_key("download", host, drop_id);
    remove_state(state_dir, &dl_key);

    if let Ok(entries) = fs::read_dir(state_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read(&path) {
                let bytes = Zeroizing::new(raw);
                if let Ok(up) = serde_json::from_slice::<UploadState>(&bytes) {
                    if up.host == host && up.drop_id == drop_id {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
        }
    }
}

fn reject_if_symlink(path: &Path) -> Result<(), CliError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CliError::General(format!(
                "refusing to open symlink '{}'",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Creates a brand-new owner-only (`0600` on Unix) file atomically (`create_new(true)` + `O_NOFOLLOW`).
fn create_new_owner_only_file(path: &Path) -> Result<File, CliError> {
    reject_if_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    }
    let file = opts
        .open(path)
        .map_err(|e| CliError::General(format!("failed to create file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

/// Creates or truncates an owner-only (`0600` on Unix) file without following symlinks.
pub fn create_owner_only_file(path: &Path) -> Result<File, CliError> {
    reject_if_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    }
    let file = opts
        .open(path)
        .map_err(|e| CliError::General(format!("failed to create file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

/// Opens an existing owner-only (`0600` on Unix) `.part` file for resumed writing without following symlinks.
pub fn open_part_for_resume(path: &Path) -> Result<File, CliError> {
    reject_if_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    }
    let file = opts
        .open(path)
        .map_err(|e| CliError::General(format!("failed to open .part file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

pub fn part_path_for_target(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".nulldrop.part");
    PathBuf::from(os)
}
