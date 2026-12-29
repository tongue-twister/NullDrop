//! Implementation of `nulldrop send`, `nulldrop receive`, and `nulldrop cancel`.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nulldrop_crypto::format::{HEADER_LEN, MAX_METADATA_BYTES, NONCE_PREFIX_LEN, SALT_LEN};
use nulldrop_crypto::password::{unwrap_dek_with_password, wrap_dek_with_password};
use nulldrop_crypto::{generate_file_key, StreamOpener, StreamSealer};
use nulldrop_license::{parse_blob_unverified, parse_duration_secs, LicensePayload};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::error::CliError;
use crate::http::{GetChunkResponse, PutChunkBatchOutcome, PutChunkOutcome, RelayHttpClient};

const STATE_WRITE_CHUNK_INTERVAL: u32 = 64;
const STATE_WRITE_TIME_INTERVAL: Duration = Duration::from_secs(5);
const TOR_DEFAULT_MAX_BATCH_CHUNKS: u32 = 8;
use crate::pow::solve_pow;
use crate::state::{
    create_owner_only_file, derive_state_key, hash_drop_id_for_state, open_part_for_resume,
    part_path_for_target, read_state, remove_state, remove_states_for_drop, resolve_state_dir,
    write_state_atomic, BundleUploadFileState, DownloadState, StateLock, UploadState,
};
use crate::ui::{render_qr_unicode, ProgressBar};
use crate::url::{
    build_protected_share_url, build_share_url, decode_dek_fragment, default_output_filename,
    is_non_loopback_http, parse_cancel_target, parse_share_url, resolve_host, resolve_tor_for_host,
    sanitize_filename, validate_drop_id, FragmentKey, TorMode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum WireFormat {
    V1,
    V2,
}

impl WireFormat {
    pub fn as_u8(self) -> u8 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct StreamMetadataJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mime: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct BundleFileEntry {
    name: String,
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    mime: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BundleMetadataJson {
    kind: String,
    files: Vec<BundleFileEntry>,
}

enum ParsedV2Metadata {
    Single { filename: Option<String> },
    Bundle(Vec<BundleFileEntry>),
}

fn build_v2_metadata_bytes(filename: Option<&str>, mime: Option<&str>) -> Vec<u8> {
    let safe_name = filename.and_then(sanitize_filename);
    let safe_mime = mime.filter(|m| !m.is_empty()).map(ToString::to_string);
    if safe_name.is_none() && safe_mime.is_none() {
        return Vec::new();
    }
    let meta = StreamMetadataJson {
        filename: safe_name,
        mime: safe_mime,
    };
    serde_json::to_vec(&meta).unwrap_or_default()
}

fn parse_v2_metadata(raw: &[u8], declared_len: Option<u64>) -> Result<ParsedV2Metadata, CliError> {
    if raw.is_empty() {
        return Ok(ParsedV2Metadata::Single { filename: None });
    }
    let val: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|_| CliError::Crypto("invalid drop metadata JSON".to_string()))?;
    let Some(obj) = val.as_object() else {
        return Err(CliError::Crypto("invalid drop metadata JSON".to_string()));
    };
    match obj.get("kind") {
        None => {
            let parsed: StreamMetadataJson = serde_json::from_value(val)
                .map_err(|_| CliError::Crypto("invalid drop metadata JSON".to_string()))?;
            Ok(ParsedV2Metadata::Single {
                filename: parsed.filename.as_deref().and_then(sanitize_filename),
            })
        }
        Some(serde_json::Value::String(k)) if k == "bundle" => {
            let Some(files_val) = obj.get("files").and_then(|v| v.as_array()) else {
                return Err(CliError::Crypto(
                    "invalid bundle metadata: missing files array".to_string(),
                ));
            };
            if files_val.is_empty() {
                return Err(CliError::Crypto(
                    "invalid bundle metadata: empty files array".to_string(),
                ));
            }
            let mut entries = Vec::with_capacity(files_val.len());
            let mut seen_lower: HashSet<String> = HashSet::with_capacity(files_val.len());
            let mut sum: u64 = 0;

            for item in files_val {
                let Some(entry_obj) = item.as_object() else {
                    return Err(CliError::Crypto(
                        "invalid bundle metadata: malformed file entry".to_string(),
                    ));
                };
                let Some(raw_name) = entry_obj.get("name").and_then(|v| v.as_str()) else {
                    return Err(CliError::Crypto(
                        "invalid bundle metadata: missing file name".to_string(),
                    ));
                };
                let Some(size) = entry_obj.get("size").and_then(|v| v.as_u64()) else {
                    return Err(CliError::Crypto(
                        "invalid bundle metadata: invalid file size".to_string(),
                    ));
                };
                let mime = match entry_obj.get("mime") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(serde_json::Value::String(m)) if !m.is_empty() => Some(m.clone()),
                    Some(serde_json::Value::String(_)) => None,
                    Some(_) => {
                        return Err(CliError::Crypto(
                            "invalid bundle metadata: invalid mime field".to_string(),
                        ));
                    }
                };

                // Require flat, already-sanitized filename (rejects path traversal,
                // separators, control chars, reserved Windows names, and >100 B).
                if raw_name.contains('/') || raw_name.contains('\\') || raw_name.contains("..") {
                    return Err(CliError::Crypto(
                        "invalid bundle metadata: unsafe filename".to_string(),
                    ));
                }
                let Some(safe_name) = sanitize_filename(raw_name) else {
                    return Err(CliError::Crypto(
                        "invalid bundle metadata: unsafe filename".to_string(),
                    ));
                };
                if safe_name != raw_name {
                    return Err(CliError::Crypto(
                        "invalid bundle metadata: unsafe filename".to_string(),
                    ));
                }

                let lower = safe_name.to_lowercase();
                if !seen_lower.insert(lower) {
                    return Err(CliError::Crypto(
                        "invalid bundle metadata: duplicate filename".to_string(),
                    ));
                }

                sum = sum.checked_add(size).ok_or_else(|| {
                    CliError::Crypto("invalid bundle metadata: size overflow".to_string())
                })?;

                entries.push(BundleFileEntry {
                    name: safe_name,
                    size,
                    mime,
                });
            }

            if declared_len != Some(sum) {
                return Err(CliError::Crypto(
                    "invalid bundle metadata: size sum does not match stream length".to_string(),
                ));
            }

            Ok(ParsedV2Metadata::Bundle(entries))
        }
        Some(_) => Err(CliError::Crypto(
            "unsupported drop metadata kind".to_string(),
        )),
    }
}

fn default_bundle_dir_name(drop_id: &str) -> String {
    let prefix = &drop_id[..drop_id.len().min(8)];
    format!("nulldrop-{prefix}")
}

fn map_bundle_offset(
    entries: &[BundleFileEntry],
    mut received_bytes: u64,
) -> Result<(usize, u64), CliError> {
    for (idx, entry) in entries.iter().enumerate() {
        if received_bytes < entry.size {
            return Ok((idx, received_bytes));
        }
        received_bytes -= entry.size;
    }
    if received_bytes == 0 {
        Ok((entries.len(), 0))
    } else {
        Err(CliError::Crypto(
            crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
        ))
    }
}

fn dir_is_non_empty(path: &Path) -> Result<bool, CliError> {
    let mut it = fs::read_dir(path)
        .map_err(|e| CliError::General(format!("failed to read directory: {e}")))?;
    Ok(it.next().is_some())
}

#[derive(Debug, Serialize)]
struct SendJsonOut {
    ok: bool,
    drop_id: String,
    url: String,
    wire_version: u8,
    bytes: u64,
    ciphertext_bytes: u64,
    chunks: u32,
    password_protected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    licensed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_files: Option<Vec<BundleFileEntry>>,
}

#[derive(Debug, Serialize)]
struct MultiSendJsonOut {
    ok: bool,
    drops: Vec<MultiSendDropEntry>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum MultiSendDropEntry {
    Ok(SendJsonOut),
    Err {
        ok: bool,
        file: String,
        error: MultiSendJsonError,
    },
}

#[derive(Debug, Serialize)]
struct MultiSendJsonError {
    code: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
}

#[derive(Debug, Serialize)]
struct ReceiveBundleFileOut {
    name: String,
    size: u64,
    sha256: String,
}

#[derive(Debug, Serialize)]
struct ReceiveJsonOut {
    ok: bool,
    drop_id: String,
    output: String,
    bytes: u64,
    chunks: u64,
    sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_files: Option<Vec<ReceiveBundleFileOut>>,
}

#[derive(Debug, Serialize)]
struct CancelJsonOut {
    ok: bool,
    drop_id: String,
    deleted: bool,
}

pub struct SendOptions {
    pub files: Vec<PathBuf>,
    pub stdin: bool,
    pub name: Option<String>,
    pub host: Option<String>,
    pub tor_mode: TorMode,
    pub json: bool,
    pub no_qr: bool,
    pub no_resume: bool,
    pub fresh: bool,
    pub no_name_in_url: bool,
    pub wire_format: WireFormat,
    pub separate: bool,
    pub batch_size: Option<u32>,
    pub no_batch: bool,
    pub license: Option<String>,
    pub ttl: Option<String>,
    pub password: Option<String>,
    pub password_file: Option<PathBuf>,
    pub password_stdin: bool,
}

pub struct ReceiveOptions {
    pub url: Option<String>,
    pub output: Option<PathBuf>,
    pub host: Option<String>,
    pub tor_mode: TorMode,
    pub json: bool,
    pub force: bool,
    pub no_resume: bool,
    pub batch_size: Option<u32>,
    pub no_batch: bool,
    pub password: Option<String>,
    pub password_file: Option<PathBuf>,
    pub password_stdin: bool,
}

pub struct CancelOptions {
    pub target: String,
    pub host: Option<String>,
    pub tor_mode: TorMode,
    pub json: bool,
}

pub fn run_send(mut opts: SendOptions, interrupted: &AtomicBool) -> Result<(), CliError> {
    if opts.batch_size == Some(0) {
        return Err(CliError::Usage("--batch-size must be >= 1".to_string()));
    }
    if opts.stdin && !opts.files.is_empty() {
        return Err(CliError::Usage(
            "--stdin cannot be combined with positional FILE arguments".to_string(),
        ));
    }
    if !opts.stdin && opts.files.is_empty() {
        return Err(CliError::Usage(
            "send requires at least one regular file path or --stdin".to_string(),
        ));
    }
    if opts.stdin && opts.password_stdin {
        return Err(CliError::Usage(
            "cannot read both payload (--stdin) and password (--password-stdin) from stdin; use --password-file or --password".to_string(),
        ));
    }
    if !opts.stdin && opts.name.is_some() {
        return Err(CliError::Usage(
            "--name is only valid with --stdin".to_string(),
        ));
    }
    if opts.stdin && opts.separate {
        return Err(CliError::Usage(
            "--separate cannot be combined with --stdin".to_string(),
        ));
    }

    let is_multi = !opts.stdin && opts.files.len() > 1;
    let use_bundle = is_multi && opts.wire_format == WireFormat::V2 && !opts.separate;
    let use_separate = is_multi && !use_bundle;
    if use_separate && opts.license.is_some() {
        return Err(CliError::Usage(
            "Multi-file sends in separate mode require one license per file. Omit --separate (with --wire-format v2) to bundle into one licensed drop, or send files one at a time.".to_string(),
        ));
    }

    // Validate bundle files & 4 KiB metadata limit locally BEFORE any network call.
    let validated_bundle = if use_bundle {
        Some(validate_bundle_files(&opts.files, opts.no_name_in_url)?)
    } else {
        None
    };

    // Resolve optional password locally ONCE BEFORE any network call or loop.
    // (--password-stdin must consume stdin exactly once.)
    let password = resolve_explicit_password(
        &mut opts.password,
        opts.password_file.as_deref(),
        opts.password_stdin,
    )?;

    // Parse and validate --license and --ttl locally BEFORE any network call.
    let parsed_license: Option<(String, LicensePayload)> = match opts.license.as_deref() {
        Some(raw) => {
            let blob = read_value_or_file(raw)?;
            let payload = parse_blob_unverified(&blob)
                .map_err(|e| CliError::Usage(format!("invalid --license blob: {e}")))?;
            Some((blob, payload))
        }
        None => None,
    };
    let ttl_secs: Option<u64> = match opts.ttl.as_deref() {
        Some(raw) => Some(
            parse_duration_secs(raw)
                .map_err(|e| CliError::Usage(format!("invalid --ttl value: {e}")))?,
        ),
        None => None,
    };

    let host = resolve_host(opts.host.as_deref())?;
    let tor_resolution = resolve_tor_for_host(&opts.tor_mode, &host)?;
    warn_if_cleartext_http(&host, opts.json);

    let client = RelayHttpClient::new(host.clone(), tor_resolution)?;

    if opts.stdin {
        let mut buf = Zeroizing::new(Vec::new());
        io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| CliError::General(format!("failed to read stdin: {e}")))?;
        let out = send_from_bytes(&StdinSendParams {
            data: &buf,
            custom_name: opts.name.as_deref(),
            client: &client,
            host: &host,
            password: password.as_deref().map(|s| s.as_str()),
            license: parsed_license
                .as_ref()
                .map(|(b, p)| (b.as_str(), p.max_drop_bytes)),
            ttl_secs,
            opts: &opts,
            interrupted,
        })?;
        drop(buf);
        drop(password);
        emit_single_send_output(&out, opts.json, opts.no_qr)?;
        return Ok(());
    }

    let state_dir = if !opts.no_resume {
        Some(resolve_state_dir()?)
    } else {
        None
    };

    let files = std::mem::take(&mut opts.files);
    if let Some(bundle) = validated_bundle {
        let out = send_bundle(&BundleSendParams {
            bundle,
            client: &client,
            host: &host,
            state_dir: state_dir.as_deref(),
            password: password.as_deref().map(|s| s.as_str()),
            license: parsed_license
                .as_ref()
                .map(|(b, p)| (b.as_str(), p.max_drop_bytes)),
            ttl_secs,
            opts: &opts,
            interrupted,
        })?;
        drop(password);
        emit_single_send_output(&out, opts.json, opts.no_qr)?;
        return Ok(());
    }
    if !is_multi {
        let out = send_one_file(
            &files[0],
            &client,
            &host,
            state_dir.as_deref(),
            password.as_deref().map(|s| s.as_str()),
            parsed_license
                .as_ref()
                .map(|(b, p)| (b.as_str(), p.max_drop_bytes)),
            ttl_secs,
            &opts,
            false,
            interrupted,
        )?;
        drop(password);
        emit_single_send_output(&out, opts.json, opts.no_qr)?;
        return Ok(());
    }

    let total = files.len();
    let mut json_entries: Vec<MultiSendDropEntry> = Vec::with_capacity(total);
    let mut succeeded = 0usize;
    let mut failures: Vec<(String, String)> = Vec::new();
    let mut worst_exit: Option<u8> = None;

    for (idx, file_path) in files.iter().enumerate() {
        if interrupted.load(Ordering::SeqCst) {
            drop(password);
            return Err(CliError::Interrupted);
        }
        let display_name = file_path.display().to_string();
        if !opts.json {
            let _ = writeln!(
                io::stderr(),
                "Uploading [{}/{}]: {}",
                idx + 1,
                total,
                display_name
            );
        }
        match send_one_file(
            file_path,
            &client,
            &host,
            state_dir.as_deref(),
            password.as_deref().map(|s| s.as_str()),
            None,
            ttl_secs,
            &opts,
            true,
            interrupted,
        ) {
            Ok(out) => {
                succeeded += 1;
                if opts.json {
                    json_entries.push(MultiSendDropEntry::Ok(out.into_json_out()));
                } else {
                    println!("{}", out.share_url.as_str());
                    if out.password_protected {
                        let _ = writeln!(
                            io::stderr(),
                            "Password-protected link — share the password separately. If lost, the file cannot be decrypted."
                        );
                    }
                    if out.licensed == Some(true) {
                        if let Some(ref tier) = out.tier {
                            let _ = writeln!(io::stderr(), "Licensed drop (tier: {tier}).");
                        } else {
                            let _ = writeln!(io::stderr(), "Licensed drop.");
                        }
                    }
                    if let Some(ref exp) = out.expires_at {
                        let _ = writeln!(io::stderr(), "{}", format_expires_human(exp));
                    }
                    if idx + 1 < total {
                        let _ = writeln!(io::stderr());
                    }
                }
            }
            Err(CliError::Interrupted) => {
                drop(password);
                return Err(CliError::Interrupted);
            }
            Err(err) => {
                let code = err.exit_code();
                worst_exit = Some(worst_exit.map_or(code, |prev| prev.max(code)));
                failures.push((display_name.clone(), err.error_code_str().to_string()));
                if opts.json {
                    json_entries.push(MultiSendDropEntry::Err {
                        ok: false,
                        file: display_name,
                        error: MultiSendJsonError {
                            code: err.error_code_str().to_string(),
                            message: err.user_message(),
                            hint: err.hint(),
                        },
                    });
                } else {
                    let _ = writeln!(
                        io::stderr(),
                        "error ({}): {}",
                        display_name,
                        err.user_message()
                    );
                    if let Some(hint) = err.hint() {
                        let _ = writeln!(io::stderr(), "hint: {hint}");
                    }
                    if idx + 1 < total {
                        let _ = writeln!(io::stderr());
                    }
                }
            }
        }
    }

    drop(password);

    if opts.json {
        let combined = MultiSendJsonOut {
            ok: failures.is_empty(),
            drops: json_entries,
        };
        let line = serde_json::to_string(&combined)
            .map_err(|e| CliError::General(format!("failed to serialize output: {e}")))?;
        println!("{line}");
    } else {
        let _ = writeln!(
            io::stderr(),
            "Completed: {succeeded}/{total} files uploaded"
        );
        if !failures.is_empty() {
            for (name, code) in &failures {
                let _ = writeln!(io::stderr(), "  failed: {name} ({code})");
            }
        }
    }

    if let Some(code) = worst_exit {
        return Err(CliError::BatchFailed(code));
    }
    Ok(())
}

struct SendOneOutcome {
    drop_id: String,
    share_url: Zeroizing<String>,
    wire_version: u8,
    bytes: u64,
    ciphertext_bytes: u64,
    chunks: u32,
    password_protected: bool,
    expires_at: Option<String>,
    licensed: Option<bool>,
    tier: Option<String>,
    bundle_files: Option<Vec<BundleFileEntry>>,
}

impl SendOneOutcome {
    fn into_json_out(self) -> SendJsonOut {
        SendJsonOut {
            ok: true,
            drop_id: self.drop_id,
            url: self.share_url.to_string(),
            wire_version: self.wire_version,
            bytes: self.bytes,
            ciphertext_bytes: self.ciphertext_bytes,
            chunks: self.chunks,
            password_protected: self.password_protected,
            expires_at: self.expires_at,
            licensed: self.licensed,
            tier: self.tier,
            bundle_files: self.bundle_files,
        }
    }
}

fn emit_single_send_output(
    out: &SendOneOutcome,
    json_mode: bool,
    no_qr: bool,
) -> Result<(), CliError> {
    if json_mode {
        let json_out = SendJsonOut {
            ok: true,
            drop_id: out.drop_id.clone(),
            url: out.share_url.to_string(),
            wire_version: out.wire_version,
            bytes: out.bytes,
            ciphertext_bytes: out.ciphertext_bytes,
            chunks: out.chunks,
            password_protected: out.password_protected,
            expires_at: out.expires_at.clone(),
            licensed: out.licensed,
            tier: out.tier.clone(),
            bundle_files: out.bundle_files.clone(),
        };
        let line = serde_json::to_string(&json_out)
            .map_err(|e| CliError::General(format!("failed to serialize output: {e}")))?;
        println!("{line}");
    } else {
        if !no_qr && io::stderr().is_terminal() {
            if let Some(qr) = render_qr_unicode(&out.share_url) {
                let _ = write!(io::stderr(), "\n{qr}\n");
            }
        }
        println!("{}", out.share_url.as_str());
        if let Some(ref bfiles) = out.bundle_files {
            let _ = writeln!(
                io::stderr(),
                "Bundle: {} files ({} bytes)",
                bfiles.len(),
                out.bytes
            );
        }
        if out.password_protected {
            let _ = writeln!(
                io::stderr(),
                "Password-protected link — share the password separately. If lost, the file cannot be decrypted."
            );
        }
        if out.licensed == Some(true) {
            if let Some(ref tier) = out.tier {
                let _ = writeln!(io::stderr(), "Licensed drop (tier: {tier}).");
            } else {
                let _ = writeln!(io::stderr(), "Licensed drop.");
            }
        }
        if let Some(ref exp) = out.expires_at {
            let _ = writeln!(io::stderr(), "{}", format_expires_human(exp));
        }
    }
    Ok(())
}

trait PayloadSource {
    fn seek_to(&mut self, offset: u64) -> Result<(), CliError>;
    fn read_exact_bytes(&mut self, buf: &mut [u8]) -> Result<(), CliError>;
}

impl PayloadSource for File {
    fn seek_to(&mut self, offset: u64) -> Result<(), CliError> {
        self.seek(SeekFrom::Start(offset))
            .map_err(|e| CliError::General(format!("failed to seek input file: {e}")))?;
        Ok(())
    }

    fn read_exact_bytes(&mut self, buf: &mut [u8]) -> Result<(), CliError> {
        self.read_exact(buf)
            .map_err(|e| CliError::General(format!("failed to read input file: {e}")))
    }
}

struct ConcatReader {
    files: Vec<(PathBuf, u64)>,
    current_idx: usize,
    current_file: Option<File>,
    current_remaining: u64,
}

impl ConcatReader {
    fn new(files: Vec<(PathBuf, u64)>) -> Self {
        Self {
            files,
            current_idx: 0,
            current_file: None,
            current_remaining: 0,
        }
    }
}

impl PayloadSource for ConcatReader {
    fn seek_to(&mut self, mut offset: u64) -> Result<(), CliError> {
        self.current_file = None;
        self.current_remaining = 0;
        for (idx, (path, size)) in self.files.iter().enumerate() {
            if offset < *size {
                let mut f = File::open(path)
                    .map_err(|e| CliError::General(format!("failed to open input file: {e}")))?;
                f.seek(SeekFrom::Start(offset))
                    .map_err(|e| CliError::General(format!("failed to seek input file: {e}")))?;
                self.current_idx = idx;
                self.current_file = Some(f);
                self.current_remaining = *size - offset;
                return Ok(());
            }
            offset -= *size;
        }
        if offset == 0 {
            self.current_idx = self.files.len();
            Ok(())
        } else {
            Err(CliError::General(
                "seek offset exceeds total bundle size".to_string(),
            ))
        }
    }

    fn read_exact_bytes(&mut self, mut buf: &mut [u8]) -> Result<(), CliError> {
        while !buf.is_empty() {
            if self.current_remaining == 0 {
                self.current_file = None;
                while self.current_idx < self.files.len() && self.files[self.current_idx].1 == 0 {
                    self.current_idx += 1;
                }
                if self.current_idx >= self.files.len() {
                    return Err(CliError::General(
                        "unexpected EOF while reading bundle files".to_string(),
                    ));
                }
                let (ref path, size) = self.files[self.current_idx];
                let f = File::open(path)
                    .map_err(|e| CliError::General(format!("failed to open input file: {e}")))?;
                self.current_file = Some(f);
                self.current_remaining = size;
            }
            let take = (buf.len() as u64).min(self.current_remaining) as usize;
            let file = self
                .current_file
                .as_mut()
                .ok_or_else(|| CliError::General("internal bundle reader error".to_string()))?;
            let n = file
                .read(&mut buf[..take])
                .map_err(|e| CliError::General(format!("failed to read input file: {e}")))?;
            if n == 0 {
                return Err(CliError::General(
                    "input file truncated during bundle upload".to_string(),
                ));
            }
            self.current_remaining -= n as u64;
            buf = &mut buf[n..];
            if self.current_remaining == 0 {
                self.current_file = None;
                self.current_idx += 1;
            }
        }
        Ok(())
    }
}

struct ValidatedBundle {
    canonical_paths: Vec<PathBuf>,
    entries: Vec<BundleFileEntry>,
    total_size: u64,
    metadata_bytes: Vec<u8>,
}

fn validate_bundle_files(
    files: &[PathBuf],
    omit_filenames: bool,
) -> Result<ValidatedBundle, CliError> {
    let mut canonical_paths = Vec::with_capacity(files.len());
    let mut entries = Vec::with_capacity(files.len());
    let mut seen_lower: HashSet<String> = HashSet::with_capacity(files.len());
    let mut total_size: u64 = 0;

    for (idx, file_path) in files.iter().enumerate() {
        if file_path.as_os_str() == "-" {
            return Err(CliError::Usage(
                "stdin ('-') is not supported in file list; pass regular file paths".to_string(),
            ));
        }
        let meta = fs::metadata(file_path).map_err(|e| {
            CliError::Usage(format!(
                "cannot stat input file '{}': {e}",
                file_path.display()
            ))
        })?;
        if !meta.is_file() {
            return Err(CliError::Usage(format!(
                "send requires regular files ('{}' is not a regular file)",
                file_path.display()
            )));
        }
        let canonical = fs::canonicalize(file_path).map_err(|e| {
            CliError::General(format!(
                "cannot canonicalize input file '{}': {e}",
                file_path.display()
            ))
        })?;
        let size = meta.len();
        total_size = total_size
            .checked_add(size)
            .ok_or_else(|| CliError::Usage("bundle total size overflow".to_string()))?;

        let name = if omit_filenames {
            format!("file-{:02}.bin", idx + 1)
        } else {
            let raw_name = file_path
                .file_name()
                .and_then(|s| s.to_str())
                .or_else(|| canonical.file_name().and_then(|s| s.to_str()))
                .ok_or_else(|| {
                    CliError::Usage(format!(
                        "invalid UTF-8 filename for bundle entry '{}'",
                        file_path.display()
                    ))
                })?;
            sanitize_filename(raw_name).ok_or_else(|| {
                CliError::Usage(format!(
                    "filename '{}' is not valid for a bundle (empty, reserved, or >100 bytes)",
                    file_path.display()
                ))
            })?
        };

        let lower = name.to_lowercase();
        if !seen_lower.insert(lower) {
            return Err(CliError::Usage(format!(
                "duplicate filename in bundle (case-insensitive): '{name}'"
            )));
        }

        canonical_paths.push(canonical);
        entries.push(BundleFileEntry {
            name,
            size,
            mime: None,
        });
    }

    let meta_json = BundleMetadataJson {
        kind: "bundle".to_string(),
        files: entries.clone(),
    };
    let metadata_bytes = serde_json::to_vec(&meta_json)
        .map_err(|e| CliError::General(format!("failed to serialize bundle metadata: {e}")))?;
    if metadata_bytes.len() > MAX_METADATA_BYTES {
        return Err(CliError::Usage(
            "bundle metadata exceeds 4 KiB limit; send fewer files or shorter filenames"
                .to_string(),
        ));
    }

    Ok(ValidatedBundle {
        canonical_paths,
        entries,
        total_size,
        metadata_bytes,
    })
}

struct BundleSendParams<'a> {
    bundle: ValidatedBundle,
    client: &'a RelayHttpClient,
    host: &'a str,
    state_dir: Option<&'a Path>,
    password: Option<&'a str>,
    license: Option<(&'a str, u64)>,
    ttl_secs: Option<u64>,
    opts: &'a SendOptions,
    interrupted: &'a AtomicBool,
}

fn send_bundle(p: &BundleSendParams<'_>) -> Result<SendOneOutcome, CliError> {
    let mut bundle_state_files: Vec<BundleUploadFileState> =
        Vec::with_capacity(p.bundle.entries.len());
    let combined_sha256 = if p.opts.no_resume {
        String::new()
    } else {
        let mut combined_hasher = Sha256::new();
        for (path, entry) in p.bundle.canonical_paths.iter().zip(p.bundle.entries.iter()) {
            let file_sha = sha256_file(path, p.interrupted)?;
            combined_hasher.update(file_sha.as_bytes());
            combined_hasher.update([0u8]);
            bundle_state_files.push(BundleUploadFileState {
                path: path.to_string_lossy().to_string(),
                name: entry.name.clone(),
                size: entry.size,
                sha256: file_sha,
            });
        }
        hex::encode(combined_hasher.finalize())
    };

    let subject = {
        let mut s = String::from("bundle:");
        for (i, cp) in p.bundle.canonical_paths.iter().enumerate() {
            if i > 0 {
                s.push('\0');
            }
            s.push_str(&cp.to_string_lossy());
        }
        s
    };
    let state_key = derive_state_key("upload", p.host, &subject);
    let _lock = match p.state_dir {
        Some(dir) => Some(StateLock::acquire(dir, &state_key)?),
        None => None,
    };

    let mut resumed_from_state = false;
    let existing_state: Option<UploadState> = match p.state_dir {
        Some(dir) => read_state(dir, &state_key)?,
        None => None,
    };

    if p.opts.fresh {
        if let Some(old) = &existing_state {
            let _ = p.client.delete_drop(&old.drop_id, p.interrupted);
            if let Some(dir) = p.state_dir {
                remove_state(dir, &state_key);
            }
        }
    }

    let FreshUpload {
        drop_id,
        dek,
        mut sealer,
        wire_version,
        metadata_bytes,
        state: mut upload_state_opt,
        expires_at: mut drop_expires_at,
        max_batch_chunks,
        licensed: drop_licensed,
        tier: drop_tier,
    } = if !p.opts.fresh {
        if let Some(st) = existing_state {
            if p.license.is_some() && !st.licensed.unwrap_or(false) {
                return Err(CliError::Usage(
                    "Cannot add license on resumed upload. Use --fresh.".to_string(),
                ));
            }
            if st.file_size != p.bundle.total_size
                || st.file_sha256 != combined_sha256
                || st.bundle_files.as_deref() != Some(bundle_state_files.as_slice())
            {
                return Err(CliError::General(
                    "input file(s) changed since previous upload; pass --fresh to start a new drop"
                        .to_string(),
                ));
            }
            let dek = decode_dek_fragment(&st.dek)?;
            let salt = decode_fixed_hex::<SALT_LEN>(&st.salt)?;
            let nonce_prefix = decode_fixed_hex::<NONCE_PREFIX_LEN>(&st.nonce_prefix)?;
            let saved_meta_bytes = match st.metadata_bytes.as_deref() {
                Some(b64) if !b64.is_empty() => URL_SAFE_NO_PAD.decode(b64).map_err(|_| {
                    CliError::General("corrupted metadata in resume state".to_string())
                })?,
                _ => p.bundle.metadata_bytes.clone(),
            };
            let sealer = StreamSealer::resume_v2(
                &dek,
                p.bundle.total_size,
                &saved_meta_bytes,
                salt,
                nonce_prefix,
                st.next_chunk_index,
            )
            .map_err(CliError::from_format_error)?;
            resumed_from_state = true;
            if !p.opts.json {
                let _ = writeln!(
                    io::stderr(),
                    "Resuming bundle upload from chunk {}/{}...",
                    st.next_chunk_index,
                    st.total_chunks
                );
            }
            let saved_max_batch = st.max_batch_chunks;
            let saved_licensed = st.licensed;
            FreshUpload {
                drop_id: st.drop_id.clone(),
                dek,
                sealer,
                wire_version: 2,
                metadata_bytes: saved_meta_bytes,
                state: Some(st),
                expires_at: None,
                max_batch_chunks: saved_max_batch,
                licensed: saved_licensed,
                tier: None,
            }
        } else {
            init_fresh_upload(&FreshUploadParams {
                client: p.client,
                host: p.host,
                file_size: p.bundle.total_size,
                file_sha256: &combined_sha256,
                wire_format: WireFormat::V2,
                metadata_bytes: &p.bundle.metadata_bytes,
                omit_filename: p.opts.no_name_in_url,
                bundle_files: Some(bundle_state_files),
                state_dir: p.state_dir,
                state_key: &state_key,
                json_mode: p.opts.json,
                ttl_secs: p.ttl_secs,
                license: p.license,
                interrupted: p.interrupted,
            })?
        }
    } else {
        init_fresh_upload(&FreshUploadParams {
            client: p.client,
            host: p.host,
            file_size: p.bundle.total_size,
            file_sha256: &combined_sha256,
            wire_format: WireFormat::V2,
            metadata_bytes: &p.bundle.metadata_bytes,
            omit_filename: p.opts.no_name_in_url,
            bundle_files: Some(bundle_state_files),
            state_dir: p.state_dir,
            state_key: &state_key,
            json_mode: p.opts.json,
            ttl_secs: p.ttl_secs,
            license: p.license,
            interrupted: p.interrupted,
        })?
    };

    let total_wire_bytes = sealer.total_wire_bytes();
    let total_chunks = sealer.total_chunks();
    let reader_files: Vec<(PathBuf, u64)> = p
        .bundle
        .canonical_paths
        .iter()
        .zip(p.bundle.entries.iter())
        .map(|(cp, e)| (cp.clone(), e.size))
        .collect();
    let mut reader = ConcatReader::new(reader_files);
    reader.seek_to(sealer.file_offset())?;

    upload_stream_chunks(&mut UploadLoopParams {
        source: &mut reader,
        client: p.client,
        drop_id: &drop_id,
        dek: &dek,
        sealer: &mut sealer,
        wire_version,
        file_size: p.bundle.total_size,
        metadata_bytes: &metadata_bytes,
        state_dir: p.state_dir,
        state_key: &state_key,
        upload_state_opt: &mut upload_state_opt,
        drop_expires_at: &mut drop_expires_at,
        resumed_from_state,
        max_batch_chunks,
        opts: p.opts,
        interrupted: p.interrupted,
    })?;

    if let Some(dir) = p.state_dir {
        remove_state(dir, &state_key);
    }

    let password_protected = p.password.is_some();
    let share_url = Zeroizing::new(if let Some(pw) = p.password {
        let (pw_salt, wrapped_dek) = wrap_dek_with_password(pw.as_bytes(), &dek)
            .map_err(|e| CliError::Crypto(e.to_string()))?;
        build_protected_share_url(p.host, &drop_id, &pw_salt, &wrapped_dek, None)
    } else {
        build_share_url(p.host, &drop_id, &dek, None)
    });

    Ok(SendOneOutcome {
        drop_id,
        share_url,
        wire_version,
        bytes: p.bundle.total_size,
        ciphertext_bytes: total_wire_bytes,
        chunks: total_chunks,
        password_protected,
        expires_at: drop_expires_at,
        licensed: drop_licensed,
        tier: drop_tier,
        bundle_files: Some(p.bundle.entries.clone()),
    })
}

struct UploadLoopParams<'a, S: PayloadSource> {
    source: &'a mut S,
    client: &'a RelayHttpClient,
    drop_id: &'a str,
    dek: &'a [u8; 32],
    sealer: &'a mut StreamSealer,
    wire_version: u8,
    file_size: u64,
    metadata_bytes: &'a [u8],
    state_dir: Option<&'a Path>,
    state_key: &'a str,
    upload_state_opt: &'a mut Option<UploadState>,
    drop_expires_at: &'a mut Option<String>,
    resumed_from_state: bool,
    max_batch_chunks: Option<u32>,
    opts: &'a SendOptions,
    interrupted: &'a AtomicBool,
}

struct SealedBatch {
    start_idx: u32,
    count: u32,
    is_final: bool,
    body: Vec<u8>,
    wire_bytes: u64,
    next_chunk_index: u32,
}

fn seal_next_batch<S: PayloadSource>(
    source: &mut S,
    sealer: &mut StreamSealer,
    batch_size: u32,
    total_chunks: u32,
) -> Result<SealedBatch, CliError> {
    let start_idx = sealer.current_chunk_index();
    let count = batch_size.min(total_chunks - start_idx);
    let is_final = start_idx + count == total_chunks;

    let mut batch_body = Vec::with_capacity((count as usize) * (4 + 65_552) + HEADER_LEN);
    let mut batch_wire_bytes: u64 = 0;
    for _ in 0..count {
        let need = sealer.next_plaintext_needed();
        let mut slice_buf = Zeroizing::new(vec![0u8; need]);
        if need > 0 {
            source.read_exact_bytes(&mut slice_buf)?;
        }
        let (wire_chunk, _) = sealer
            .seal_next_chunk(&slice_buf)
            .map_err(CliError::from_format_error)?;
        drop(slice_buf);
        let len_u32 = u32::try_from(wire_chunk.len())
            .map_err(|_| CliError::General("chunk length overflow".to_string()))?;
        batch_body.extend_from_slice(&len_u32.to_be_bytes());
        batch_body.extend_from_slice(&wire_chunk);
        batch_wire_bytes = batch_wire_bytes.saturating_add(wire_chunk.len() as u64);
    }

    Ok(SealedBatch {
        start_idx,
        count,
        is_final,
        body: batch_body,
        wire_bytes: batch_wire_bytes,
        next_chunk_index: sealer.current_chunk_index(),
    })
}

fn upload_stream_chunks<S: PayloadSource + Send>(
    p: &mut UploadLoopParams<'_, S>,
) -> Result<(), CliError> {
    let total_wire_bytes = p.sealer.total_wire_bytes();
    let total_chunks = p.sealer.total_chunks();
    let progress = ProgressBar::new("Uploading", total_wire_bytes, p.opts.json);

    let mut acked_wire_bytes: u64 =
        u64::from(p.sealer.current_chunk_index()).saturating_mul(65_552);
    if p.sealer.current_chunk_index() > 0 {
        acked_wire_bytes = acked_wire_bytes.saturating_add(HEADER_LEN as u64);
    }
    let mut first_resumed_chunk = p.resumed_from_state;
    let mut chunks_since_state_write: u32 = 0;
    let mut last_state_write = Instant::now();
    let batch_size = compute_batch_size(
        p.max_batch_chunks,
        p.opts.batch_size,
        p.opts.no_batch,
        p.client.is_tor_active(),
    );

    if batch_size <= 1 {
        while !p.sealer.is_done() {
            if p.interrupted.load(Ordering::SeqCst) {
                if chunks_since_state_write > 0 {
                    if let (Some(dir), Some(st)) = (p.state_dir, p.upload_state_opt.as_ref()) {
                        let _ = write_state_atomic(dir, p.state_key, st);
                    }
                }
                progress.finish();
                return Err(CliError::Interrupted);
            }

            let chunk_idx = p.sealer.current_chunk_index();
            let need = p.sealer.next_plaintext_needed();
            let is_final = p.sealer.next_is_final();

            let mut slice_buf = Zeroizing::new(vec![0u8; need]);
            if need > 0 {
                if let Err(e) = p.source.read_exact_bytes(&mut slice_buf) {
                    if let Some(dir) = p.state_dir {
                        remove_state(dir, p.state_key);
                    }
                    progress.finish();
                    return Err(e);
                }
            }

            let (wire_chunk, _) = match p
                .sealer
                .seal_next_chunk(&slice_buf)
                .map_err(CliError::from_format_error)
            {
                Ok(v) => v,
                Err(e) => {
                    if let Some(dir) = p.state_dir {
                        remove_state(dir, p.state_key);
                    }
                    progress.finish();
                    return Err(e);
                }
            };
            drop(slice_buf);

            match p
                .client
                .put_chunk(p.drop_id, chunk_idx, &wire_chunk, is_final, p.interrupted)
            {
                Ok(PutChunkOutcome::Ok(put_resp)) => {
                    first_resumed_chunk = false;
                    if let Some(exp) = put_resp.expires_at {
                        *p.drop_expires_at = Some(exp);
                    }
                    acked_wire_bytes = acked_wire_bytes.saturating_add(wire_chunk.len() as u64);
                    progress.update(acked_wire_bytes);

                    if let (Some(dir), Some(st)) = (p.state_dir, p.upload_state_opt.as_mut()) {
                        st.next_chunk_index = p.sealer.current_chunk_index();
                        chunks_since_state_write = chunks_since_state_write.saturating_add(1);
                        if chunks_since_state_write >= STATE_WRITE_CHUNK_INTERVAL
                            || last_state_write.elapsed() >= STATE_WRITE_TIME_INTERVAL
                        {
                            write_state_atomic(dir, p.state_key, st)?;
                            chunks_since_state_write = 0;
                            last_state_write = Instant::now();
                        }
                    }
                }
                Ok(PutChunkOutcome::OutOfOrder { expected_index }) => {
                    if !first_resumed_chunk {
                        if let Some(dir) = p.state_dir {
                            remove_state(dir, p.state_key);
                        }
                        progress.finish();
                        return Err(CliError::from_relay_status(
                            409,
                            "CHUNK_OUT_OF_ORDER".to_string(),
                            "chunk index out of order".to_string(),
                        ));
                    }
                    first_resumed_chunk = false;
                    let target_idx = match expected_index {
                        Some(exp) if exp > chunk_idx && exp <= total_chunks => exp,
                        None => chunk_idx.saturating_add(1),
                        Some(_) => {
                            if let Some(dir) = p.state_dir {
                                remove_state(dir, p.state_key);
                            }
                            progress.finish();
                            return Err(CliError::from_relay_status(
                                409,
                                "CHUNK_OUT_OF_ORDER".to_string(),
                                "chunk index out of order".to_string(),
                            ));
                        }
                    };
                    if target_idx == total_chunks {
                        break;
                    }
                    let salt = p.sealer.salt();
                    let nonce_prefix = p.sealer.nonce_prefix();
                    *p.sealer = if p.wire_version == 2 {
                        StreamSealer::resume_v2(
                            p.dek,
                            p.file_size,
                            p.metadata_bytes,
                            salt,
                            nonce_prefix,
                            target_idx,
                        )
                        .map_err(CliError::from_format_error)?
                    } else {
                        StreamSealer::resume(p.dek, p.file_size, salt, nonce_prefix, target_idx)
                            .map_err(CliError::from_format_error)?
                    };
                    p.source.seek_to(p.sealer.file_offset())?;
                    acked_wire_bytes = u64::from(target_idx)
                        .saturating_mul(65_552)
                        .saturating_add(HEADER_LEN as u64);
                    if let (Some(dir), Some(st)) = (p.state_dir, p.upload_state_opt.as_mut()) {
                        st.next_chunk_index = target_idx;
                        write_state_atomic(dir, p.state_key, st)?;
                        chunks_since_state_write = 0;
                        last_state_write = Instant::now();
                    }
                    continue;
                }
                Err(CliError::Relay {
                    status: 409,
                    ref code,
                    ..
                }) if first_resumed_chunk && code == "DROP_FINALIZED" && is_final => {
                    break;
                }
                Err(err) => {
                    if is_unrecoverable_upload_error(&err) {
                        if let Some(dir) = p.state_dir {
                            remove_state(dir, p.state_key);
                        }
                    } else if chunks_since_state_write > 0 {
                        if let (Some(dir), Some(st)) = (p.state_dir, p.upload_state_opt.as_ref()) {
                            let _ = write_state_atomic(dir, p.state_key, st);
                        }
                    }
                    progress.finish();
                    return Err(err);
                }
            }
        }
    } else {
        // Step A: Run the first resumed batch synchronously so 409 OutOfOrder seek
        // recovery stays deterministic and zero-waste before entering the pipeline.
        while !p.sealer.is_done() && first_resumed_chunk {
            if p.interrupted.load(Ordering::SeqCst) {
                if chunks_since_state_write > 0 {
                    if let (Some(dir), Some(st)) = (p.state_dir, p.upload_state_opt.as_ref()) {
                        let _ = write_state_atomic(dir, p.state_key, st);
                    }
                }
                progress.finish();
                return Err(CliError::Interrupted);
            }

            let batch = match seal_next_batch(p.source, p.sealer, batch_size, total_chunks) {
                Ok(b) => b,
                Err(e) => {
                    if let Some(dir) = p.state_dir {
                        remove_state(dir, p.state_key);
                    }
                    progress.finish();
                    return Err(e);
                }
            };

            match p.client.batch_put_chunks(
                p.drop_id,
                batch.start_idx,
                batch.count,
                &batch.body,
                batch.is_final,
                p.interrupted,
            ) {
                Ok(PutChunkBatchOutcome::Ok(put_resp)) => {
                    first_resumed_chunk = false;
                    if let Some(exp) = put_resp.expires_at {
                        *p.drop_expires_at = Some(exp);
                    }
                    acked_wire_bytes = acked_wire_bytes.saturating_add(batch.wire_bytes);
                    progress.update(acked_wire_bytes);

                    if let (Some(dir), Some(st)) = (p.state_dir, p.upload_state_opt.as_mut()) {
                        st.next_chunk_index = batch.next_chunk_index;
                        chunks_since_state_write =
                            chunks_since_state_write.saturating_add(batch.count);
                        if chunks_since_state_write >= STATE_WRITE_CHUNK_INTERVAL
                            || last_state_write.elapsed() >= STATE_WRITE_TIME_INTERVAL
                        {
                            write_state_atomic(dir, p.state_key, st)?;
                            chunks_since_state_write = 0;
                            last_state_write = Instant::now();
                        }
                    }
                }
                Ok(PutChunkBatchOutcome::OutOfOrder {
                    expected_index: Some(exp),
                    ..
                }) if exp == batch.start_idx + batch.count => {
                    first_resumed_chunk = false;
                    acked_wire_bytes = acked_wire_bytes.saturating_add(batch.wire_bytes);
                    progress.update(acked_wire_bytes);
                    if let (Some(dir), Some(st)) = (p.state_dir, p.upload_state_opt.as_mut()) {
                        st.next_chunk_index = exp;
                        write_state_atomic(dir, p.state_key, st)?;
                        chunks_since_state_write = 0;
                        last_state_write = Instant::now();
                    }
                }
                Ok(PutChunkBatchOutcome::OutOfOrder { expected_index, .. }) => {
                    first_resumed_chunk = false;
                    let target_idx = match expected_index {
                        Some(exp) if exp > batch.start_idx && exp <= total_chunks => exp,
                        _ => {
                            if let Some(dir) = p.state_dir {
                                remove_state(dir, p.state_key);
                            }
                            progress.finish();
                            return Err(CliError::from_relay_status(
                                409,
                                "CHUNK_OUT_OF_ORDER".to_string(),
                                "chunk index out of order".to_string(),
                            ));
                        }
                    };
                    if target_idx == total_chunks {
                        progress.finish();
                        return Ok(());
                    }
                    let salt = p.sealer.salt();
                    let nonce_prefix = p.sealer.nonce_prefix();
                    *p.sealer = if p.wire_version == 2 {
                        StreamSealer::resume_v2(
                            p.dek,
                            p.file_size,
                            p.metadata_bytes,
                            salt,
                            nonce_prefix,
                            target_idx,
                        )
                        .map_err(CliError::from_format_error)?
                    } else {
                        StreamSealer::resume(p.dek, p.file_size, salt, nonce_prefix, target_idx)
                            .map_err(CliError::from_format_error)?
                    };
                    p.source.seek_to(p.sealer.file_offset())?;
                    acked_wire_bytes = u64::from(target_idx)
                        .saturating_mul(65_552)
                        .saturating_add(HEADER_LEN as u64);
                    if let (Some(dir), Some(st)) = (p.state_dir, p.upload_state_opt.as_mut()) {
                        st.next_chunk_index = target_idx;
                        write_state_atomic(dir, p.state_key, st)?;
                        chunks_since_state_write = 0;
                        last_state_write = Instant::now();
                    }
                }
                Ok(PutChunkBatchOutcome::DropFinalized { expires_at, .. }) if batch.is_final => {
                    if let Some(exp) = expires_at {
                        *p.drop_expires_at = Some(exp);
                    }
                    acked_wire_bytes = acked_wire_bytes.saturating_add(batch.wire_bytes);
                    progress.update(acked_wire_bytes);
                    progress.finish();
                    return Ok(());
                }
                Ok(PutChunkBatchOutcome::DropFinalized { .. }) => {
                    if let Some(dir) = p.state_dir {
                        remove_state(dir, p.state_key);
                    }
                    progress.finish();
                    return Err(CliError::from_relay_status(
                        409,
                        "DROP_FINALIZED".to_string(),
                        "drop is already finalized".to_string(),
                    ));
                }
                Err(err) => {
                    if is_unrecoverable_upload_error(&err) {
                        if let Some(dir) = p.state_dir {
                            remove_state(dir, p.state_key);
                        }
                    } else if chunks_since_state_write > 0 {
                        if let (Some(dir), Some(st)) = (p.state_dir, p.upload_state_opt.as_ref()) {
                            let _ = write_state_atomic(dir, p.state_key, st);
                        }
                    }
                    progress.finish();
                    return Err(err);
                }
            }
        }

        // Step B: Remaining batches. Bypass threading when <= 1 batch remains.
        if !p.sealer.is_done() {
            let remaining_chunks = total_chunks.saturating_sub(p.sealer.current_chunk_index());
            if remaining_chunks <= batch_size {
                if p.interrupted.load(Ordering::SeqCst) {
                    if chunks_since_state_write > 0 {
                        if let (Some(dir), Some(st)) = (p.state_dir, p.upload_state_opt.as_ref()) {
                            let _ = write_state_atomic(dir, p.state_key, st);
                        }
                    }
                    progress.finish();
                    return Err(CliError::Interrupted);
                }
                let batch = match seal_next_batch(p.source, p.sealer, batch_size, total_chunks) {
                    Ok(b) => b,
                    Err(e) => {
                        if let Some(dir) = p.state_dir {
                            remove_state(dir, p.state_key);
                        }
                        progress.finish();
                        return Err(e);
                    }
                };
                match p.client.batch_put_chunks(
                    p.drop_id,
                    batch.start_idx,
                    batch.count,
                    &batch.body,
                    batch.is_final,
                    p.interrupted,
                ) {
                    Ok(PutChunkBatchOutcome::Ok(put_resp)) => {
                        if let Some(exp) = put_resp.expires_at {
                            *p.drop_expires_at = Some(exp);
                        }
                        acked_wire_bytes = acked_wire_bytes.saturating_add(batch.wire_bytes);
                        progress.update(acked_wire_bytes);
                        if let (Some(dir), Some(st)) = (p.state_dir, p.upload_state_opt.as_mut()) {
                            st.next_chunk_index = batch.next_chunk_index;
                            chunks_since_state_write =
                                chunks_since_state_write.saturating_add(batch.count);
                            if chunks_since_state_write >= STATE_WRITE_CHUNK_INTERVAL
                                || last_state_write.elapsed() >= STATE_WRITE_TIME_INTERVAL
                            {
                                write_state_atomic(dir, p.state_key, st)?;
                            }
                        }
                    }
                    Ok(PutChunkBatchOutcome::OutOfOrder {
                        expected_index: Some(exp),
                        retried: true,
                    }) if exp == batch.start_idx + batch.count => {
                        acked_wire_bytes = acked_wire_bytes.saturating_add(batch.wire_bytes);
                        progress.update(acked_wire_bytes);
                        if let (Some(dir), Some(st)) = (p.state_dir, p.upload_state_opt.as_mut()) {
                            st.next_chunk_index = exp;
                            write_state_atomic(dir, p.state_key, st)?;
                        }
                    }
                    Ok(PutChunkBatchOutcome::OutOfOrder { .. }) => {
                        if let Some(dir) = p.state_dir {
                            remove_state(dir, p.state_key);
                        }
                        progress.finish();
                        return Err(CliError::from_relay_status(
                            409,
                            "CHUNK_OUT_OF_ORDER".to_string(),
                            "chunk index out of order".to_string(),
                        ));
                    }
                    Ok(PutChunkBatchOutcome::DropFinalized {
                        expires_at,
                        retried: true,
                    }) if batch.is_final => {
                        if let Some(exp) = expires_at {
                            *p.drop_expires_at = Some(exp);
                        }
                        acked_wire_bytes = acked_wire_bytes.saturating_add(batch.wire_bytes);
                        progress.update(acked_wire_bytes);
                    }
                    Ok(PutChunkBatchOutcome::DropFinalized { .. }) => {
                        if let Some(dir) = p.state_dir {
                            remove_state(dir, p.state_key);
                        }
                        progress.finish();
                        return Err(CliError::from_relay_status(
                            409,
                            "DROP_FINALIZED".to_string(),
                            "drop is already finalized".to_string(),
                        ));
                    }
                    Err(err) => {
                        if is_unrecoverable_upload_error(&err) {
                            if let Some(dir) = p.state_dir {
                                remove_state(dir, p.state_key);
                            }
                        } else if chunks_since_state_write > 0 {
                            if let (Some(dir), Some(st)) =
                                (p.state_dir, p.upload_state_opt.as_ref())
                            {
                                let _ = write_state_atomic(dir, p.state_key, st);
                            }
                        }
                        progress.finish();
                        return Err(err);
                    }
                }
            } else {
                // Bounded 1-deep pipeline: producer thread reads & seals batch N+1
                // while main thread uploads batch N sequentially.
                let stop_flag = AtomicBool::new(false);
                let mut completed_final = false;
                let pipeline_res: Result<(), CliError> = thread::scope(|scope| {
                    let (tx, rx) = mpsc::sync_channel::<Result<SealedBatch, CliError>>(1);
                    let sealer = &mut *p.sealer;
                    let source = &mut *p.source;
                    let interrupted = p.interrupted;
                    let stop_ref = &stop_flag;

                    scope.spawn(move || {
                        while !sealer.is_done() {
                            if stop_ref.load(Ordering::SeqCst) || interrupted.load(Ordering::SeqCst)
                            {
                                break;
                            }
                            let res = seal_next_batch(source, sealer, batch_size, total_chunks);
                            let is_err = res.is_err();
                            if tx.send(res).is_err() || is_err {
                                break;
                            }
                        }
                    });

                    while let Ok(item) = rx.recv() {
                        if p.interrupted.load(Ordering::SeqCst) {
                            stop_flag.store(true, Ordering::SeqCst);
                            drop(rx);
                            if chunks_since_state_write > 0 {
                                if let (Some(dir), Some(st)) =
                                    (p.state_dir, p.upload_state_opt.as_ref())
                                {
                                    let _ = write_state_atomic(dir, p.state_key, st);
                                }
                            }
                            return Err(CliError::Interrupted);
                        }

                        let batch = match item {
                            Ok(b) => b,
                            Err(err) => {
                                stop_flag.store(true, Ordering::SeqCst);
                                drop(rx);
                                if let Some(dir) = p.state_dir {
                                    remove_state(dir, p.state_key);
                                }
                                return Err(err);
                            }
                        };

                        match p.client.batch_put_chunks(
                            p.drop_id,
                            batch.start_idx,
                            batch.count,
                            &batch.body,
                            batch.is_final,
                            p.interrupted,
                        ) {
                            Ok(PutChunkBatchOutcome::Ok(put_resp)) => {
                                if let Some(exp) = put_resp.expires_at {
                                    *p.drop_expires_at = Some(exp);
                                }
                                acked_wire_bytes =
                                    acked_wire_bytes.saturating_add(batch.wire_bytes);
                                progress.update(acked_wire_bytes);

                                if let (Some(dir), Some(st)) =
                                    (p.state_dir, p.upload_state_opt.as_mut())
                                {
                                    st.next_chunk_index = batch.next_chunk_index;
                                    chunks_since_state_write =
                                        chunks_since_state_write.saturating_add(batch.count);
                                    if chunks_since_state_write >= STATE_WRITE_CHUNK_INTERVAL
                                        || last_state_write.elapsed() >= STATE_WRITE_TIME_INTERVAL
                                    {
                                        if let Err(e) = write_state_atomic(dir, p.state_key, st) {
                                            stop_flag.store(true, Ordering::SeqCst);
                                            drop(rx);
                                            return Err(e);
                                        }
                                        chunks_since_state_write = 0;
                                        last_state_write = Instant::now();
                                    }
                                }
                                if batch.is_final {
                                    completed_final = true;
                                }
                            }
                            Ok(PutChunkBatchOutcome::OutOfOrder {
                                expected_index: Some(exp),
                                retried: true,
                            }) if exp == batch.start_idx + batch.count => {
                                acked_wire_bytes =
                                    acked_wire_bytes.saturating_add(batch.wire_bytes);
                                progress.update(acked_wire_bytes);
                                if let (Some(dir), Some(st)) =
                                    (p.state_dir, p.upload_state_opt.as_mut())
                                {
                                    st.next_chunk_index = exp;
                                    if let Err(e) = write_state_atomic(dir, p.state_key, st) {
                                        stop_flag.store(true, Ordering::SeqCst);
                                        drop(rx);
                                        return Err(e);
                                    }
                                    chunks_since_state_write = 0;
                                    last_state_write = Instant::now();
                                }
                                if batch.is_final {
                                    completed_final = true;
                                }
                            }
                            Ok(PutChunkBatchOutcome::OutOfOrder { .. }) => {
                                stop_flag.store(true, Ordering::SeqCst);
                                drop(rx);
                                if let Some(dir) = p.state_dir {
                                    remove_state(dir, p.state_key);
                                }
                                return Err(CliError::from_relay_status(
                                    409,
                                    "CHUNK_OUT_OF_ORDER".to_string(),
                                    "chunk index out of order".to_string(),
                                ));
                            }
                            Ok(PutChunkBatchOutcome::DropFinalized {
                                expires_at,
                                retried: true,
                            }) if batch.is_final => {
                                if let Some(exp) = expires_at {
                                    *p.drop_expires_at = Some(exp);
                                }
                                acked_wire_bytes =
                                    acked_wire_bytes.saturating_add(batch.wire_bytes);
                                progress.update(acked_wire_bytes);
                                completed_final = true;
                                stop_flag.store(true, Ordering::SeqCst);
                                drop(rx);
                                break;
                            }
                            Ok(PutChunkBatchOutcome::DropFinalized { .. }) => {
                                stop_flag.store(true, Ordering::SeqCst);
                                drop(rx);
                                if let Some(dir) = p.state_dir {
                                    remove_state(dir, p.state_key);
                                }
                                return Err(CliError::from_relay_status(
                                    409,
                                    "DROP_FINALIZED".to_string(),
                                    "drop is already finalized".to_string(),
                                ));
                            }
                            Err(err) => {
                                stop_flag.store(true, Ordering::SeqCst);
                                drop(rx);
                                if is_unrecoverable_upload_error(&err) {
                                    if let Some(dir) = p.state_dir {
                                        remove_state(dir, p.state_key);
                                    }
                                } else if chunks_since_state_write > 0 {
                                    if let (Some(dir), Some(st)) =
                                        (p.state_dir, p.upload_state_opt.as_ref())
                                    {
                                        let _ = write_state_atomic(dir, p.state_key, st);
                                    }
                                }
                                return Err(err);
                            }
                        }
                    }

                    if !completed_final {
                        if chunks_since_state_write > 0 {
                            if let (Some(dir), Some(st)) =
                                (p.state_dir, p.upload_state_opt.as_ref())
                            {
                                let _ = write_state_atomic(dir, p.state_key, st);
                            }
                        }
                        return Err(CliError::Interrupted);
                    }
                    Ok(())
                });

                if let Err(err) = pipeline_res {
                    progress.finish();
                    return Err(err);
                }
            }
        }
    }

    progress.finish();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn send_one_file(
    file_path: &Path,
    client: &RelayHttpClient,
    host: &str,
    state_dir: Option<&Path>,
    password: Option<&str>,
    parsed_license: Option<(&str, u64)>,
    ttl_secs: Option<u64>,
    opts: &SendOptions,
    _is_multi: bool,
    interrupted: &AtomicBool,
) -> Result<SendOneOutcome, CliError> {
    if file_path.as_os_str() == "-" {
        return Err(CliError::Usage(
            "stdin ('-') is not supported for send; pass a regular file path".to_string(),
        ));
    }

    let meta = fs::metadata(file_path)
        .map_err(|e| CliError::General(format!("cannot stat input file: {e}")))?;
    if !meta.is_file() {
        return Err(CliError::Usage(
            "send requires a regular file (directories and special files are unsupported)"
                .to_string(),
        ));
    }

    let canonical_path = fs::canonicalize(file_path)
        .map_err(|e| CliError::General(format!("cannot canonicalize input file: {e}")))?;
    let file_size = meta.len();
    let file_sha256 = if opts.no_resume {
        String::new()
    } else {
        sha256_file(&canonical_path, interrupted)?
    };

    let state_key = derive_state_key("upload", host, &canonical_path.to_string_lossy());
    let _lock = match state_dir {
        Some(dir) => Some(StateLock::acquire(dir, &state_key)?),
        None => None,
    };

    let mut resumed_from_state = false;
    let existing_state: Option<UploadState> = match state_dir {
        Some(dir) => read_state(dir, &state_key)?,
        None => None,
    };

    if opts.fresh {
        if let Some(old) = &existing_state {
            let _ = client.delete_drop(&old.drop_id, interrupted);
            if let Some(dir) = state_dir {
                remove_state(dir, &state_key);
            }
        }
    }

    let raw_file_name = file_path
        .file_name()
        .and_then(|s| s.to_str())
        .or_else(|| canonical_path.file_name().and_then(|s| s.to_str()));
    let v2_metadata_bytes = if opts.wire_format == WireFormat::V2 && !opts.no_name_in_url {
        build_v2_metadata_bytes(raw_file_name, None)
    } else {
        Vec::new()
    };

    let FreshUpload {
        drop_id,
        dek,
        mut sealer,
        wire_version,
        metadata_bytes,
        state: mut upload_state_opt,
        expires_at: mut drop_expires_at,
        max_batch_chunks,
        licensed: drop_licensed,
        tier: drop_tier,
    } = if !opts.fresh {
        if let Some(st) = existing_state {
            if parsed_license.is_some() && !st.licensed.unwrap_or(false) {
                return Err(CliError::Usage(
                    "Cannot add license on resumed upload. Use --fresh.".to_string(),
                ));
            }
            if st.file_size != file_size || st.file_sha256 != file_sha256 {
                return Err(CliError::General(
                    "input file changed since previous upload; pass --fresh to start a new drop"
                        .to_string(),
                ));
            }
            let dek = decode_dek_fragment(&st.dek)?;
            let salt = decode_fixed_hex::<SALT_LEN>(&st.salt)?;
            let nonce_prefix = decode_fixed_hex::<NONCE_PREFIX_LEN>(&st.nonce_prefix)?;
            let saved_wire_version = st.wire_version.unwrap_or(1);
            let saved_meta_bytes = if saved_wire_version == 2 {
                match st.metadata_bytes.as_deref() {
                    Some(b64) if !b64.is_empty() => URL_SAFE_NO_PAD.decode(b64).map_err(|_| {
                        CliError::General("corrupted metadata in resume state".to_string())
                    })?,
                    _ => Vec::new(),
                }
            } else {
                Vec::new()
            };
            let sealer = if saved_wire_version == 2 {
                StreamSealer::resume_v2(
                    &dek,
                    file_size,
                    &saved_meta_bytes,
                    salt,
                    nonce_prefix,
                    st.next_chunk_index,
                )
                .map_err(CliError::from_format_error)?
            } else {
                StreamSealer::resume(&dek, file_size, salt, nonce_prefix, st.next_chunk_index)
                    .map_err(CliError::from_format_error)?
            };
            resumed_from_state = true;
            if !opts.json {
                let _ = writeln!(
                    io::stderr(),
                    "Resuming upload from chunk {}/{}...",
                    st.next_chunk_index,
                    st.total_chunks
                );
            }
            let saved_max_batch = st.max_batch_chunks;
            let saved_licensed = st.licensed;
            FreshUpload {
                drop_id: st.drop_id.clone(),
                dek,
                sealer,
                wire_version: saved_wire_version,
                metadata_bytes: saved_meta_bytes,
                state: Some(st),
                expires_at: None,
                max_batch_chunks: saved_max_batch,
                licensed: saved_licensed,
                tier: None,
            }
        } else {
            init_fresh_upload(&FreshUploadParams {
                client,
                host,
                file_size,
                file_sha256: &file_sha256,
                wire_format: opts.wire_format,
                metadata_bytes: &v2_metadata_bytes,
                omit_filename: opts.no_name_in_url,
                bundle_files: None,
                state_dir,
                state_key: &state_key,
                json_mode: opts.json,
                ttl_secs,
                license: parsed_license,
                interrupted,
            })?
        }
    } else {
        init_fresh_upload(&FreshUploadParams {
            client,
            host,
            file_size,
            file_sha256: &file_sha256,
            wire_format: opts.wire_format,
            metadata_bytes: &v2_metadata_bytes,
            omit_filename: opts.no_name_in_url,
            bundle_files: None,
            state_dir,
            state_key: &state_key,
            json_mode: opts.json,
            ttl_secs,
            license: parsed_license,
            interrupted,
        })?
    };

    let total_wire_bytes = sealer.total_wire_bytes();
    let total_chunks = sealer.total_chunks();

    let mut file = File::open(&canonical_path)
        .map_err(|e| CliError::General(format!("failed to open input file: {e}")))?;
    file.seek_to(sealer.file_offset())?;

    upload_stream_chunks(&mut UploadLoopParams {
        source: &mut file,
        client,
        drop_id: &drop_id,
        dek: &dek,
        sealer: &mut sealer,
        wire_version,
        file_size,
        metadata_bytes: &metadata_bytes,
        state_dir,
        state_key: &state_key,
        upload_state_opt: &mut upload_state_opt,
        drop_expires_at: &mut drop_expires_at,
        resumed_from_state,
        max_batch_chunks,
        opts,
        interrupted,
    })?;

    // Delete upload resume state immediately on completion.
    if let Some(dir) = state_dir {
        remove_state(dir, &state_key);
    }

    let name_opt = if wire_version == 2 || opts.no_name_in_url {
        None
    } else {
        raw_file_name
    };
    let password_protected = password.is_some();
    let share_url = Zeroizing::new(if let Some(pw) = password {
        let (pw_salt, wrapped_dek) = wrap_dek_with_password(pw.as_bytes(), &dek)
            .map_err(|e| CliError::Crypto(e.to_string()))?;
        build_protected_share_url(host, &drop_id, &pw_salt, &wrapped_dek, name_opt)
    } else {
        build_share_url(host, &drop_id, &dek, name_opt)
    });

    Ok(SendOneOutcome {
        drop_id,
        share_url,
        wire_version,
        bytes: file_size,
        ciphertext_bytes: total_wire_bytes,
        chunks: total_chunks,
        password_protected,
        expires_at: drop_expires_at,
        licensed: drop_licensed,
        tier: drop_tier,
        bundle_files: None,
    })
}

struct StdinSendParams<'a> {
    data: &'a [u8],
    custom_name: Option<&'a str>,
    client: &'a RelayHttpClient,
    host: &'a str,
    password: Option<&'a str>,
    license: Option<(&'a str, u64)>,
    ttl_secs: Option<u64>,
    opts: &'a SendOptions,
    interrupted: &'a AtomicBool,
}

fn send_from_bytes(p: &StdinSendParams<'_>) -> Result<SendOneOutcome, CliError> {
    let data = p.data;
    let custom_name = p.custom_name;
    let client = p.client;
    let host = p.host;
    let password = p.password;
    let license = p.license;
    let ttl_secs = p.ttl_secs;
    let opts = p.opts;
    let interrupted = p.interrupted;
    let payload_size = data.len() as u64;
    let dek = Zeroizing::new(generate_file_key());
    let wire_version = opts.wire_format.as_u8();
    let mut sealer = if opts.wire_format == WireFormat::V2 {
        let meta_bytes = if opts.no_name_in_url {
            Vec::new()
        } else {
            build_v2_metadata_bytes(Some(custom_name.unwrap_or("stdin.txt")), Some("text/plain"))
        };
        StreamSealer::new_v2(&dek, payload_size, &meta_bytes)
            .map_err(CliError::from_format_error)?
    } else {
        StreamSealer::new(&dek, payload_size).map_err(CliError::from_format_error)?
    };
    let total_wire_bytes = sealer.total_wire_bytes();
    let total_chunks = sealer.total_chunks();

    let created = create_drop_with_pow(
        client,
        total_wire_bytes,
        opts.json,
        ttl_secs,
        license,
        interrupted,
    )?;
    let drop_id = created.drop_id;
    let mut drop_expires_at = created.expires_at;
    let drop_licensed = created.licensed;
    let drop_tier = created.tier;

    let progress = ProgressBar::new("Uploading", total_wire_bytes, opts.json);
    let mut acked_wire_bytes: u64 = 0;
    let mut cursor: usize = 0;
    let batch_size = compute_batch_size(
        created.max_batch_chunks,
        opts.batch_size,
        opts.no_batch,
        client.is_tor_active(),
    );

    if batch_size <= 1 {
        while !sealer.is_done() {
            if interrupted.load(Ordering::SeqCst) {
                progress.finish();
                return Err(CliError::Interrupted);
            }
            let idx = sealer.current_chunk_index();
            let need = sealer.next_plaintext_needed();
            let end = cursor.saturating_add(need).min(data.len());
            let slice = &data[cursor..end];
            cursor = end;

            let (wire_chunk, is_final) = sealer
                .seal_next_chunk(slice)
                .map_err(CliError::from_format_error)?;
            let wire_len = wire_chunk.len() as u64;

            match client.put_chunk(&drop_id, idx, &wire_chunk, is_final, interrupted) {
                Ok(PutChunkOutcome::Ok(resp)) => {
                    if let Some(exp) = resp.expires_at {
                        drop_expires_at = Some(exp);
                    }
                    acked_wire_bytes = acked_wire_bytes.saturating_add(wire_len);
                    progress.update(acked_wire_bytes);
                }
                Ok(PutChunkOutcome::OutOfOrder { expected_index })
                    if expected_index == Some(idx + 1) =>
                {
                    acked_wire_bytes = acked_wire_bytes.saturating_add(wire_len);
                    progress.update(acked_wire_bytes);
                }
                Ok(_) => {
                    progress.finish();
                    return Err(CliError::from_relay_status(
                        409,
                        "CHUNK_OUT_OF_ORDER".to_string(),
                        "unexpected upload conflict".to_string(),
                    ));
                }
                Err(err) => {
                    progress.finish();
                    return Err(err);
                }
            }
        }
    } else {
        while !sealer.is_done() {
            if interrupted.load(Ordering::SeqCst) {
                progress.finish();
                return Err(CliError::Interrupted);
            }
            let start_idx = sealer.current_chunk_index();
            let mut batch_chunks: Vec<Vec<u8>> = Vec::with_capacity(batch_size as usize);
            let mut batch_wire_bytes: u64 = 0;
            let mut is_final = false;

            while !sealer.is_done() && batch_chunks.len() < batch_size as usize {
                let need = sealer.next_plaintext_needed();
                let end = cursor.saturating_add(need).min(data.len());
                let slice = &data[cursor..end];
                cursor = end;

                let (wire_chunk, chunk_final) = sealer
                    .seal_next_chunk(slice)
                    .map_err(CliError::from_format_error)?;
                batch_wire_bytes = batch_wire_bytes.saturating_add(wire_chunk.len() as u64);
                is_final = chunk_final;
                batch_chunks.push(wire_chunk);
            }

            let count = batch_chunks.len() as u32;
            let mut body = Vec::with_capacity((batch_wire_bytes as usize) + (count as usize) * 4);
            for c in &batch_chunks {
                body.extend_from_slice(&(c.len() as u32).to_be_bytes());
                body.extend_from_slice(c);
            }

            match client.batch_put_chunks(&drop_id, start_idx, count, &body, is_final, interrupted)
            {
                Ok(PutChunkBatchOutcome::Ok(resp)) => {
                    if let Some(exp) = resp.expires_at {
                        drop_expires_at = Some(exp);
                    }
                    acked_wire_bytes = acked_wire_bytes.saturating_add(batch_wire_bytes);
                    progress.update(acked_wire_bytes);
                }
                Ok(PutChunkBatchOutcome::DropFinalized {
                    expires_at,
                    retried: true,
                }) if is_final => {
                    if let Some(exp) = expires_at {
                        drop_expires_at = Some(exp);
                    }
                    acked_wire_bytes = acked_wire_bytes.saturating_add(batch_wire_bytes);
                    progress.update(acked_wire_bytes);
                    break;
                }
                Ok(PutChunkBatchOutcome::OutOfOrder {
                    expected_index,
                    retried: true,
                }) if expected_index == Some(start_idx + count) => {
                    acked_wire_bytes = acked_wire_bytes.saturating_add(batch_wire_bytes);
                    progress.update(acked_wire_bytes);
                }
                Ok(_) => {
                    progress.finish();
                    return Err(CliError::from_relay_status(
                        409,
                        "CHUNK_OUT_OF_ORDER".to_string(),
                        "unexpected upload conflict".to_string(),
                    ));
                }
                Err(err) => {
                    progress.finish();
                    return Err(err);
                }
            }
        }
    }

    progress.finish();

    let name_opt = if wire_version == 2 || opts.no_name_in_url {
        None
    } else {
        Some(custom_name.unwrap_or("stdin.txt"))
    };
    let password_protected = password.is_some();
    let share_url = Zeroizing::new(if let Some(pw) = password {
        let (pw_salt, wrapped_dek) = wrap_dek_with_password(pw.as_bytes(), &dek)
            .map_err(|e| CliError::Crypto(e.to_string()))?;
        build_protected_share_url(host, &drop_id, &pw_salt, &wrapped_dek, name_opt)
    } else {
        build_share_url(host, &drop_id, &dek, name_opt)
    });

    Ok(SendOneOutcome {
        drop_id,
        share_url,
        wire_version,
        bytes: payload_size,
        ciphertext_bytes: total_wire_bytes,
        chunks: total_chunks,
        password_protected,
        expires_at: drop_expires_at,
        licensed: drop_licensed,
        tier: drop_tier,
        bundle_files: None,
    })
}

struct FreshUploadParams<'a> {
    client: &'a RelayHttpClient,
    host: &'a str,
    file_size: u64,
    file_sha256: &'a str,
    wire_format: WireFormat,
    metadata_bytes: &'a [u8],
    omit_filename: bool,
    bundle_files: Option<Vec<BundleUploadFileState>>,
    state_dir: Option<&'a Path>,
    state_key: &'a str,
    json_mode: bool,
    ttl_secs: Option<u64>,
    license: Option<(&'a str, u64)>,
    interrupted: &'a AtomicBool,
}

struct FreshUpload {
    drop_id: String,
    dek: Zeroizing<[u8; 32]>,
    sealer: StreamSealer,
    wire_version: u8,
    metadata_bytes: Vec<u8>,
    state: Option<UploadState>,
    expires_at: Option<String>,
    max_batch_chunks: Option<u32>,
    licensed: Option<bool>,
    tier: Option<String>,
}

fn init_fresh_upload(params: &FreshUploadParams<'_>) -> Result<FreshUpload, CliError> {
    let dek = Zeroizing::new(generate_file_key());
    let wire_version = params.wire_format.as_u8();
    let sealer = if params.wire_format == WireFormat::V2 {
        StreamSealer::new_v2(&dek, params.file_size, params.metadata_bytes)
            .map_err(CliError::from_format_error)?
    } else {
        StreamSealer::new(&dek, params.file_size).map_err(CliError::from_format_error)?
    };
    let created = create_drop_with_pow(
        params.client,
        sealer.total_wire_bytes(),
        params.json_mode,
        params.ttl_secs,
        params.license,
        params.interrupted,
    )?;

    let state = if let Some(dir) = params.state_dir {
        let now_secs = OffsetDateTime::now_utc().unix_timestamp();
        let st = UploadState {
            host: params.host.to_string(),
            drop_id: created.drop_id.clone(),
            dek: URL_SAFE_NO_PAD.encode(dek.as_ref()),
            salt: hex::encode(sealer.salt()),
            nonce_prefix: hex::encode(sealer.nonce_prefix()),
            file_size: params.file_size,
            file_sha256: params.file_sha256.to_string(),
            next_chunk_index: 0,
            total_chunks: sealer.total_chunks(),
            created_at: now_secs,
            max_batch_chunks: created.max_batch_chunks,
            licensed: created.licensed,
            license_max_drop_bytes: params.license.map(|(_, max_b)| max_b),
            wire_version: Some(wire_version),
            metadata_len: Some(sealer.metadata_len()),
            metadata_bytes: if wire_version == 2 {
                Some(URL_SAFE_NO_PAD.encode(params.metadata_bytes))
            } else {
                None
            },
            omit_filename: Some(params.omit_filename),
            bundle_files: params.bundle_files.clone(),
        };
        // Write initial upload state immediately after POST /v1/drops 200 and before PUT chunk 0.
        write_state_atomic(dir, params.state_key, &st)?;
        Some(st)
    } else {
        None
    };

    Ok(FreshUpload {
        drop_id: created.drop_id,
        dek,
        sealer,
        wire_version,
        metadata_bytes: params.metadata_bytes.to_vec(),
        state,
        expires_at: created.expires_at,
        max_batch_chunks: created.max_batch_chunks,
        licensed: created.licensed,
        tier: created.tier,
    })
}

fn format_expires_human(rfc3339: &str) -> String {
    let Ok(dt) = OffsetDateTime::parse(rfc3339, &Rfc3339) else {
        return format!("Expires: {rfc3339}");
    };
    let rem_secs = (dt.unix_timestamp() - OffsetDateTime::now_utc().unix_timestamp()).max(0);
    let rel = if rem_secs > 48 * 3600 {
        let days = rem_secs / 86_400;
        let hours = (rem_secs % 86_400) / 3600;
        format!("in {days}d {hours}h")
    } else {
        let hours = rem_secs / 3600;
        let mins = (rem_secs % 3600) / 60;
        format!("in {hours}h {mins}m")
    };
    format!(
        "Expires: {:04}-{:02}-{:02} {:02}:{:02} UTC ({rel})",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
    )
}

struct CreatedDropInfo {
    drop_id: String,
    expires_at: Option<String>,
    max_batch_chunks: Option<u32>,
    licensed: Option<bool>,
    tier: Option<String>,
}

fn create_drop_with_pow(
    client: &RelayHttpClient,
    total_wire_bytes: u64,
    json_mode: bool,
    ttl_secs: Option<u64>,
    license: Option<(&str, u64)>,
    interrupted: &AtomicBool,
) -> Result<CreatedDropInfo, CliError> {
    for attempt in 0..2 {
        let challenge = client.post_pow_challenge(interrupted)?;
        if let Some((_, lic_max_bytes)) = license {
            if lic_max_bytes > 0 && total_wire_bytes > lic_max_bytes {
                return Err(CliError::from_relay_status(
                    413,
                    "DROP_TOO_LARGE".to_string(),
                    format!(
                        "file too large ({total_wire_bytes} > {lic_max_bytes} bytes); license limit is {lic_max_bytes} bytes"
                    ),
                ));
            }
        } else if let Some(max_drop_bytes) = challenge.max_drop_bytes {
            if max_drop_bytes > 0 && total_wire_bytes > max_drop_bytes {
                return Err(CliError::from_relay_status(
                    413,
                    "DROP_TOO_LARGE".to_string(),
                    format!(
                        "file too large ({total_wire_bytes} > {max_drop_bytes} bytes); relay limit is {max_drop_bytes} bytes (set NULLDROP_MAX_DROP_BYTES to raise)"
                    ),
                ));
            }
        }
        if !json_mode {
            if challenge.difficulty > 16 {
                let _ = writeln!(
                    io::stderr(),
                    "Solving proof-of-work (difficulty {})...",
                    challenge.difficulty
                );
            } else {
                let _ = writeln!(io::stderr(), "Solving proof-of-work...");
            }
        }
        let counter = solve_pow(&challenge.nonce, challenge.difficulty, interrupted)?;
        match client.post_drops(
            &challenge.nonce,
            counter,
            ttl_secs,
            license.map(|(b, _)| b),
            interrupted,
        ) {
            Ok(created) => {
                let id = validate_drop_id(&created.drop_id)
                    .map_err(|_| CliError::General("relay returned invalid drop_id".to_string()))?;
                return Ok(CreatedDropInfo {
                    drop_id: id,
                    expires_at: created.expires_at,
                    max_batch_chunks: created.max_batch_chunks,
                    licensed: created.licensed,
                    tier: created.tier,
                });
            }
            Err(CliError::Relay {
                status: 400,
                ref code,
                ..
            }) if attempt == 0 && (code == "POW_EXPIRED" || code == "POW_INVALID") => {
                if !json_mode {
                    let _ = writeln!(io::stderr(), "Proof-of-work expired, retrying once...");
                }
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(CliError::from_relay_status(
        400,
        "POW_EXPIRED".to_string(),
        "proof-of-work failed after retry".to_string(),
    ))
}

fn read_value_or_file(arg: &str) -> Result<String, CliError> {
    if let Some(path) = arg.strip_prefix('@') {
        if path.is_empty() {
            return Err(CliError::Usage("empty file path after '@'".to_string()));
        }
        fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .map_err(|e| CliError::Usage(format!("failed to read '{path}': {e}")))
    } else {
        Ok(arg.trim().to_string())
    }
}

struct BundleWriter {
    target_dir: PathBuf,
    created_dir: bool,
    entries: Vec<BundleFileEntry>,
    current_idx: usize,
    current_offset: u64,
    current_file: Option<File>,
    part_paths: Vec<PathBuf>,
    file_hashers: Vec<Sha256>,
}

impl BundleWriter {
    fn new(target_dir: PathBuf, created_dir: bool, entries: Vec<BundleFileEntry>) -> Self {
        let count = entries.len();
        Self {
            target_dir,
            created_dir,
            entries,
            current_idx: 0,
            current_offset: 0,
            current_file: None,
            part_paths: Vec::with_capacity(count),
            file_hashers: (0..count).map(|_| Sha256::new()).collect(),
        }
    }

    fn resume(
        target_dir: PathBuf,
        created_dir: bool,
        entries: Vec<BundleFileEntry>,
        emitted_file_bytes: u64,
        dl_hasher: &mut Sha256,
        interrupted: &AtomicBool,
    ) -> Result<Self, CliError> {
        let (resume_idx, resume_offset) = map_bundle_offset(&entries, emitted_file_bytes)?;
        let mut bw = Self::new(target_dir, created_dir, entries);

        let mut buf = [0u8; 65_536];
        for i in 0..resume_idx {
            let p = part_path_for_target(&bw.target_dir.join(&bw.entries[i].name));
            let expected_size = bw.entries[i].size;
            if expected_size == 0 {
                let f = open_part_for_resume(&p)?;
                f.set_len(0).map_err(|e| {
                    CliError::General(format!("failed to truncate .part file: {e}"))
                })?;
                bw.part_paths.push(p);
                continue;
            }
            let mut f = open_part_for_resume(&p)?;
            f.set_len(expected_size)
                .map_err(|e| CliError::General(format!("failed to truncate .part file: {e}")))?;
            f.seek(SeekFrom::Start(0))
                .map_err(|e| CliError::General(format!("failed to seek .part file: {e}")))?;
            let mut remaining = expected_size;
            while remaining > 0 {
                if interrupted.load(Ordering::SeqCst) {
                    return Err(CliError::Interrupted);
                }
                let want = (remaining as usize).min(buf.len());
                let n = f
                    .read(&mut buf[..want])
                    .map_err(|e| CliError::General(format!("failed to read .part file: {e}")))?;
                if n == 0 {
                    return Err(CliError::General(
                        "corrupted bundle .part file during resume".to_string(),
                    ));
                }
                dl_hasher.update(&buf[..n]);
                bw.file_hashers[i].update(&buf[..n]);
                remaining -= n as u64;
            }
            bw.part_paths.push(p);
        }

        if resume_idx < bw.entries.len() && resume_offset > 0 {
            let p = part_path_for_target(&bw.target_dir.join(&bw.entries[resume_idx].name));
            let mut f = open_part_for_resume(&p)?;
            f.set_len(resume_offset)
                .map_err(|e| CliError::General(format!("failed to truncate .part file: {e}")))?;
            f.seek(SeekFrom::Start(0))
                .map_err(|e| CliError::General(format!("failed to seek .part file: {e}")))?;
            let mut remaining = resume_offset;
            while remaining > 0 {
                if interrupted.load(Ordering::SeqCst) {
                    return Err(CliError::Interrupted);
                }
                let want = (remaining as usize).min(buf.len());
                let n = f
                    .read(&mut buf[..want])
                    .map_err(|e| CliError::General(format!("failed to read .part file: {e}")))?;
                if n == 0 {
                    return Err(CliError::General(
                        "corrupted bundle .part file during resume".to_string(),
                    ));
                }
                dl_hasher.update(&buf[..n]);
                bw.file_hashers[resume_idx].update(&buf[..n]);
                remaining -= n as u64;
            }
            f.seek(SeekFrom::Start(resume_offset))
                .map_err(|e| CliError::General(format!("failed to seek .part file: {e}")))?;
            bw.part_paths.push(p);
            bw.current_file = Some(f);
        }

        let stale_start = if resume_offset > 0 {
            resume_idx + 1
        } else {
            resume_idx
        };
        for entry in bw.entries.iter().skip(stale_start) {
            let p = part_path_for_target(&bw.target_dir.join(&entry.name));
            let _ = fs::remove_file(&p);
        }

        bw.current_idx = resume_idx;
        bw.current_offset = resume_offset;
        Ok(bw)
    }

    fn advance_zero_byte_files(&mut self) -> Result<(), CliError> {
        while self.current_idx < self.entries.len() && self.entries[self.current_idx].size == 0 {
            let p =
                part_path_for_target(&self.target_dir.join(&self.entries[self.current_idx].name));
            let f = create_owner_only_file(&p)?;
            f.sync_all()
                .map_err(|e| CliError::General(format!("failed to sync .part file: {e}")))?;
            drop(f);
            self.part_paths.push(p);
            self.current_idx += 1;
            self.current_offset = 0;
        }
        Ok(())
    }

    fn write_bytes(&mut self, mut data: &[u8]) -> Result<(), CliError> {
        while !data.is_empty() {
            self.advance_zero_byte_files()?;
            if self.current_idx >= self.entries.len() {
                return Err(CliError::Crypto(
                    crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
                ));
            }
            if self.current_file.is_none() {
                let p = part_path_for_target(
                    &self.target_dir.join(&self.entries[self.current_idx].name),
                );
                let f = create_owner_only_file(&p)?;
                self.part_paths.push(p);
                self.current_file = Some(f);
            }
            let remaining = self.entries[self.current_idx].size - self.current_offset;
            let take = (data.len() as u64).min(remaining) as usize;
            if let Some(f) = self.current_file.as_mut() {
                f.write_all(&data[..take])
                    .map_err(|e| CliError::General(format!("failed to write .part file: {e}")))?;
            }
            self.file_hashers[self.current_idx].update(&data[..take]);
            self.current_offset += take as u64;
            data = &data[take..];

            if self.current_offset == self.entries[self.current_idx].size {
                if let Some(f) = self.current_file.take() {
                    f.sync_all().map_err(|e| {
                        CliError::General(format!("failed to sync .part file: {e}"))
                    })?;
                }
                self.current_idx += 1;
                self.current_offset = 0;
            }
        }
        self.advance_zero_byte_files()?;
        Ok(())
    }

    fn flush_current(&mut self) {
        if let Some(f) = self.current_file.as_mut() {
            let _ = f.flush();
        }
    }

    fn cleanup_all(&mut self) {
        self.current_file = None;
        for p in self.part_paths.drain(..) {
            let _ = fs::remove_file(&p);
        }
        for entry in &self.entries {
            let p = part_path_for_target(&self.target_dir.join(&entry.name));
            let _ = fs::remove_file(&p);
        }
        if self.created_dir {
            let _ = fs::remove_dir(&self.target_dir);
        }
    }

    fn finalize_all(mut self, force: bool) -> Result<Vec<ReceiveBundleFileOut>, CliError> {
        if let Err(e) = self.advance_zero_byte_files() {
            self.cleanup_all();
            return Err(e);
        }
        if let Some(f) = self.current_file.take() {
            if let Err(e) = f.sync_all() {
                self.cleanup_all();
                return Err(CliError::General(format!("failed to sync .part file: {e}")));
            }
        }
        if self.current_idx != self.entries.len() || self.current_offset != 0 {
            self.cleanup_all();
            return Err(CliError::Crypto(
                crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
            ));
        }

        let mut out = Vec::with_capacity(self.entries.len());
        let entries = self.entries.clone();
        let target_dir = self.target_dir.clone();
        for (idx, entry) in entries.iter().enumerate() {
            let part = part_path_for_target(&target_dir.join(&entry.name));
            let final_path = target_dir.join(&entry.name);
            #[cfg(windows)]
            {
                if final_path.exists() && force {
                    if let Err(e) = fs::remove_file(&final_path) {
                        self.cleanup_all();
                        return Err(CliError::General(format!(
                            "failed to replace target file: {e}"
                        )));
                    }
                }
            }
            let _ = force;
            if let Err(e) = fs::rename(&part, &final_path) {
                self.cleanup_all();
                return Err(CliError::General(format!(
                    "failed to move decrypted file into place: {e}"
                )));
            }
            let sha256 = hex::encode(self.file_hashers[idx].clone().finalize());
            out.push(ReceiveBundleFileOut {
                name: entry.name.clone(),
                size: entry.size,
                sha256,
            });
        }
        Ok(out)
    }
}

enum ReceiveSink {
    Pending,
    Single { part_path: PathBuf, file: File },
    Bundle(BundleWriter),
}

impl ReceiveSink {
    fn write_bytes(&mut self, data: &[u8]) -> Result<(), CliError> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            ReceiveSink::Pending => Err(CliError::General(
                "internal error: receive output sink not initialized".to_string(),
            )),
            ReceiveSink::Single { file, .. } => file
                .write_all(data)
                .map_err(|e| CliError::General(format!("failed to write .part file: {e}"))),
            ReceiveSink::Bundle(bw) => bw.write_bytes(data),
        }
    }

    fn flush(&mut self) {
        match self {
            ReceiveSink::Pending => {}
            ReceiveSink::Single { file, .. } => {
                let _ = file.flush();
            }
            ReceiveSink::Bundle(bw) => bw.flush_current(),
        }
    }

    fn cleanup(&mut self, state_dir: Option<&Path>, state_key: &str) {
        let prev = std::mem::replace(self, ReceiveSink::Pending);
        match prev {
            ReceiveSink::Pending => {}
            ReceiveSink::Single { part_path, file } => {
                drop(file);
                let _ = fs::remove_file(&part_path);
            }
            ReceiveSink::Bundle(mut bw) => {
                bw.cleanup_all();
            }
        }
        if let Some(dir) = state_dir {
            remove_state(dir, state_key);
        }
    }
}

fn cleanup_stale_download_state(
    st: &DownloadState,
    fallback_part_path: &Path,
    state_dir: Option<&Path>,
    state_key: &str,
) {
    if st.is_bundle == Some(true) {
        let target_dir = PathBuf::from(&st.target_path);
        if let Some(b64) = st.metadata_bytes.as_deref() {
            if let Ok(raw_meta) = URL_SAFE_NO_PAD.decode(b64) {
                if let Ok(ParsedV2Metadata::Bundle(entries)) =
                    parse_v2_metadata(&raw_meta, st.declared_len)
                {
                    for entry in entries {
                        let p = part_path_for_target(&target_dir.join(&entry.name));
                        let _ = fs::remove_file(&p);
                    }
                }
            }
        }
        if st.bundle_created_dir == Some(true) {
            let _ = fs::remove_dir(&target_dir);
        }
    } else if !st.part_path.is_empty() {
        let _ = fs::remove_file(&st.part_path);
    }
    let _ = fs::remove_file(fallback_part_path);
    if let Some(dir) = state_dir {
        remove_state(dir, state_key);
    }
}

struct Chunk0InitParams<'a> {
    opener: &'a StreamOpener,
    dl_state: &'a mut DownloadState,
    drop_id: &'a str,
    initial_target_path: &'a Path,
    explicit_output: bool,
    has_fragment_filename: bool,
    force: bool,
}

fn init_receive_sink_after_chunk0(p: Chunk0InitParams<'_>) -> Result<ReceiveSink, CliError> {
    p.dl_state.wire_version = Some(p.opener.wire_version());
    if p.opener.wire_version() == 2 {
        let raw_meta = p.opener.metadata_bytes().unwrap_or(&[]);
        p.dl_state.metadata_len = p.opener.metadata_len();
        p.dl_state.metadata_bytes = Some(URL_SAFE_NO_PAD.encode(raw_meta));
        match parse_v2_metadata(raw_meta, p.opener.declared_len())? {
            ParsedV2Metadata::Bundle(entries) => {
                let target_dir = if p.explicit_output {
                    p.initial_target_path.to_path_buf()
                } else {
                    PathBuf::from(default_bundle_dir_name(p.drop_id))
                };
                if let Ok(meta) = fs::symlink_metadata(&target_dir) {
                    if meta.file_type().is_symlink() {
                        return Err(CliError::General(format!(
                            "refusing to write bundle into symlink '{}'",
                            target_dir.display()
                        )));
                    }
                }
                let created_dir = if target_dir.exists() {
                    if !target_dir.is_dir() {
                        return Err(CliError::General(format!(
                            "output path '{}' exists and is not a directory",
                            target_dir.display()
                        )));
                    }
                    if dir_is_non_empty(&target_dir)? && !p.force {
                        return Err(CliError::General(format!(
                            "output directory '{}' already exists and is not empty (pass --force to overwrite)",
                            target_dir.display()
                        )));
                    }
                    false
                } else {
                    fs::create_dir_all(&target_dir).map_err(|e| {
                        CliError::General(format!("failed to create output directory: {e}"))
                    })?;
                    true
                };
                p.dl_state.is_bundle = Some(true);
                p.dl_state.bundle_created_dir = Some(created_dir);
                p.dl_state.bundle_file_index = Some(0);
                p.dl_state.bundle_file_offset = Some(0);
                p.dl_state.target_path = target_dir.to_string_lossy().to_string();
                p.dl_state.part_path = String::new();
                Ok(ReceiveSink::Bundle(BundleWriter::new(
                    target_dir,
                    created_dir,
                    entries,
                )))
            }
            ParsedV2Metadata::Single { filename } => {
                let resolved = if p.explicit_output {
                    p.initial_target_path.to_path_buf()
                } else {
                    PathBuf::from(filename.unwrap_or_else(|| default_output_filename(p.drop_id)))
                };
                if resolved.is_dir() {
                    return Err(CliError::General(format!(
                        "output path '{}' is a directory",
                        resolved.display()
                    )));
                }
                if !p.explicit_output && resolved.exists() && !p.force {
                    return Err(CliError::General(format!(
                        "output file '{}' already exists; the drop has been claimed (one-time link) — delete the file or use --force",
                        resolved.display()
                    )));
                }
                let part_path = part_path_for_target(&resolved);
                p.dl_state.target_path = resolved.to_string_lossy().to_string();
                p.dl_state.part_path = part_path.to_string_lossy().to_string();
                let file = create_owner_only_file(&part_path)?;
                Ok(ReceiveSink::Single { part_path, file })
            }
        }
    } else {
        let resolved = PathBuf::from(&p.dl_state.target_path);
        if resolved.is_dir() {
            return Err(CliError::General(format!(
                "output path '{}' is a directory",
                resolved.display()
            )));
        }
        if !p.explicit_output && !p.has_fragment_filename && resolved.exists() && !p.force {
            return Err(CliError::General(format!(
                "output file '{}' already exists; the drop has been claimed (one-time link) — delete the file or use --force",
                resolved.display()
            )));
        }
        let part_path = part_path_for_target(&resolved);
        p.dl_state.part_path = part_path.to_string_lossy().to_string();
        let file = create_owner_only_file(&part_path)?;
        Ok(ReceiveSink::Single { part_path, file })
    }
}

pub fn run_receive(mut opts: ReceiveOptions, interrupted: &AtomicBool) -> Result<(), CliError> {
    if opts.batch_size == Some(0) {
        return Err(CliError::Usage("--batch-size must be >= 1".to_string()));
    }
    let url_from_stdin = matches!(opts.url.as_deref(), None | Some("-"));
    if url_from_stdin && opts.password_stdin {
        return Err(CliError::Usage(
            "cannot read both URL and password from stdin; pass the URL as an argument or use --password-file".to_string(),
        ));
    }
    let raw_url = read_receive_url(opts.url.as_deref(), opts.json)?;
    let parsed = parse_share_url(&raw_url, opts.host.as_deref())?;
    drop(raw_url);

    // Resolve and unwrap DEK BEFORE any network/claim request so a wrong
    // password never burns the one-time drop.
    let dek: Zeroizing<[u8; 32]> = match parsed.key {
        FragmentKey::Unprotected(d) => d,
        FragmentKey::Protected { salt, wrapped_dek } => {
            let pw = if let Some(explicit) = resolve_explicit_password(
                &mut opts.password,
                opts.password_file.as_deref(),
                opts.password_stdin,
            )? {
                explicit
            } else if io::stdin().is_terminal() {
                let entered = Zeroizing::new(
                    rpassword::prompt_password("Enter password: ")
                        .map_err(|e| CliError::General(format!("failed to read password: {e}")))?,
                );
                if entered.is_empty() {
                    return Err(CliError::Crypto(
                        "invalid password or corrupted link".to_string(),
                    ));
                }
                entered
            } else {
                return Err(CliError::Usage(
                    "Cannot prompt for password on non-TTY stdin. Use --password-file or --password-stdin.".to_string(),
                ));
            };
            let unwrapped = unwrap_dek_with_password(pw.as_bytes(), &salt, &wrapped_dek)
                .map_err(|_| CliError::Crypto("invalid password or corrupted link".to_string()))?;
            drop(pw);
            unwrapped
        }
    };

    let to_stdout = opts.output.as_deref() == Some(Path::new("-"));
    if to_stdout && opts.json {
        return Err(CliError::Usage(
            "cannot combine --json with -o - (stdout); both write to stdout".to_string(),
        ));
    }

    let tor_resolution = resolve_tor_for_host(&opts.tor_mode, &parsed.host)?;
    warn_if_cleartext_http(&parsed.host, opts.json);

    let client = RelayHttpClient::new(parsed.host.clone(), tor_resolution)?;

    if to_stdout {
        return receive_to_stdout(&client, &parsed.drop_id, &dek, &opts, interrupted);
    }

    let explicit_output = opts.output.is_some();
    let has_fragment_filename = parsed.filename.is_some();
    let initial_target_path = match opts.output {
        Some(p) => p,
        None => PathBuf::from(
            parsed
                .filename
                .clone()
                .unwrap_or_else(|| default_output_filename(&parsed.drop_id)),
        ),
    };
    let part_path = part_path_for_target(&initial_target_path);

    let state_dir = if !opts.no_resume {
        Some(resolve_state_dir()?)
    } else {
        None
    };
    let state_key = derive_state_key("download", &parsed.host, &parsed.drop_id);
    let _lock = match &state_dir {
        Some(dir) => Some(StateLock::acquire(dir, &state_key)?),
        None => None,
    };

    let now_secs = OffsetDateTime::now_utc().unix_timestamp();
    let existing_state: Option<DownloadState> = match &state_dir {
        Some(dir) => read_state(dir, &state_key)?,
        None => None,
    };

    let mut dl_hasher = Sha256::new();
    let (mut dl_state, mut opener_opt, mut sink): (
        DownloadState,
        Option<StreamOpener>,
        ReceiveSink,
    ) = if let Some(st) = existing_state {
        if now_secs >= st.expires_at {
            cleanup_stale_download_state(&st, &part_path, state_dir.as_deref(), &state_key);
            return Err(CliError::from_relay_status(
                410,
                "DROP_GONE".to_string(),
                "claimed drop grace period expired".to_string(),
            ));
        }

        let opener_opt = if st.next_chunk_index > 0 {
            let preamble = hex::decode(&st.preamble_hex).map_err(|_| {
                cleanup_stale_download_state(&st, &part_path, state_dir.as_deref(), &state_key);
                CliError::Crypto(crate::error::NON_ORACLE_CRYPTO_MSG.to_string())
            })?;
            let declared_len = st.declared_len.ok_or_else(|| {
                cleanup_stale_download_state(&st, &part_path, state_dir.as_deref(), &state_key);
                CliError::Crypto(crate::error::NON_ORACLE_CRYPTO_MSG.to_string())
            })?;
            let opener = if st.wire_version == Some(2) {
                let meta_len = st.metadata_len.unwrap_or(0);
                let meta_bytes = match st.metadata_bytes.as_deref() {
                    Some(b64) if !b64.is_empty() => URL_SAFE_NO_PAD.decode(b64).map_err(|_| {
                        cleanup_stale_download_state(
                            &st,
                            &part_path,
                            state_dir.as_deref(),
                            &state_key,
                        );
                        CliError::Crypto(crate::error::NON_ORACLE_CRYPTO_MSG.to_string())
                    })?,
                    _ => Vec::new(),
                };
                StreamOpener::resume_v2(
                    &dek,
                    &preamble,
                    st.next_chunk_index,
                    declared_len,
                    meta_len,
                    meta_bytes,
                    st.emitted_file_bytes,
                    st.total_decrypted_bytes,
                )
            } else {
                StreamOpener::resume(
                    &dek,
                    &preamble,
                    st.next_chunk_index,
                    declared_len,
                    st.emitted_file_bytes,
                    st.total_decrypted_bytes,
                )
            }
            .map_err(|e| {
                cleanup_stale_download_state(&st, &part_path, state_dir.as_deref(), &state_key);
                CliError::from_format_error(e)
            })?;
            Some(opener)
        } else {
            None
        };

        let sink = if st.next_chunk_index == 0 {
            ReceiveSink::Pending
        } else if st.is_bundle == Some(true) {
            let raw_meta = match st.metadata_bytes.as_deref() {
                Some(b64) if !b64.is_empty() => URL_SAFE_NO_PAD.decode(b64).map_err(|_| {
                    cleanup_stale_download_state(&st, &part_path, state_dir.as_deref(), &state_key);
                    CliError::Crypto(crate::error::NON_ORACLE_CRYPTO_MSG.to_string())
                })?,
                _ => Vec::new(),
            };
            let entries = match parse_v2_metadata(&raw_meta, st.declared_len) {
                Ok(ParsedV2Metadata::Bundle(e)) => e,
                _ => {
                    cleanup_stale_download_state(&st, &part_path, state_dir.as_deref(), &state_key);
                    return Err(CliError::Crypto(
                        crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
                    ));
                }
            };
            let bw = BundleWriter::resume(
                PathBuf::from(&st.target_path),
                st.bundle_created_dir.unwrap_or(false),
                entries,
                st.emitted_file_bytes,
                &mut dl_hasher,
                interrupted,
            )?;
            ReceiveSink::Bundle(bw)
        } else {
            let mut f = open_part_for_resume(Path::new(&st.part_path))?;
            f.set_len(st.emitted_file_bytes)
                .map_err(|e| CliError::General(format!("failed to truncate .part file: {e}")))?;
            if st.emitted_file_bytes > 0 {
                f.seek(SeekFrom::Start(0))
                    .map_err(|e| CliError::General(format!("failed to seek .part file: {e}")))?;
                let mut remaining = st.emitted_file_bytes;
                let mut buf = [0u8; 65_536];
                while remaining > 0 {
                    if interrupted.load(Ordering::SeqCst) {
                        return Err(CliError::Interrupted);
                    }
                    let want = (remaining as usize).min(buf.len());
                    let n = f.read(&mut buf[..want]).map_err(|e| {
                        CliError::General(format!("failed to read .part file: {e}"))
                    })?;
                    if n == 0 {
                        break;
                    }
                    dl_hasher.update(&buf[..n]);
                    remaining -= n as u64;
                }
            }
            f.seek(SeekFrom::Start(st.emitted_file_bytes))
                .map_err(|e| CliError::General(format!("failed to seek .part file: {e}")))?;
            ReceiveSink::Single {
                part_path: PathBuf::from(&st.part_path),
                file: f,
            }
        };

        if !opts.json {
            let _ = writeln!(
                io::stderr(),
                "Resuming download from chunk {}/{}...",
                st.next_chunk_index,
                st.chunk_count
            );
        }
        (st, opener_opt, sink)
    } else {
        // Only pre-check existence before claim when target is already known
        // (-o explicit or v1 &n= link). For v2 links without -o, the filename or
        // bundle directory is determined immediately after chunk 0 decrypts.
        if (explicit_output || has_fragment_filename) && initial_target_path.exists() {
            if initial_target_path.is_dir() {
                if dir_is_non_empty(&initial_target_path)? && !opts.force {
                    return Err(CliError::General(format!(
                        "output directory '{}' already exists and is not empty (pass --force to overwrite)",
                        initial_target_path.display()
                    )));
                }
            } else if !opts.force {
                return Err(CliError::General(format!(
                    "output file '{}' already exists (pass --force to overwrite)",
                    initial_target_path.display()
                )));
            }
        }
        let claimed = client.post_claim(&parsed.drop_id, interrupted)?;
        let expires_at = parse_rfc3339_epoch(&claimed.expires_at)?;
        let st = DownloadState {
            host: parsed.host.clone(),
            drop_id_hash: hash_drop_id_for_state(&parsed.drop_id),
            expires_at,
            chunk_count: claimed.chunk_count,
            total_ciphertext_bytes: claimed.total_ciphertext_bytes,
            next_chunk_index: 0,
            preamble_hex: String::new(),
            declared_len: None,
            emitted_file_bytes: 0,
            total_decrypted_bytes: 0,
            part_path: part_path.to_string_lossy().to_string(),
            target_path: initial_target_path.to_string_lossy().to_string(),
            max_batch_chunks: claimed.max_batch_chunks,
            wire_version: None,
            metadata_len: None,
            metadata_bytes: None,
            is_bundle: None,
            bundle_created_dir: None,
            bundle_file_index: None,
            bundle_file_offset: None,
        };
        // Write initial receive state immediately after POST /claim 200 and before first GET.
        if let Some(dir) = &state_dir {
            write_state_atomic(dir, &state_key, &st)?;
        }
        (st, None, ReceiveSink::Pending)
    };

    if dl_state.chunk_count == 0 {
        sink.cleanup(state_dir.as_deref(), &state_key);
        return Err(CliError::Crypto(
            crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
        ));
    }

    let progress = ProgressBar::new("Downloading", dl_state.total_ciphertext_bytes, opts.json);
    let mut downloaded_cipher_bytes: u64 =
        u64::from(dl_state.next_chunk_index).saturating_mul(65_552);
    if dl_state.next_chunk_index > 0 {
        downloaded_cipher_bytes = downloaded_cipher_bytes.saturating_add(HEADER_LEN as u64);
    }
    let mut chunks_since_state_write: u32 = 0;
    let mut last_state_write = Instant::now();
    let batch_size = compute_batch_size(
        dl_state.max_batch_chunks,
        opts.batch_size,
        opts.no_batch,
        client.is_tor_active(),
    );

    if batch_size <= 1 {
        while u64::from(dl_state.next_chunk_index) < dl_state.chunk_count {
            if interrupted.load(Ordering::SeqCst) {
                if state_dir.is_none() {
                    sink.cleanup(None, &state_key);
                } else {
                    sink.flush();
                    if chunks_since_state_write > 0 {
                        if let Some(dir) = &state_dir {
                            let _ = write_state_atomic(dir, &state_key, &dl_state);
                        }
                    }
                }
                progress.finish();
                return Err(CliError::Interrupted);
            }

            let idx = dl_state.next_chunk_index;
            let is_final = u64::from(idx) + 1 == dl_state.chunk_count;

            let chunk_resp = match client.get_chunk(&parsed.drop_id, idx, interrupted) {
                Ok(resp) => resp,
                Err(err) => {
                    if matches!(
                        err,
                        CliError::Relay {
                            status: 404 | 410,
                            ..
                        }
                    ) || state_dir.is_none()
                    {
                        sink.cleanup(state_dir.as_deref(), &state_key);
                    } else if chunks_since_state_write > 0 {
                        sink.flush();
                        if let Some(dir) = &state_dir {
                            let _ = write_state_atomic(dir, &state_key, &dl_state);
                        }
                    }
                    progress.finish();
                    return Err(err);
                }
            };
            if let Some(exp) = chunk_resp.expires_at {
                if exp > dl_state.expires_at {
                    dl_state.expires_at = exp;
                }
            }
            let raw_chunk = chunk_resp.bytes;

            let frame: &[u8] = if idx == 0 {
                if raw_chunk.len() < HEADER_LEN {
                    sink.cleanup(state_dir.as_deref(), &state_key);
                    progress.finish();
                    return Err(CliError::Crypto(
                        crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
                    ));
                }
                let (preamble, frame0) = raw_chunk.split_at(HEADER_LEN);
                let opener = match StreamOpener::new(&dek, preamble) {
                    Ok(op) => op,
                    Err(e) => {
                        sink.cleanup(state_dir.as_deref(), &state_key);
                        progress.finish();
                        return Err(CliError::from_format_error(e));
                    }
                };
                dl_state.preamble_hex = hex::encode(preamble);
                opener_opt = Some(opener);
                frame0
            } else {
                &raw_chunk
            };

            let opener = match opener_opt.as_mut() {
                Some(op) => op,
                None => {
                    sink.cleanup(state_dir.as_deref(), &state_key);
                    progress.finish();
                    return Err(CliError::Crypto(
                        crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
                    ));
                }
            };

            let plaintext = match opener.open_chunk(idx, frame, is_final) {
                Ok(pt) => Zeroizing::new(pt),
                Err(e) => {
                    sink.cleanup(state_dir.as_deref(), &state_key);
                    progress.finish();
                    return Err(CliError::from_format_error(e));
                }
            };

            if idx == 0 {
                match init_receive_sink_after_chunk0(Chunk0InitParams {
                    opener,
                    dl_state: &mut dl_state,
                    drop_id: &parsed.drop_id,
                    initial_target_path: &initial_target_path,
                    explicit_output,
                    has_fragment_filename,
                    force: opts.force,
                }) {
                    Ok(initialized_sink) => sink = initialized_sink,
                    Err(e) => {
                        sink.cleanup(state_dir.as_deref(), &state_key);
                        progress.finish();
                        return Err(e);
                    }
                }
            }

            if !plaintext.is_empty() {
                dl_hasher.update(&plaintext);
                if let Err(e) = sink.write_bytes(&plaintext) {
                    sink.cleanup(state_dir.as_deref(), &state_key);
                    progress.finish();
                    return Err(e);
                }
            }

            dl_state.next_chunk_index = idx + 1;
            dl_state.declared_len = opener.declared_len();
            dl_state.emitted_file_bytes = opener.emitted_file_bytes();
            dl_state.total_decrypted_bytes = opener.total_decrypted_bytes();
            if let ReceiveSink::Bundle(ref bw) = sink {
                dl_state.bundle_file_index = Some(bw.current_idx);
                dl_state.bundle_file_offset = Some(bw.current_offset);
            }

            if let Some(dir) = &state_dir {
                chunks_since_state_write = chunks_since_state_write.saturating_add(1);
                if chunks_since_state_write >= STATE_WRITE_CHUNK_INTERVAL
                    || last_state_write.elapsed() >= STATE_WRITE_TIME_INTERVAL
                {
                    sink.flush();
                    write_state_atomic(dir, &state_key, &dl_state)?;
                    chunks_since_state_write = 0;
                    last_state_write = Instant::now();
                }
            }

            downloaded_cipher_bytes =
                downloaded_cipher_bytes.saturating_add(raw_chunk.len() as u64);
            progress.update(downloaded_cipher_bytes);
        }
    } else {
        struct FetchedBatch {
            start_idx: u32,
            count: u32,
            resp: GetChunkResponse,
        }

        let process_fetched_batch = |batch: FetchedBatch,
                                     opener_opt: &mut Option<StreamOpener>,
                                     sink: &mut ReceiveSink,
                                     dl_state: &mut DownloadState,
                                     dl_hasher: &mut Sha256,
                                     chunks_since_state_write: &mut u32,
                                     last_state_write: &mut Instant,
                                     downloaded_cipher_bytes: &mut u64|
         -> Result<(), CliError> {
            if let Some(exp) = batch.resp.expires_at {
                if exp > dl_state.expires_at {
                    dl_state.expires_at = exp;
                }
            }

            let raw_body = batch.resp.bytes;
            let mut cursor = 0usize;
            for i in 0..batch.count {
                if raw_body.len().saturating_sub(cursor) < 4 {
                    return Err(CliError::Crypto(
                        crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
                    ));
                }
                let chunk_len = u32::from_be_bytes([
                    raw_body[cursor],
                    raw_body[cursor + 1],
                    raw_body[cursor + 2],
                    raw_body[cursor + 3],
                ]) as usize;
                cursor += 4;
                if chunk_len == 0 || raw_body.len().saturating_sub(cursor) < chunk_len {
                    return Err(CliError::Crypto(
                        crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
                    ));
                }
                let raw_chunk = &raw_body[cursor..cursor + chunk_len];
                cursor += chunk_len;

                let idx = batch.start_idx + i;
                let is_final = u64::from(idx) + 1 == dl_state.chunk_count;

                let frame: &[u8] = if idx == 0 {
                    if raw_chunk.len() < HEADER_LEN {
                        return Err(CliError::Crypto(
                            crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
                        ));
                    }
                    let (preamble, frame0) = raw_chunk.split_at(HEADER_LEN);
                    let opener =
                        StreamOpener::new(&dek, preamble).map_err(CliError::from_format_error)?;
                    dl_state.preamble_hex = hex::encode(preamble);
                    *opener_opt = Some(opener);
                    frame0
                } else {
                    raw_chunk
                };

                let opener = opener_opt.as_mut().ok_or_else(|| {
                    CliError::Crypto(crate::error::NON_ORACLE_CRYPTO_MSG.to_string())
                })?;

                let plaintext = Zeroizing::new(
                    opener
                        .open_chunk(idx, frame, is_final)
                        .map_err(CliError::from_format_error)?,
                );

                if idx == 0 {
                    *sink = init_receive_sink_after_chunk0(Chunk0InitParams {
                        opener,
                        dl_state,
                        drop_id: &parsed.drop_id,
                        initial_target_path: &initial_target_path,
                        explicit_output,
                        has_fragment_filename,
                        force: opts.force,
                    })?;
                }

                if !plaintext.is_empty() {
                    dl_hasher.update(&plaintext);
                    sink.write_bytes(&plaintext)?;
                }

                dl_state.next_chunk_index = idx + 1;
                dl_state.declared_len = opener.declared_len();
                dl_state.emitted_file_bytes = opener.emitted_file_bytes();
                dl_state.total_decrypted_bytes = opener.total_decrypted_bytes();
                if let ReceiveSink::Bundle(ref bw) = sink {
                    dl_state.bundle_file_index = Some(bw.current_idx);
                    dl_state.bundle_file_offset = Some(bw.current_offset);
                }
                *downloaded_cipher_bytes = downloaded_cipher_bytes.saturating_add(chunk_len as u64);
            }

            if cursor != raw_body.len() {
                return Err(CliError::Crypto(
                    crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
                ));
            }

            if let Some(dir) = &state_dir {
                *chunks_since_state_write = chunks_since_state_write.saturating_add(batch.count);
                if *chunks_since_state_write >= STATE_WRITE_CHUNK_INTERVAL
                    || last_state_write.elapsed() >= STATE_WRITE_TIME_INTERVAL
                {
                    sink.flush();
                    write_state_atomic(dir, &state_key, dl_state)?;
                    *chunks_since_state_write = 0;
                    *last_state_write = Instant::now();
                }
            }

            progress.update(*downloaded_cipher_bytes);
            Ok(())
        };

        let remaining_total = dl_state
            .chunk_count
            .saturating_sub(u64::from(dl_state.next_chunk_index));

        if remaining_total <= u64::from(batch_size) {
            // Single remaining batch: bypass threading.
            if remaining_total > 0 {
                if interrupted.load(Ordering::SeqCst) {
                    if state_dir.is_none() {
                        sink.cleanup(None, &state_key);
                    } else {
                        sink.flush();
                        if chunks_since_state_write > 0 {
                            if let Some(dir) = &state_dir {
                                let _ = write_state_atomic(dir, &state_key, &dl_state);
                            }
                        }
                    }
                    progress.finish();
                    return Err(CliError::Interrupted);
                }
                let start_idx = dl_state.next_chunk_index;
                let count = remaining_total as u32;
                let resp =
                    match client.batch_get_chunks(&parsed.drop_id, start_idx, count, interrupted) {
                        Ok(r) => r,
                        Err(err) => {
                            if matches!(
                                err,
                                CliError::Relay {
                                    status: 404 | 410,
                                    ..
                                }
                            ) || state_dir.is_none()
                            {
                                sink.cleanup(state_dir.as_deref(), &state_key);
                            } else if chunks_since_state_write > 0 {
                                sink.flush();
                                if let Some(dir) = &state_dir {
                                    let _ = write_state_atomic(dir, &state_key, &dl_state);
                                }
                            }
                            progress.finish();
                            return Err(err);
                        }
                    };
                if let Err(err) = process_fetched_batch(
                    FetchedBatch {
                        start_idx,
                        count,
                        resp,
                    },
                    &mut opener_opt,
                    &mut sink,
                    &mut dl_state,
                    &mut dl_hasher,
                    &mut chunks_since_state_write,
                    &mut last_state_write,
                    &mut downloaded_cipher_bytes,
                ) {
                    sink.cleanup(state_dir.as_deref(), &state_key);
                    progress.finish();
                    return Err(err);
                }
            }
        } else {
            // Bounded 1-deep pipeline: fetcher thread fetches batch N+1 while
            // main thread decrypts, hashes, writes, and checkpoints batch N.
            let fetch_cancel = AtomicBool::new(false);
            let initial_start = dl_state.next_chunk_index;
            let total_chunk_count = dl_state.chunk_count;
            let drop_id_ref = parsed.drop_id.as_str();

            let pipeline_res: Result<(), CliError> = thread::scope(|scope| {
                let (tx, rx) = mpsc::sync_channel::<Result<FetchedBatch, CliError>>(1);
                let client_ref = &client;
                let cancel_ref = &fetch_cancel;

                scope.spawn(move || {
                    let mut next_start = initial_start;
                    while u64::from(next_start) < total_chunk_count {
                        if cancel_ref.load(Ordering::SeqCst) || interrupted.load(Ordering::SeqCst) {
                            break;
                        }
                        let rem = total_chunk_count - u64::from(next_start);
                        let count = u64::from(batch_size).min(rem) as u32;
                        let res = client_ref
                            .batch_get_chunks(drop_id_ref, next_start, count, cancel_ref)
                            .map(|resp| FetchedBatch {
                                start_idx: next_start,
                                count,
                                resp,
                            });
                        let is_err = res.is_err();
                        if tx.send(res).is_err() || is_err {
                            break;
                        }
                        next_start = next_start.saturating_add(count);
                    }
                });

                while u64::from(dl_state.next_chunk_index) < total_chunk_count {
                    let item = loop {
                        if interrupted.load(Ordering::SeqCst) {
                            fetch_cancel.store(true, Ordering::SeqCst);
                            drop(rx);
                            if state_dir.is_none() {
                                sink.cleanup(None, &state_key);
                            } else {
                                sink.flush();
                                if chunks_since_state_write > 0 {
                                    if let Some(dir) = &state_dir {
                                        let _ = write_state_atomic(dir, &state_key, &dl_state);
                                    }
                                }
                            }
                            return Err(CliError::Interrupted);
                        }
                        match rx.recv_timeout(Duration::from_millis(50)) {
                            Ok(v) => break v,
                            Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(mpsc::RecvTimeoutError::Disconnected) => {
                                if state_dir.is_none() {
                                    sink.cleanup(None, &state_key);
                                } else {
                                    sink.flush();
                                    if chunks_since_state_write > 0 {
                                        if let Some(dir) = &state_dir {
                                            let _ = write_state_atomic(dir, &state_key, &dl_state);
                                        }
                                    }
                                }
                                return Err(CliError::Interrupted);
                            }
                        }
                    };

                    let batch = match item {
                        Ok(b) => b,
                        Err(err) => {
                            fetch_cancel.store(true, Ordering::SeqCst);
                            drop(rx);
                            if matches!(
                                err,
                                CliError::Relay {
                                    status: 404 | 410,
                                    ..
                                }
                            ) || state_dir.is_none()
                            {
                                sink.cleanup(state_dir.as_deref(), &state_key);
                            } else if chunks_since_state_write > 0 {
                                sink.flush();
                                if let Some(dir) = &state_dir {
                                    let _ = write_state_atomic(dir, &state_key, &dl_state);
                                }
                            }
                            return Err(err);
                        }
                    };

                    if let Err(err) = process_fetched_batch(
                        batch,
                        &mut opener_opt,
                        &mut sink,
                        &mut dl_state,
                        &mut dl_hasher,
                        &mut chunks_since_state_write,
                        &mut last_state_write,
                        &mut downloaded_cipher_bytes,
                    ) {
                        fetch_cancel.store(true, Ordering::SeqCst);
                        drop(rx);
                        sink.cleanup(state_dir.as_deref(), &state_key);
                        return Err(err);
                    }
                }
                Ok(())
            });

            if let Err(err) = pipeline_res {
                progress.finish();
                return Err(err);
            }
        }
    }

    progress.finish();

    let Some(opener) = opener_opt else {
        sink.cleanup(state_dir.as_deref(), &state_key);
        return Err(CliError::Crypto(
            crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
        ));
    };
    if !opener.is_done() {
        sink.cleanup(state_dir.as_deref(), &state_key);
        return Err(CliError::Crypto(
            crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
        ));
    }

    let final_target_path = PathBuf::from(&dl_state.target_path);
    let final_sha256 = hex::encode(dl_hasher.finalize());

    let bundle_files_out = match sink {
        ReceiveSink::Pending => {
            if let Some(dir) = &state_dir {
                remove_state(dir, &state_key);
            }
            return Err(CliError::Crypto(
                crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
            ));
        }
        ReceiveSink::Single {
            part_path: final_part_path,
            file: part_file,
        } => {
            if let Err(e) = part_file.sync_all() {
                drop(part_file);
                let _ = fs::remove_file(&final_part_path);
                if let Some(dir) = &state_dir {
                    remove_state(dir, &state_key);
                }
                return Err(CliError::General(format!("failed to sync .part file: {e}")));
            }
            drop(part_file);

            #[cfg(windows)]
            {
                if final_target_path.exists() && opts.force {
                    if let Err(e) = fs::remove_file(&final_target_path) {
                        let _ = fs::remove_file(&final_part_path);
                        if let Some(dir) = &state_dir {
                            remove_state(dir, &state_key);
                        }
                        return Err(CliError::General(format!(
                            "failed to replace target file: {e}"
                        )));
                    }
                }
            }
            if let Err(e) = fs::rename(&final_part_path, &final_target_path) {
                let _ = fs::remove_file(&final_part_path);
                if let Some(dir) = &state_dir {
                    remove_state(dir, &state_key);
                }
                return Err(CliError::General(format!(
                    "failed to move decrypted file into place: {e}"
                )));
            }
            None
        }
        ReceiveSink::Bundle(bw) => match bw.finalize_all(opts.force) {
            Ok(files) => Some(files),
            Err(e) => {
                if let Some(dir) = &state_dir {
                    remove_state(dir, &state_key);
                }
                return Err(e);
            }
        },
    };

    // Best-effort DELETE after verified save; remove download resume state.
    let _ = client.delete_drop(&parsed.drop_id, interrupted);
    if let Some(dir) = &state_dir {
        remove_state(dir, &state_key);
    }

    let output_str = final_target_path.to_string_lossy().to_string();
    if opts.json {
        let out = ReceiveJsonOut {
            ok: true,
            drop_id: parsed.drop_id,
            output: output_str,
            bytes: dl_state.emitted_file_bytes,
            chunks: dl_state.chunk_count,
            sha256: final_sha256,
            bundle_files: bundle_files_out,
        };
        let line = serde_json::to_string(&out)
            .map_err(|e| CliError::General(format!("failed to serialize output: {e}")))?;
        println!("{line}");
    } else if let Some(ref bfiles) = bundle_files_out {
        println!(
            "Saved {} files to {} ({} bytes):",
            bfiles.len(),
            output_str,
            dl_state.emitted_file_bytes
        );
        for f in bfiles {
            println!("  {} ({} bytes, sha256: {})", f.name, f.size, f.sha256);
        }
    } else {
        println!(
            "Saved {} ({} bytes, sha256: {})",
            output_str, dl_state.emitted_file_bytes, final_sha256
        );
    }

    Ok(())
}

fn receive_to_stdout(
    client: &RelayHttpClient,
    drop_id: &str,
    dek: &[u8; 32],
    opts: &ReceiveOptions,
    interrupted: &AtomicBool,
) -> Result<(), CliError> {
    let claimed = client.post_claim(drop_id, interrupted)?;
    if claimed.chunk_count == 0 {
        return Err(CliError::Crypto(
            crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
        ));
    }

    let progress = ProgressBar::new("Downloading", claimed.total_ciphertext_bytes, opts.json);
    let mut downloaded_cipher_bytes: u64 = 0;
    let mut opener_opt: Option<StreamOpener> = None;
    let mut stdout = io::stdout().lock();

    let batch_size = compute_batch_size(
        claimed.max_batch_chunks,
        opts.batch_size,
        opts.no_batch,
        client.is_tor_active(),
    );

    if batch_size <= 1 {
        for idx_u64 in 0..claimed.chunk_count {
            if interrupted.load(Ordering::SeqCst) {
                let _ = stdout.flush();
                progress.finish();
                return Err(CliError::Interrupted);
            }
            let idx = idx_u64 as u32;
            let is_final = idx_u64 + 1 == claimed.chunk_count;
            let chunk_resp = client.get_chunk(drop_id, idx, interrupted)?;
            let raw_chunk = chunk_resp.bytes;

            let frame: &[u8] = if idx == 0 {
                if raw_chunk.len() < HEADER_LEN {
                    progress.finish();
                    return Err(CliError::Crypto(
                        crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
                    ));
                }
                let (preamble, frame0) = raw_chunk.split_at(HEADER_LEN);
                opener_opt = Some(StreamOpener::new(dek, preamble).map_err(|e| {
                    progress.finish();
                    CliError::from_format_error(e)
                })?);
                frame0
            } else {
                &raw_chunk
            };

            let opener = opener_opt
                .as_mut()
                .ok_or_else(|| CliError::Crypto(crate::error::NON_ORACLE_CRYPTO_MSG.to_string()))?;
            let plaintext =
                Zeroizing::new(opener.open_chunk(idx, frame, is_final).map_err(|e| {
                    progress.finish();
                    CliError::from_format_error(e)
                })?);

            if idx == 0 && opener.wire_version() == 2 {
                let raw_meta = opener.metadata_bytes().unwrap_or(&[]);
                match parse_v2_metadata(raw_meta, opener.declared_len()) {
                    Ok(ParsedV2Metadata::Bundle(_)) => {
                        progress.finish();
                        return Err(CliError::Usage(
                            "cannot write a multi-file bundle to stdout (-o -); specify an output directory with -o <dir> or omit -o".to_string(),
                        ));
                    }
                    Ok(ParsedV2Metadata::Single { .. }) => {}
                    Err(e) => {
                        progress.finish();
                        return Err(e);
                    }
                }
            }

            if !plaintext.is_empty() {
                stdout
                    .write_all(&plaintext)
                    .map_err(|e| CliError::General(format!("failed to write stdout: {e}")))?;
            }
            downloaded_cipher_bytes =
                downloaded_cipher_bytes.saturating_add(raw_chunk.len() as u64);
            progress.update(downloaded_cipher_bytes);
        }
    } else {
        let mut next_idx: u32 = 0;
        while u64::from(next_idx) < claimed.chunk_count {
            if interrupted.load(Ordering::SeqCst) {
                let _ = stdout.flush();
                progress.finish();
                return Err(CliError::Interrupted);
            }
            let remaining = claimed.chunk_count - u64::from(next_idx);
            let count = u64::from(batch_size).min(remaining) as u32;
            let batch_resp = client.batch_get_chunks(drop_id, next_idx, count, interrupted)?;
            let raw_body = batch_resp.bytes;
            let mut cursor = 0usize;

            for i in 0..count {
                if raw_body.len().saturating_sub(cursor) < 4 {
                    progress.finish();
                    return Err(CliError::Crypto(
                        crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
                    ));
                }
                let chunk_len = u32::from_be_bytes([
                    raw_body[cursor],
                    raw_body[cursor + 1],
                    raw_body[cursor + 2],
                    raw_body[cursor + 3],
                ]) as usize;
                cursor += 4;
                if chunk_len == 0 || raw_body.len().saturating_sub(cursor) < chunk_len {
                    progress.finish();
                    return Err(CliError::Crypto(
                        crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
                    ));
                }
                let raw_chunk = &raw_body[cursor..cursor + chunk_len];
                cursor += chunk_len;

                let idx = next_idx + i;
                let is_final = u64::from(idx) + 1 == claimed.chunk_count;
                let frame: &[u8] = if idx == 0 {
                    if raw_chunk.len() < HEADER_LEN {
                        progress.finish();
                        return Err(CliError::Crypto(
                            crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
                        ));
                    }
                    let (preamble, frame0) = raw_chunk.split_at(HEADER_LEN);
                    opener_opt = Some(StreamOpener::new(dek, preamble).map_err(|e| {
                        progress.finish();
                        CliError::from_format_error(e)
                    })?);
                    frame0
                } else {
                    raw_chunk
                };

                let opener = opener_opt.as_mut().ok_or_else(|| {
                    CliError::Crypto(crate::error::NON_ORACLE_CRYPTO_MSG.to_string())
                })?;
                let plaintext =
                    Zeroizing::new(opener.open_chunk(idx, frame, is_final).map_err(|e| {
                        progress.finish();
                        CliError::from_format_error(e)
                    })?);

                if idx == 0 && opener.wire_version() == 2 {
                    let raw_meta = opener.metadata_bytes().unwrap_or(&[]);
                    match parse_v2_metadata(raw_meta, opener.declared_len()) {
                        Ok(ParsedV2Metadata::Bundle(_)) => {
                            progress.finish();
                            return Err(CliError::Usage(
                                "cannot write a multi-file bundle to stdout (-o -); specify an output directory with -o <dir> or omit -o".to_string(),
                            ));
                        }
                        Ok(ParsedV2Metadata::Single { .. }) => {}
                        Err(e) => {
                            progress.finish();
                            return Err(e);
                        }
                    }
                }

                if !plaintext.is_empty() {
                    stdout
                        .write_all(&plaintext)
                        .map_err(|e| CliError::General(format!("failed to write stdout: {e}")))?;
                }
                downloaded_cipher_bytes = downloaded_cipher_bytes.saturating_add(chunk_len as u64);
            }

            if cursor != raw_body.len() {
                progress.finish();
                return Err(CliError::Crypto(
                    crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
                ));
            }
            next_idx += count;
            progress.update(downloaded_cipher_bytes);
        }
    }

    progress.finish();

    let Some(opener) = opener_opt else {
        return Err(CliError::Crypto(
            crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
        ));
    };
    if !opener.is_done() {
        return Err(CliError::Crypto(
            crate::error::NON_ORACLE_CRYPTO_MSG.to_string(),
        ));
    }

    stdout
        .flush()
        .map_err(|e| CliError::General(format!("failed to flush stdout: {e}")))?;
    drop(stdout);

    let _ = client.delete_drop(drop_id, interrupted);
    Ok(())
}

pub fn run_cancel(opts: CancelOptions, interrupted: &AtomicBool) -> Result<(), CliError> {
    let (host, drop_id) = parse_cancel_target(&opts.target, opts.host.as_deref())?;
    let tor_resolution = resolve_tor_for_host(&opts.tor_mode, &host)?;
    warn_if_cleartext_http(&host, opts.json);

    let client = RelayHttpClient::new(host.clone(), tor_resolution)?;
    let resp = client.delete_drop(&drop_id, interrupted)?;

    if let Ok(dir) = resolve_state_dir() {
        remove_states_for_drop(&dir, &host, &drop_id);
    }

    if opts.json {
        let out = CancelJsonOut {
            ok: true,
            drop_id,
            deleted: resp.deleted,
        };
        let line = serde_json::to_string(&out)
            .map_err(|e| CliError::General(format!("failed to serialize output: {e}")))?;
        println!("{line}");
    } else {
        println!("Deleted drop {drop_id}");
    }

    Ok(())
}

fn read_receive_url(arg: Option<&str>, json_mode: bool) -> Result<Zeroizing<String>, CliError> {
    match arg {
        Some(u) if u != "-" => Ok(Zeroizing::new(u.to_string())),
        _ => {
            if !json_mode && io::stdin().is_terminal() {
                let _ = write!(io::stderr(), "Enter NullDrop share URL: ");
                let _ = io::stderr().flush();
            }
            let mut line = Zeroizing::new(String::new());
            io::stdin()
                .read_line(&mut line)
                .map_err(|e| CliError::General(format!("failed to read URL from stdin: {e}")))?;
            if line.trim().is_empty() {
                return Err(CliError::Usage("missing drop URL".to_string()));
            }
            Ok(line)
        }
    }
}

fn strip_one_trailing_newline(s: &mut String) {
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
}

fn resolve_explicit_password(
    password: &mut Option<String>,
    password_file: Option<&Path>,
    password_stdin: bool,
) -> Result<Option<Zeroizing<String>>, CliError> {
    if let Some(pw) = password.take() {
        let pw = Zeroizing::new(pw);
        if pw.is_empty() {
            return Err(CliError::Usage("password must not be empty".to_string()));
        }
        return Ok(Some(pw));
    }
    if let Some(path) = password_file {
        let mut raw = Zeroizing::new(
            fs::read_to_string(path)
                .map_err(|e| CliError::Usage(format!("failed to read password file: {e}")))?,
        );
        strip_one_trailing_newline(&mut raw);
        if raw.is_empty() {
            return Err(CliError::Usage("password file is empty".to_string()));
        }
        return Ok(Some(raw));
    }
    if password_stdin {
        let mut line = Zeroizing::new(String::new());
        io::stdin()
            .read_line(&mut line)
            .map_err(|e| CliError::General(format!("failed to read password from stdin: {e}")))?;
        strip_one_trailing_newline(&mut line);
        if line.is_empty() {
            return Err(CliError::Usage("password from stdin is empty".to_string()));
        }
        return Ok(Some(line));
    }
    Ok(None)
}

fn sha256_file(path: &Path, interrupted: &AtomicBool) -> Result<String, CliError> {
    let mut file =
        File::open(path).map_err(|e| CliError::General(format!("failed to open file: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buf = Zeroizing::new(vec![0u8; 65_536]);
    loop {
        if interrupted.load(Ordering::SeqCst) {
            return Err(CliError::Interrupted);
        }
        let n = file
            .read(&mut buf)
            .map_err(|e| CliError::General(format!("failed to hash file: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn decode_fixed_hex<const N: usize>(s: &str) -> Result<[u8; N], CliError> {
    let bytes = hex::decode(s)
        .map_err(|_| CliError::General("corrupted hex in resume state".to_string()))?;
    bytes
        .try_into()
        .map_err(|_| CliError::General("corrupted length in resume state".to_string()))
}

fn parse_rfc3339_epoch(ts: &str) -> Result<i64, CliError> {
    let dt = OffsetDateTime::parse(ts, &Rfc3339)
        .map_err(|_| CliError::General("relay returned invalid RFC 3339 timestamp".to_string()))?;
    Ok(dt.unix_timestamp())
}

fn is_unrecoverable_upload_error(err: &CliError) -> bool {
    matches!(
        err,
        CliError::Relay {
            status,
            ..
        } if (400..=499).contains(status) && *status != 429
    )
}

fn compute_batch_size(
    relay_max_batch: Option<u32>,
    cli_batch_size: Option<u32>,
    no_batch: bool,
    tor_active: bool,
) -> u32 {
    let max_batch = relay_max_batch.unwrap_or(1);
    if no_batch || max_batch <= 1 {
        return 1;
    }
    if let Some(n) = cli_batch_size {
        return n.clamp(1, max_batch);
    }
    if tor_active {
        max_batch.min(TOR_DEFAULT_MAX_BATCH_CHUNKS)
    } else {
        max_batch
    }
}

fn warn_if_cleartext_http(host: &str, json_mode: bool) {
    if !json_mode && is_non_loopback_http(host) {
        let _ = writeln!(
            io::stderr(),
            "Warning: using cleartext http:// to non-loopback host {host}"
        );
    }
}
