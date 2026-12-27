//! Concurrent load generator for NullDrop (`crates/loadtest`).
//!
//! Spawns `N` worker threads, each running `M` send -> receive -> verify
//! iterations via the `nulldrop` CLI binary, and reports aggregate throughput
//! and p50/p95/p99 latencies.

use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "nulldrop-loadtest",
    about = "Concurrent NullDrop relay load test"
)]
struct Args {
    /// Relay base URL (e.g. http://127.0.0.1:8080)
    #[arg(long)]
    host: String,

    /// Number of concurrent client threads
    #[arg(long, default_value_t = 4)]
    clients: usize,

    /// Payload file size in MiB
    #[arg(long, default_value_t = 5)]
    size: usize,

    /// Number of send+receive iterations per client thread
    #[arg(long, default_value_t = 3)]
    count: usize,

    /// Optional password to pass to `nulldrop send` / `nulldrop receive`
    #[arg(long)]
    password: Option<String>,

    /// Path to the `nulldrop` binary (defaults to sibling binary or `nulldrop` on PATH)
    #[arg(long)]
    nulldrop_bin: Option<PathBuf>,
}

#[derive(Default)]
struct Stats {
    upload_ok: usize,
    upload_fail: usize,
    download_ok: usize,
    download_fail: usize,
    upload_latencies: Vec<Duration>,
    download_latencies: Vec<Duration>,
    errors: Vec<String>,
}

fn resolve_nulldrop_bin(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let name = if cfg!(windows) {
                "nulldrop.exe"
            } else {
                "nulldrop"
            };
            let sibling = dir.join(name);
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    PathBuf::from(if cfg!(windows) {
        "nulldrop.exe"
    } else {
        "nulldrop"
    })
}

fn generate_test_file(path: &Path, size_mb: usize) -> std::io::Result<u64> {
    let total_bytes = (size_mb as u64).saturating_mul(1024 * 1024);
    let mut file = File::create(path)?;
    let mut state: u64 = 0x5EED_10AD_7E57_0001;
    let mut buf = vec![0u8; 64 * 1024];
    let mut written = 0u64;
    while written < total_bytes {
        let to_write = ((total_bytes - written) as usize).min(buf.len());
        for b in &mut buf[..to_write] {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xFF) as u8;
        }
        file.write_all(&buf[..to_write])?;
        written += to_write as u64;
    }
    file.flush()?;
    Ok(total_bytes)
}

fn files_identical(a: &Path, b: &Path) -> std::io::Result<bool> {
    let mut fa = BufReader::new(File::open(a)?);
    let mut fb = BufReader::new(File::open(b)?);
    let mut ba = [0u8; 64 * 1024];
    let mut bb = [0u8; 64 * 1024];
    loop {
        let na = fa.read(&mut ba)?;
        let nb = fb.read(&mut bb)?;
        if na != nb || ba[..na] != bb[..nb] {
            return Ok(false);
        }
        if na == 0 {
            return Ok(true);
        }
    }
}

/// Extracts the string value of `"url":"..."` from `nulldrop send --json` output.
fn extract_json_url(json: &str) -> Option<String> {
    let key = "\"url\"";
    let start = json.find(key)? + key.len();
    let rest = json[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let escaped = chars.next()?;
                match escaped {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    other => out.push(other),
                }
            }
            '"' => return Some(out),
            other => out.push(other),
        }
    }
    None
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn main() {
    let args = Args::parse();
    if args.clients == 0 || args.count == 0 {
        eprintln!("--clients and --count must be >= 1");
        std::process::exit(2);
    }

    let bin = resolve_nulldrop_bin(args.nulldrop_bin);
    let tmp_dir = std::env::temp_dir().join(format!("nulldrop-loadtest-{}", std::process::id()));
    if let Err(e) = fs::create_dir_all(&tmp_dir) {
        eprintln!("failed to create temp dir: {e}");
        std::process::exit(1);
    }

    let src_path = tmp_dir.join("payload.bin");
    let total_file_bytes = match generate_test_file(&src_path, args.size) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("failed to generate payload: {e}");
            let _ = fs::remove_dir_all(&tmp_dir);
            std::process::exit(1);
        }
    };

    let stats = Arc::new(Mutex::new(Stats::default()));
    let bin_arc = Arc::new(bin);
    let host_arc = Arc::new(args.host.clone());
    let src_arc = Arc::new(src_path.clone());
    let tmp_arc = Arc::new(tmp_dir.clone());
    let pw_arc = Arc::new(args.password.clone());

    let wall_start = Instant::now();
    let mut handles = Vec::with_capacity(args.clients);

    for client_id in 0..args.clients {
        let stats = Arc::clone(&stats);
        let bin = Arc::clone(&bin_arc);
        let host = Arc::clone(&host_arc);
        let src = Arc::clone(&src_arc);
        let tmp = Arc::clone(&tmp_arc);
        let pw = Arc::clone(&pw_arc);
        let count = args.count;

        handles.push(thread::spawn(move || {
            for iter in 0..count {
                let mut send_cmd = Command::new(&*bin);
                send_cmd
                    .arg("send")
                    .arg(&*src)
                    .arg("--host")
                    .arg(&*host)
                    .arg("--json")
                    .arg("--no-qr")
                    .arg("--no-resume");
                if let Some(ref p) = *pw {
                    send_cmd.arg("--password").arg(p);
                }

                let t_up = Instant::now();
                let send_out = send_cmd.output();
                let up_dur = t_up.elapsed();

                let url = match send_out {
                    Ok(out) if out.status.success() => {
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        match extract_json_url(&stdout) {
                            Some(u) => {
                                let mut s = stats.lock().unwrap();
                                s.upload_ok += 1;
                                s.upload_latencies.push(up_dur);
                                u
                            }
                            None => {
                                let mut s = stats.lock().unwrap();
                                s.upload_fail += 1;
                                s.errors.push(format!(
                                    "client {client_id} iter {iter}: missing url in JSON output"
                                ));
                                continue;
                            }
                        }
                    }
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        let mut s = stats.lock().unwrap();
                        s.upload_fail += 1;
                        s.errors.push(format!(
                            "client {client_id} iter {iter}: send exited {:?}: {}",
                            out.status.code(),
                            stderr.trim()
                        ));
                        continue;
                    }
                    Err(e) => {
                        let mut s = stats.lock().unwrap();
                        s.upload_fail += 1;
                        s.errors.push(format!(
                            "client {client_id} iter {iter}: failed to spawn send: {e}"
                        ));
                        continue;
                    }
                };

                let out_path = tmp.join(format!("out-{client_id}-{iter}.bin"));
                let mut recv_cmd = Command::new(&*bin);
                recv_cmd
                    .arg("receive")
                    .arg(&url)
                    .arg("-o")
                    .arg(&out_path)
                    .arg("--force")
                    .arg("--no-resume");
                if let Some(ref p) = *pw {
                    recv_cmd.arg("--password").arg(p);
                }

                let t_dn = Instant::now();
                let recv_out = recv_cmd.output();
                let dn_dur = t_dn.elapsed();

                match recv_out {
                    Ok(out) if out.status.success() => match files_identical(&src, &out_path) {
                        Ok(true) => {
                            let mut s = stats.lock().unwrap();
                            s.download_ok += 1;
                            s.download_latencies.push(dn_dur);
                        }
                        Ok(false) => {
                            let mut s = stats.lock().unwrap();
                            s.download_fail += 1;
                            s.errors.push(format!(
                                "client {client_id} iter {iter}: downloaded bytes mismatch"
                            ));
                        }
                        Err(e) => {
                            let mut s = stats.lock().unwrap();
                            s.download_fail += 1;
                            s.errors.push(format!(
                                "client {client_id} iter {iter}: verify failed: {e}"
                            ));
                        }
                    },
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        let mut s = stats.lock().unwrap();
                        s.download_fail += 1;
                        s.errors.push(format!(
                            "client {client_id} iter {iter}: receive exited {:?}: {}",
                            out.status.code(),
                            stderr.trim()
                        ));
                    }
                    Err(e) => {
                        let mut s = stats.lock().unwrap();
                        s.download_fail += 1;
                        s.errors.push(format!(
                            "client {client_id} iter {iter}: failed to spawn receive: {e}"
                        ));
                    }
                }
                let _ = fs::remove_file(&out_path);
            }
        }));
    }

    for h in handles {
        let _ = h.join();
    }
    let wall_elapsed = wall_start.elapsed();
    let _ = fs::remove_dir_all(&tmp_dir);

    let mut s = stats.lock().unwrap();
    s.upload_latencies.sort();
    s.download_latencies.sort();

    let total_iters = args.clients * args.count;
    let total_mb_transferred =
        ((s.upload_ok + s.download_ok) as f64) * (total_file_bytes as f64) / (1024.0 * 1024.0);
    let throughput = if wall_elapsed.as_secs_f64() > 0.0 {
        total_mb_transferred / wall_elapsed.as_secs_f64()
    } else {
        0.0
    };

    println!(
        "Loadtest: {} clients, {} iterations each, {} MB files (wall {:.2}s)",
        args.clients,
        args.count,
        args.size,
        wall_elapsed.as_secs_f64()
    );
    println!(
        "Uploads: {}/{} OK, {} failed",
        s.upload_ok, total_iters, s.upload_fail
    );
    println!(
        "Downloads: {}/{} OK, {} failed",
        s.download_ok, total_iters, s.download_fail
    );
    println!("Throughput (aggregate): {:.2} MB/s", throughput);
    println!(
        "Upload latency: p50={:.2}s, p95={:.2}s, p99={:.2}s",
        percentile(&s.upload_latencies, 0.50).as_secs_f64(),
        percentile(&s.upload_latencies, 0.95).as_secs_f64(),
        percentile(&s.upload_latencies, 0.99).as_secs_f64(),
    );
    println!(
        "Download latency: p50={:.2}s, p95={:.2}s, p99={:.2}s",
        percentile(&s.download_latencies, 0.50).as_secs_f64(),
        percentile(&s.download_latencies, 0.95).as_secs_f64(),
        percentile(&s.download_latencies, 0.99).as_secs_f64(),
    );
    println!("Errors: {}", s.errors.len());
    for err in s.errors.iter().take(5) {
        println!("  sample error: {err}");
    }

    if s.upload_fail > 0 || s.download_fail > 0 {
        std::process::exit(1);
    }
}
