use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const PLACEHOLDER_HTML: &str = "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>NullDrop</title></head>\n<body><h1>NullDrop</h1><p>Placeholder web UI (build web/dist to embed the full client).</p></body>\n</html>\n";

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            if !dir.is_absolute() {
                continue;
            }
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = fs::read_dir(kits_bin) {
        let mut versions: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for ver_dir in versions {
            let candidate = ver_dir.join("x64").join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn embed_windows_icon(manifest_dir: &Path) {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if !cfg!(windows) || target_os != "windows" || target_env != "msvc" {
        return;
    }

    println!("cargo:rerun-if-changed=assets/nulldrop.ico");
    println!("cargo:rerun-if-changed=assets/nulldrop.rc");

    let assets_dir = manifest_dir.join("assets");
    let rc_path = assets_dir.join("nulldrop.rc");
    let ico_path = assets_dir.join("nulldrop.ico");
    if !rc_path.is_file() || !ico_path.is_file() {
        println!(
            "cargo:warning=Missing Windows icon assets ({}); skipping icon embed",
            assets_dir.display()
        );
        return;
    }

    let Some(rc_exe) = find_rc_exe() else {
        println!("cargo:warning=rc.exe not found; skipping Windows icon embedding");
        return;
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_else(|_| ".".into()));
    let res_path = out_dir.join("nulldrop.res");

    let status = Command::new(&rc_exe)
        .current_dir(&assets_dir)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_path)
        .arg(&rc_path)
        .status();

    match status {
        Ok(s) if s.success() && res_path.is_file() => {
            println!("cargo:rustc-link-arg-bin=nulldrop={}", res_path.display());
        }
        Ok(s) => {
            println!(
                "cargo:warning=rc.exe exited with status {s}; skipping Windows icon embedding"
            );
        }
        Err(err) => {
            println!(
                "cargo:warning=failed to invoke rc.exe ({err}); skipping Windows icon embedding"
            );
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=../../web/dist");
    println!("cargo:rerun-if-changed=../../web/dist/index.html");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into()));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(&manifest_dir);
    let web_dist = workspace_root.join("web").join("dist");
    let web_index = web_dist.join("index.html");

    let resolved_dir = if web_index.is_file() {
        fs::canonicalize(&web_dist).unwrap_or(web_dist)
    } else {
        let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_else(|_| ".".into()));
        let placeholder_dir = out_dir.join("web-placeholder");
        let assets_dir = placeholder_dir.join("assets");
        if let Err(err) = fs::create_dir_all(&assets_dir) {
            panic!("failed to create placeholder web dir: {err}");
        }
        if let Err(err) = fs::write(placeholder_dir.join("index.html"), PLACEHOLDER_HTML) {
            panic!("failed to write placeholder index.html: {err}");
        }
        if let Err(err) = fs::write(
            assets_dir.join("placeholder.txt"),
            "NullDrop placeholder asset\n",
        ) {
            panic!("failed to write placeholder asset: {err}");
        }
        placeholder_dir
    };

    println!(
        "cargo:rustc-env=NULLDROP_WEB_DIR={}",
        resolved_dir.display()
    );

    embed_windows_icon(&manifest_dir);
}
