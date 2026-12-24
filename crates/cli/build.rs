use std::env;
use std::fs;
use std::path::PathBuf;

const PLACEHOLDER_HTML: &str = "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>NullDrop</title></head>\n<body><h1>NullDrop</h1><p>Placeholder web UI (build web/dist to embed the full client).</p></body>\n</html>\n";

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
}
