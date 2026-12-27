//! Known-answer test vector verification for `nulldrop-crypto` (v1 and v2).
//! Vector format: `tests/vectors/README.md`.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use nulldrop_crypto::format::{next_purb_bucket, CHUNK_SIZE, HEADER_LEN, TAG_LEN};
use nulldrop_crypto::{open_stream, open_stream_auto, open_stream_v2, StreamOpener, WireVersion};

#[cfg(feature = "test-vectors")]
use nulldrop_crypto::format::{NONCE_PREFIX_LEN, SALT_LEN};
#[cfg(feature = "test-vectors")]
use nulldrop_crypto::{seal_stream_deterministic, seal_stream_v2_deterministic, StreamSealer};

struct VectorMeta {
    version: u8,
    key: [u8; 32],
    #[cfg(feature = "test-vectors")]
    salt: [u8; SALT_LEN],
    #[cfg(feature = "test-vectors")]
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    original_len: u64,
    metadata_json: Vec<u8>,
    expected_total_len: u64,
}

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors")
}

fn extract_json_string_opt(json: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\"");
    let start = json.find(&needle)?;
    let after_colon = &json[start + needle.len()..];
    let colon = after_colon.find(':')?;
    let after_val = after_colon[colon + 1..].trim_start();
    assert!(
        after_val.starts_with('"'),
        "expected string for field {field}"
    );
    let mut out = String::new();
    let mut chars = after_val[1..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                let esc = chars.next().expect("incomplete escape");
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => panic!("unsupported escape \\{other}"),
                }
            }
            other => out.push(other),
        }
    }
    panic!("unterminated string for field {field}");
}

fn extract_json_string(json: &str, field: &str) -> String {
    extract_json_string_opt(json, field).unwrap_or_else(|| panic!("missing field {field}"))
}

fn extract_json_u64_opt(json: &str, field: &str) -> Option<u64> {
    let needle = format!("\"{field}\"");
    let start = json.find(&needle)?;
    let after_colon = &json[start + needle.len()..];
    let colon = after_colon.find(':')?;
    let after_val = after_colon[colon + 1..].trim_start();
    let num_str: String = after_val
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if num_str.is_empty() {
        return None;
    }
    Some(
        num_str
            .parse::<u64>()
            .unwrap_or_else(|e| panic!("invalid u64 for {field}: {e}")),
    )
}

fn extract_json_u64(json: &str, field: &str) -> u64 {
    extract_json_u64_opt(json, field).unwrap_or_else(|| panic!("missing field {field}"))
}

fn decode_hex_array<const N: usize>(hex_str: &str) -> [u8; N] {
    let bytes = hex::decode(hex_str).expect("valid hex");
    bytes
        .try_into()
        .unwrap_or_else(|v: Vec<u8>| panic!("expected {N} bytes, got {}", v.len()))
}

fn parse_meta(json: &str) -> VectorMeta {
    let version = extract_json_u64_opt(json, "version").unwrap_or(1) as u8;
    let metadata_json = extract_json_string_opt(json, "metadata_json")
        .unwrap_or_default()
        .into_bytes();
    if let Some(meta_len) = extract_json_u64_opt(json, "metadata_len") {
        assert_eq!(
            metadata_json.len() as u64,
            meta_len,
            "metadata_len mismatch"
        );
    }
    VectorMeta {
        version,
        key: decode_hex_array::<32>(&extract_json_string(json, "key_hex")),
        #[cfg(feature = "test-vectors")]
        salt: decode_hex_array::<SALT_LEN>(&extract_json_string(json, "salt_hex")),
        #[cfg(feature = "test-vectors")]
        nonce_prefix: decode_hex_array::<NONCE_PREFIX_LEN>(&extract_json_string(
            json,
            "nonce_prefix_hex",
        )),
        original_len: extract_json_u64(json, "original_len"),
        metadata_json,
        expected_total_len: extract_json_u64(json, "expected_total_len"),
    }
}

fn list_vector_stems() -> Vec<String> {
    let dir = vectors_dir();
    let mut stems: Vec<String> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let name = path.file_name()?.to_str()?;
            name.strip_suffix(".json").map(ToString::to_string)
        })
        .collect();
    stems.sort();
    assert!(!stems.is_empty(), "no vector .json files found");
    stems
}

#[test]
fn vectors_open_and_match_inputs() {
    let dir = vectors_dir();
    let stems = list_vector_stems();
    assert!(
        stems.len() >= 8,
        "expected v01..v08 vectors, got {}",
        stems.len()
    );

    for stem in stems {
        let json_str = fs::read_to_string(dir.join(format!("{stem}.json"))).expect("read json");
        let meta = parse_meta(&json_str);
        let input = fs::read(dir.join(format!("{stem}.input.bin"))).expect("read input");
        let expected = fs::read(dir.join(format!("{stem}.expected.bin"))).expect("read expected");

        assert_eq!(input.len() as u64, meta.original_len, "{stem}: input len");
        assert_eq!(
            expected.len() as u64,
            meta.expected_total_len,
            "{stem}: expected len"
        );
        assert_eq!(
            next_purb_bucket(meta.expected_total_len),
            meta.expected_total_len,
            "{stem}: expected_total_len must be a PURB bucket"
        );

        let mut opened = Vec::new();
        if meta.version == 1 {
            open_stream(&meta.key, Cursor::new(&expected), &mut opened)
                .unwrap_or_else(|e| panic!("{stem}: open_stream failed: {e}"));
        } else {
            let got_meta = open_stream_v2(&meta.key, Cursor::new(&expected), &mut opened)
                .unwrap_or_else(|e| panic!("{stem}: open_stream_v2 failed: {e}"));
            assert_eq!(got_meta, meta.metadata_json, "{stem}: metadata mismatch");
        }
        assert_eq!(opened, input, "{stem}: opened plaintext mismatch");

        // Cross-check open_stream_auto
        let mut opened_auto = Vec::new();
        let (detected_ver, auto_meta) =
            open_stream_auto(&meta.key, Cursor::new(&expected), &mut opened_auto)
                .unwrap_or_else(|e| panic!("{stem}: open_stream_auto failed: {e}"));
        assert_eq!(
            detected_ver,
            if meta.version == 1 {
                WireVersion::V1
            } else {
                WireVersion::V2
            }
        );
        assert_eq!(
            auto_meta, meta.metadata_json,
            "{stem}: auto metadata mismatch"
        );
        assert_eq!(opened_auto, input, "{stem}: auto plaintext mismatch");

        // Cross-check incremental StreamOpener against the KAT vector
        let (preamble, rest) = expected.split_at(HEADER_LEN);
        let frame_max = CHUNK_SIZE as usize + TAG_LEN;
        let frames: Vec<&[u8]> = rest.chunks(frame_max).collect();
        let mut opener = StreamOpener::new(&meta.key, preamble)
            .unwrap_or_else(|e| panic!("{stem}: StreamOpener::new failed: {e}"));
        assert_eq!(opener.wire_version(), meta.version);
        let mut opened_inc = Vec::new();
        for (idx, frame) in frames.iter().enumerate() {
            let is_final = idx + 1 == frames.len();
            let pt = opener
                .open_chunk(idx as u32, frame, is_final)
                .unwrap_or_else(|e| panic!("{stem}: open_chunk({idx}) failed: {e}"));
            opened_inc.extend_from_slice(&pt);
        }
        assert!(opener.is_done());
        if meta.version == 2 {
            assert_eq!(
                opener.metadata_bytes(),
                Some(meta.metadata_json.as_slice()),
                "{stem}: StreamOpener metadata mismatch"
            );
        }
        assert_eq!(opened_inc, input, "{stem}: StreamOpener plaintext mismatch");
    }
}

#[cfg(feature = "test-vectors")]
#[test]
fn vectors_seal_deterministic_matches_expected() {
    let dir = vectors_dir();
    for stem in list_vector_stems() {
        let json_str = fs::read_to_string(dir.join(format!("{stem}.json"))).expect("read json");
        let meta = parse_meta(&json_str);
        let input = fs::read(dir.join(format!("{stem}.input.bin"))).expect("read input");
        let expected = fs::read(dir.join(format!("{stem}.expected.bin"))).expect("read expected");

        let mut sealed = Vec::new();
        if meta.version == 1 {
            seal_stream_deterministic(
                &meta.key,
                meta.original_len,
                meta.salt,
                meta.nonce_prefix,
                Cursor::new(&input),
                &mut sealed,
            )
            .unwrap_or_else(|e| panic!("{stem}: seal_stream_deterministic failed: {e}"));
        } else {
            seal_stream_v2_deterministic(
                &meta.key,
                meta.original_len,
                &meta.metadata_json,
                meta.salt,
                meta.nonce_prefix,
                Cursor::new(&input),
                &mut sealed,
            )
            .unwrap_or_else(|e| panic!("{stem}: seal_stream_v2_deterministic failed: {e}"));
        }

        assert_eq!(
            sealed.len() as u64,
            meta.expected_total_len,
            "{stem}: sealed len"
        );
        assert_eq!(sealed, expected, "{stem}: sealed bytes mismatch");

        // Cross-check incremental StreamSealer against the KAT vector
        let mut sealer = if meta.version == 1 {
            StreamSealer::new_deterministic(
                &meta.key,
                meta.original_len,
                meta.salt,
                meta.nonce_prefix,
            )
        } else {
            StreamSealer::new_v2_deterministic(
                &meta.key,
                meta.original_len,
                &meta.metadata_json,
                meta.salt,
                meta.nonce_prefix,
            )
        }
        .unwrap_or_else(|e| panic!("{stem}: StreamSealer deterministic init failed: {e}"));

        let mut inc_sealed = Vec::new();
        let mut offset = 0usize;
        while !sealer.is_done() {
            let need = sealer.next_plaintext_needed();
            let (chunk, _) = sealer
                .seal_next_chunk(&input[offset..offset + need])
                .unwrap_or_else(|e| panic!("{stem}: seal_next_chunk failed: {e}"));
            offset += need;
            inc_sealed.extend_from_slice(&chunk);
        }
        assert_eq!(offset, input.len());
        assert_eq!(inc_sealed.len() as u64, sealer.total_wire_bytes());
        assert_eq!(inc_sealed, expected, "{stem}: StreamSealer bytes mismatch");

        // Cross-check interrupted-then-resumed StreamSealer at midpoint against KAT vector
        let split_at = sealer.total_chunks() / 2;
        let mut sealer_a = if meta.version == 1 {
            StreamSealer::new_deterministic(
                &meta.key,
                meta.original_len,
                meta.salt,
                meta.nonce_prefix,
            )
        } else {
            StreamSealer::new_v2_deterministic(
                &meta.key,
                meta.original_len,
                &meta.metadata_json,
                meta.salt,
                meta.nonce_prefix,
            )
        }
        .unwrap();
        let mut resumed_sealed = Vec::new();
        let mut off = 0usize;
        for _ in 0..split_at {
            let need = sealer_a.next_plaintext_needed();
            let (chunk, _) = sealer_a.seal_next_chunk(&input[off..off + need]).unwrap();
            off += need;
            resumed_sealed.extend_from_slice(&chunk);
        }
        let mut sealer_b = if meta.version == 1 {
            StreamSealer::resume(
                &meta.key,
                meta.original_len,
                meta.salt,
                meta.nonce_prefix,
                split_at,
            )
        } else {
            StreamSealer::resume_v2(
                &meta.key,
                meta.original_len,
                &meta.metadata_json,
                meta.salt,
                meta.nonce_prefix,
                split_at,
            )
        }
        .unwrap();
        while !sealer_b.is_done() {
            let need = sealer_b.next_plaintext_needed();
            let (chunk, _) = sealer_b.seal_next_chunk(&input[off..off + need]).unwrap();
            off += need;
            resumed_sealed.extend_from_slice(&chunk);
        }
        assert_eq!(
            resumed_sealed, expected,
            "{stem}: resumed StreamSealer bytes mismatch"
        );
    }
}
