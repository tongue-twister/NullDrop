//! Known-answer test vector verification for `nulldrop-crypto`.
//! Vector format: `tests/vectors/README.md`.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use nulldrop_crypto::format::{next_purb_bucket, CHUNK_SIZE, HEADER_LEN, TAG_LEN};
use nulldrop_crypto::{open_stream, StreamOpener};

#[cfg(feature = "test-vectors")]
use nulldrop_crypto::format::{NONCE_PREFIX_LEN, SALT_LEN};
#[cfg(feature = "test-vectors")]
use nulldrop_crypto::{seal_stream_deterministic, StreamSealer};

struct VectorMeta {
    key: [u8; 32],
    #[cfg(feature = "test-vectors")]
    salt: [u8; SALT_LEN],
    #[cfg(feature = "test-vectors")]
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    original_len: u64,
    expected_total_len: u64,
}

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors")
}

fn extract_json_string(json: &str, field: &str) -> String {
    let needle = format!("\"{field}\"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing field {field}"));
    let after_colon = &json[start + needle.len()..];
    let colon = after_colon.find(':').expect("missing colon");
    let after_val = after_colon[colon + 1..].trim_start();
    assert!(
        after_val.starts_with('"'),
        "expected string for field {field}"
    );
    let rest = &after_val[1..];
    let end = rest.find('"').expect("unterminated string");
    rest[..end].to_string()
}

fn extract_json_u64(json: &str, field: &str) -> u64 {
    let needle = format!("\"{field}\"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing field {field}"));
    let after_colon = &json[start + needle.len()..];
    let colon = after_colon.find(':').expect("missing colon");
    let after_val = after_colon[colon + 1..].trim_start();
    let num_str: String = after_val
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    num_str
        .parse::<u64>()
        .unwrap_or_else(|e| panic!("invalid u64 for {field}: {e}"))
}

fn decode_hex_array<const N: usize>(hex_str: &str) -> [u8; N] {
    let bytes = hex::decode(hex_str).expect("valid hex");
    bytes
        .try_into()
        .unwrap_or_else(|v: Vec<u8>| panic!("expected {N} bytes, got {}", v.len()))
}

fn parse_meta(json: &str) -> VectorMeta {
    VectorMeta {
        key: decode_hex_array::<32>(&extract_json_string(json, "key_hex")),
        #[cfg(feature = "test-vectors")]
        salt: decode_hex_array::<SALT_LEN>(&extract_json_string(json, "salt_hex")),
        #[cfg(feature = "test-vectors")]
        nonce_prefix: decode_hex_array::<NONCE_PREFIX_LEN>(&extract_json_string(
            json,
            "nonce_prefix_hex",
        )),
        original_len: extract_json_u64(json, "original_len"),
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
    for stem in list_vector_stems() {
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
        open_stream(&meta.key, Cursor::new(&expected), &mut opened)
            .unwrap_or_else(|e| panic!("{stem}: open_stream failed: {e}"));
        assert_eq!(opened, input, "{stem}: opened plaintext mismatch");

        // Cross-check incremental StreamOpener against the KAT vector
        let (preamble, rest) = expected.split_at(HEADER_LEN);
        let frame_max = CHUNK_SIZE as usize + TAG_LEN;
        let frames: Vec<&[u8]> = rest.chunks(frame_max).collect();
        let mut opener = StreamOpener::new(&meta.key, preamble)
            .unwrap_or_else(|e| panic!("{stem}: StreamOpener::new failed: {e}"));
        let mut opened_inc = Vec::new();
        for (idx, frame) in frames.iter().enumerate() {
            let is_final = idx + 1 == frames.len();
            let pt = opener
                .open_chunk(idx as u32, frame, is_final)
                .unwrap_or_else(|e| panic!("{stem}: open_chunk({idx}) failed: {e}"));
            opened_inc.extend_from_slice(&pt);
        }
        assert!(opener.is_done());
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
        seal_stream_deterministic(
            &meta.key,
            meta.original_len,
            meta.salt,
            meta.nonce_prefix,
            Cursor::new(&input),
            &mut sealed,
        )
        .unwrap_or_else(|e| panic!("{stem}: seal_stream_deterministic failed: {e}"));

        assert_eq!(
            sealed.len() as u64,
            meta.expected_total_len,
            "{stem}: sealed len"
        );
        assert_eq!(sealed, expected, "{stem}: sealed bytes mismatch");

        // Cross-check incremental StreamSealer against the KAT vector
        let mut sealer = StreamSealer::new_deterministic(
            &meta.key,
            meta.original_len,
            meta.salt,
            meta.nonce_prefix,
        )
        .unwrap_or_else(|e| panic!("{stem}: StreamSealer::new_deterministic failed: {e}"));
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
        let mut sealer_a = StreamSealer::new_deterministic(
            &meta.key,
            meta.original_len,
            meta.salt,
            meta.nonce_prefix,
        )
        .unwrap();
        let mut resumed_sealed = Vec::new();
        let mut off = 0usize;
        for _ in 0..split_at {
            let need = sealer_a.next_plaintext_needed();
            let (chunk, _) = sealer_a.seal_next_chunk(&input[off..off + need]).unwrap();
            off += need;
            resumed_sealed.extend_from_slice(&chunk);
        }
        let mut sealer_b = StreamSealer::resume(
            &meta.key,
            meta.original_len,
            meta.salt,
            meta.nonce_prefix,
            split_at,
        )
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
