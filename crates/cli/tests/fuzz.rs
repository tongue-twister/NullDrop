//! Deterministic seeded fuzz tests for CLI URL/fragment/proxy parsers and
//! license public-key/blob decoding (v1.12.0 hardening).

#[path = "../src/error.rs"]
mod error;
#[path = "../src/url.rs"]
mod url;

use std::time::Instant;

use nulldrop_license::{decode_pubkey, parse_blob_unverified, verify_blob};

const FUZZ_ITERS: usize = 10_000;
const MAX_INPUT_LEN: usize = 1_000;

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 1 } else { seed })
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() & 0xFF) as u8).collect()
    }

    fn ascii_string(&mut self, len: usize) -> String {
        const ALPHABET: &[u8] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:/#?&=@[]% \t\n\0";
        (0..len)
            .map(|_| {
                let idx = (self.next() as usize) % ALPHABET.len();
                ALPHABET[idx] as char
            })
            .collect()
    }

    fn unicode_string(&mut self, len: usize) -> String {
        const CHARS: &[char] = &[
            'a', 'Z', '0', '-', '_', '.', '#', '&', '=', 'é', 'ő', 'ű', 'Ж', '中', '🔐', '⚠', '\0',
            '\u{202E}', '\u{FEFF}',
        ];
        (0..len)
            .map(|_| {
                let idx = (self.next() as usize) % CHARS.len();
                CHARS[idx]
            })
            .collect()
    }
}

fn edge_case_strings() -> Vec<String> {
    vec![
        String::new(),
        "   \t\r\n  ".to_string(),
        "#".to_string(),
        "###".to_string(),
        "http://127.0.0.1:8080/d/abc\0def#xyz\0".to_string(),
        "p1.\0.\0".to_string(),
        "p2.abc.def".to_string(),
        "p99999999999999999999999999.a.b".to_string(),
        "A".repeat(100_000),
        format!(
            "https://example.com/d/{}#{}",
            "A".repeat(22),
            "B".repeat(100_000)
        ),
        format!("socks5h://{}:9050", "a".repeat(100_000)),
    ]
}

#[test]
fn fuzz_parse_fragment_key_random_no_panic() {
    let mut rng = XorShift64::new(0x1122_3344_5566_0001);
    let started = Instant::now();

    for edge in edge_case_strings() {
        assert!(url::parse_fragment_key(&edge).is_err());
    }

    for _ in 0..FUZZ_ITERS {
        let len = (rng.next() as usize) % (MAX_INPUT_LEN + 1);
        let raw = if (rng.next() & 1) == 0 {
            String::from_utf8_lossy(&rng.bytes(len)).into_owned()
        } else {
            rng.ascii_string(len)
        };
        assert!(
            url::parse_fragment_key(&raw).is_err(),
            "random fragment must not parse as valid key"
        );
    }

    assert!(started.elapsed().as_secs() < 30);
}

#[test]
fn fuzz_parse_fragment_key_unicode_no_panic() {
    let mut rng = XorShift64::new(0x1122_3344_5566_0002);
    let started = Instant::now();

    for _ in 0..FUZZ_ITERS {
        let len = (rng.next() as usize) % 256;
        let s = rng.unicode_string(len);
        assert!(url::parse_fragment_key(&s).is_err());
    }

    assert!(started.elapsed().as_secs() < 30);
}

#[test]
fn fuzz_decode_pubkey_random_no_panic() {
    let mut rng = XorShift64::new(0x1122_3344_5566_0003);
    let started = Instant::now();
    let dummy_pk = [0x42u8; 32];

    for edge in edge_case_strings() {
        let _ = decode_pubkey(&edge);
        let _ = parse_blob_unverified(&edge);
        let _ = verify_blob(&edge, &dummy_pk, 1_780_000_000);
    }

    for _ in 0..FUZZ_ITERS {
        let len = (rng.next() as usize) % (MAX_INPUT_LEN + 1);
        let s = if (rng.next() & 1) == 0 {
            rng.ascii_string(len)
        } else {
            rng.unicode_string(len.min(256))
        };
        let _ = decode_pubkey(&s);
        let _ = parse_blob_unverified(&s);
        assert!(verify_blob(&s, &dummy_pk, 1_780_000_000).is_err());
    }

    assert!(started.elapsed().as_secs() < 30);
}

#[test]
fn fuzz_parse_cancel_target_random_no_panic() {
    let mut rng = XorShift64::new(0x1122_3344_5566_0004);
    let started = Instant::now();

    for edge in edge_case_strings() {
        let _ = url::parse_cancel_target(&edge, None);
        let _ = url::parse_cancel_target(&edge, Some("http://127.0.0.1:8080"));
    }

    for _ in 0..FUZZ_ITERS {
        let len = (rng.next() as usize) % (MAX_INPUT_LEN + 1);
        let s = if (rng.next() & 1) == 0 {
            rng.ascii_string(len)
        } else {
            rng.unicode_string(len.min(256))
        };
        let _ = url::parse_cancel_target(&s, None);
    }

    assert!(started.elapsed().as_secs() < 30);
}

#[test]
fn fuzz_parse_share_url_random_no_panic() {
    let mut rng = XorShift64::new(0x1122_3344_5566_0005);
    let started = Instant::now();

    for edge in edge_case_strings() {
        assert!(url::parse_share_url(&edge, None).is_err());
    }

    for _ in 0..FUZZ_ITERS {
        let len = (rng.next() as usize) % (MAX_INPUT_LEN + 1);
        let s = if (rng.next() & 1) == 0 {
            rng.ascii_string(len)
        } else {
            rng.unicode_string(len.min(256))
        };
        assert!(url::parse_share_url(&s, None).is_err());
    }

    assert!(started.elapsed().as_secs() < 30);
}

#[test]
fn fuzz_parse_tor_proxy_addr_random_no_panic() {
    let mut rng = XorShift64::new(0x1122_3344_5566_0006);
    let started = Instant::now();

    for edge in edge_case_strings() {
        let _ = url::parse_tor_proxy_addr(&edge);
    }

    for _ in 0..FUZZ_ITERS {
        let len = (rng.next() as usize) % (MAX_INPUT_LEN + 1);
        let s = if (rng.next() & 1) == 0 {
            rng.ascii_string(len)
        } else {
            rng.unicode_string(len.min(256))
        };
        let _ = url::parse_tor_proxy_addr(&s);
    }

    assert!(started.elapsed().as_secs() < 30);
}

#[test]
fn fuzz_sanitize_filename_invariants_no_panic() {
    let mut rng = XorShift64::new(0x1122_3344_5566_0007);
    let started = Instant::now();

    let tricky = [
        "",
        ".",
        "..",
        "../secret",
        "a\\b\\c",
        "CON",
        "CON.txt",
        "CON .txt",
        "nul   .pdf",
        "report\u{202E}fdp.exe",
        "file\u{0085}\u{009B}.txt",
        "a\u{061C}\u{200E}\u{200F}\u{2066}\u{2069}b.txt",
    ];
    for s in tricky {
        let _ = url::sanitize_filename(s);
    }

    for _ in 0..FUZZ_ITERS {
        let len = (rng.next() as usize) % 256;
        let s = if (rng.next() & 1) == 0 {
            rng.ascii_string(len)
        } else {
            rng.unicode_string(len)
        };
        if let Some(safe) = url::sanitize_filename(&s) {
            assert!(!safe.is_empty());
            assert!(safe.len() <= url::MAX_FILENAME_BYTES);
            assert!(!safe.contains('/'));
            assert!(!safe.contains('\\'));
            assert!(!safe.contains(".."));
            assert!(!safe.chars().any(char::is_control));
            assert!(!safe.chars().any(|c| matches!(
                c,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )));
        }
    }

    assert!(started.elapsed().as_secs() < 30);
}

#[test]
fn fuzz_normalize_base_host_and_onion_policy_no_panic() {
    let mut rng = XorShift64::new(0x1122_3344_5566_0008);
    let started = Instant::now();

    for edge in [
        "http://example.onion:",
        "https://example.onion:",
        "http://user@example.onion",
        "http://127.0.0.1:",
        "http://127.0.0.1:0",
        "http://[::1]:",
        "http://example.onion:8080",
    ] {
        let _ = url::normalize_base_host(edge);
        let _ = url::is_onion_host(edge);
    }

    for _ in 0..FUZZ_ITERS {
        let prefix = match rng.next() % 3 {
            0 => "http://",
            1 => "https://",
            _ => "",
        };
        let suffix = match rng.next() % 4 {
            0 => ".onion",
            1 => ".onion:",
            2 => ".onion:8080",
            _ => "",
        };
        let len = (rng.next() as usize) % 128;
        let body = rng.ascii_string(len);
        let candidate = format!("{prefix}{body}{suffix}");
        if let Ok(normalized) = url::normalize_base_host(&candidate) {
            assert!(!normalized.contains('#'));
            assert!(!normalized.contains('@'));
            assert!(!normalized.ends_with(':'));
            let _ = url::is_onion_host(&normalized);
            let _ = url::check_onion_policy(&normalized, false);
        }
        let _ = url::is_onion_host(&candidate);
    }

    assert!(started.elapsed().as_secs() < 30);
}

#[test]
fn fuzz_parse_v2_metadata_random_and_structured_no_panic() {
    let mut rng = XorShift64::new(0x1122_3344_5566_0009);
    let started = Instant::now();

    let structured: [&[u8]; 8] = [
        b"",
        b"{}",
        br#"{"filename":"../evil.txt"}"#,
        br#"{"filename":"CON .txt"}"#,
        br#"{"kind":"bundle","files":[]}"#,
        br#"{"kind":"bundle","files":[{"name":"a.txt","size":10},{"name":"A.TXT","size":5}]}"#,
        br#"{"kind":"bundle","files":[{"name":"../a.txt","size":10}]}"#,
        br#"{"kind":"unknown","files":[]}"#,
    ];
    for raw in structured {
        let _ = url::parse_v2_metadata(raw, Some(15));
        let _ = url::parse_v2_metadata(raw, None);
    }

    for _ in 0..FUZZ_ITERS {
        let declared = if (rng.next() & 1) == 0 {
            Some(rng.next())
        } else {
            None
        };
        let raw = if (rng.next() & 3) == 0 {
            let name_len = (rng.next() as usize) % 64;
            let name = rng.unicode_string(name_len);
            let size = rng.next() % 10_000;
            serde_json::json!({
                "kind": "bundle",
                "files": [{ "name": name, "size": size }]
            })
            .to_string()
            .into_bytes()
        } else {
            let raw_len = (rng.next() as usize) % 512;
            rng.bytes(raw_len)
        };
        let _ = url::parse_v2_metadata(&raw, declared);
    }

    assert!(started.elapsed().as_secs() < 30);
}

#[test]
fn fuzz_structured_share_url_mutations_no_panic() {
    let mut rng = XorShift64::new(0x1122_3344_5566_000A);
    let started = Instant::now();

    let valid_id = "AAAAAAAAAAAAAAAAAAAAAA";
    let valid_dek = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let valid_salt = "AAAAAAAAAAAAAAAAAAAAAA";
    let valid_wrap = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    for _ in 0..FUZZ_ITERS {
        let mut s = match rng.next() % 3 {
            0 => format!("https://example.com/d/{valid_id}#{valid_dek}"),
            1 => format!("https://example.onion/d/{valid_id}#p1.{valid_salt}.{valid_wrap}"),
            _ => format!("http://127.0.0.1:8080/d/{valid_id}#{valid_dek}&n=Zm9vLnR4dA"),
        };
        let mut bytes = s.into_bytes();
        let mutations = 1 + ((rng.next() as usize) % 4);
        for _ in 0..mutations {
            if !bytes.is_empty() {
                let pos = (rng.next() as usize) % bytes.len();
                bytes[pos] = (rng.next() & 0x7F) as u8;
            }
        }
        s = String::from_utf8_lossy(&bytes).into_owned();
        if let Ok(parsed) = url::parse_share_url(&s, None) {
            assert!(!parsed.host.contains('#'));
            assert!(!parsed.host.contains('@'));
            assert!(!parsed.host.ends_with(':'));
            let api = url::build_api_url(&parsed.host, "/v1/drops");
            assert!(api.is_ok());
            assert!(!api.unwrap().contains('#'));
        }
    }

    assert!(started.elapsed().as_secs() < 30);
}
