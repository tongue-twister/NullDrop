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
