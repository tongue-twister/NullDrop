//! Deterministic seeded fuzz tests for `nulldrop-crypto` (v1.12.0 hardening).
//!
//! Uses a seeded XorShift64 PRNG (no external fuzz dependency) to exercise
//! stream opening, resume state restoration, and password DEK wrapping/unwrapping
//! against malformed, extreme, and random inputs.

use std::io::Cursor;
use std::time::Instant;

use nulldrop_crypto::{
    open_stream, open_stream_auto, unwrap_dek_with_password, wrap_dek_with_password_and_salt,
    StreamOpener, StreamSealer,
};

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

    fn fixed<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for b in &mut out {
            *b = (self.next() & 0xFF) as u8;
        }
        out
    }
}

#[test]
fn fuzz_open_stream_random_input_no_panic() {
    let mut rng = XorShift64::new(0xDEAD_BEEF_CAFE_0001);
    let started = Instant::now();

    for _ in 0..FUZZ_ITERS {
        let key: [u8; 32] = rng.fixed();
        let len = (rng.next() as usize) % (MAX_INPUT_LEN + 1);
        let mut input = rng.bytes(len);

        // Occasionally inject a valid magic prefix to reach deeper header/AEAD paths.
        if len >= 8 && (rng.next() & 3) == 0 {
            input[0..4].copy_from_slice(b"NDRP");
            input[4] = 0x01;
            input[5..8].copy_from_slice(&[0x01, 0x00, 0x00]);
            if len >= 40 {
                input[28..32].copy_from_slice(&[0, 0, 0, 0]);
                input[39] = 0;
            }
        }

        let mut out = Vec::new();
        let res = open_stream(&key, Cursor::new(&input), &mut out);
        assert!(res.is_err(), "random garbage must never decrypt as Ok");
    }

    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs() < 30,
        "fuzz_open_stream_random_input_no_panic exceeded time bound: {elapsed:?}"
    );
}

#[test]
fn fuzz_stream_opener_resume_random_no_panic() {
    let mut rng = XorShift64::new(0xDEAD_BEEF_CAFE_0002);
    let started = Instant::now();

    for _ in 0..FUZZ_ITERS {
        let key: [u8; 32] = rng.fixed();
        let preamble_len = (rng.next() as usize) % 128;
        let mut preamble = rng.bytes(preamble_len);
        if preamble_len == 40 && (rng.next() & 1) == 0 {
            preamble[0..4].copy_from_slice(b"NDRP");
            preamble[4] = 0x01;
            preamble[5..8].copy_from_slice(&[0x01, 0x00, 0x00]);
            preamble[28..32].copy_from_slice(&[0, 0, 0, 0]);
            preamble[39] = 0;
        }
        let next_index = (rng.next() & 0xFFFF) as u32;
        let declared_len = rng.next();
        let emitted = rng.next();
        let total_decrypted = rng.next();

        if let Ok(mut opener) = StreamOpener::resume(
            &key,
            &preamble,
            next_index,
            declared_len,
            emitted,
            total_decrypted,
        ) {
            let chunk_len = (rng.next() as usize) % 256;
            let frame = rng.bytes(chunk_len);
            let is_final = (rng.next() & 1) == 1;
            let _ = opener.open_chunk(next_index, &frame, is_final);
        }
    }

    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs() < 30,
        "fuzz_stream_opener_resume_random_no_panic exceeded time bound: {elapsed:?}"
    );
}

#[test]
fn fuzz_open_stream_all_zeros_no_panic() {
    let key = [0u8; 32];
    for &len in &[0usize, 1, 7, 39, 40, 41, 55, 56, 65_536, 65_592, 131_144] {
        let input = vec![0u8; len];
        let mut out = Vec::new();
        assert!(
            open_stream(&key, Cursor::new(&input), &mut out).is_err(),
            "all-zeros input of len {len} must fail"
        );
    }
}

#[test]
fn fuzz_open_stream_all_ones_no_panic() {
    let key = [0xFFu8; 32];
    for &len in &[0usize, 1, 7, 39, 40, 41, 55, 56, 65_536, 65_592, 131_144] {
        let input = vec![0xFFu8; len];
        let mut out = Vec::new();
        assert!(
            open_stream(&key, Cursor::new(&input), &mut out).is_err(),
            "all-ones input of len {len} must fail"
        );
    }
}

#[test]
fn fuzz_wrap_dek_random_params_no_panic() {
    // Argon2id (m=64 MiB, t=3, p=4) is intentionally memory-hard (~50-100ms per call
    // in debug builds), so we exercise 10 seeded iterations covering empty, binary/NUL,
    // multi-byte UTF-8, and long passwords plus tampered wrapped DEKs.
    let mut rng = XorShift64::new(0xDEAD_BEEF_CAFE_0003);
    let started = Instant::now();

    let edge_passwords: [&[u8]; 4] = [
        b"",
        b"\x00\x01\x02\xFF\xFE",
        "árvíztűrő tükörfúrógép 🔐".as_bytes(),
        &[b'A'; 1024],
    ];

    for (i, pw) in edge_passwords.iter().enumerate() {
        let dek: [u8; 32] = rng.fixed();
        let salt: [u8; 16] = rng.fixed();
        let wrapped = wrap_dek_with_password_and_salt(pw, &dek, &salt)
            .expect("wrap must succeed for any byte slice password");
        let unwrapped = unwrap_dek_with_password(pw, &salt, &wrapped)
            .expect("unwrap with matching password must succeed");
        assert_eq!(unwrapped.as_ref(), &dek);

        let mut bad_wrapped = wrapped;
        bad_wrapped[i % bad_wrapped.len()] ^= 0x01;
        assert!(unwrap_dek_with_password(pw, &salt, &bad_wrapped).is_err());
    }

    for _ in 0..2 {
        let pw_len = (rng.next() as usize) % 256;
        let pw = rng.bytes(pw_len);
        let salt: [u8; 16] = rng.fixed();
        let random_wrapped: [u8; 48] = rng.fixed();
        assert!(
            unwrap_dek_with_password(&pw, &salt, &random_wrapped).is_err(),
            "random wrapped DEK must never unwrap as Ok"
        );
    }

    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs() < 120,
        "fuzz_wrap_dek_random_params_no_panic exceeded time bound: {elapsed:?}"
    );
}

#[test]
fn fuzz_open_stream_auto_v2_preambles_no_panic() {
    let mut rng = XorShift64::new(0xDEAD_BEEF_CAFE_0004);
    let started = Instant::now();

    for _ in 0..FUZZ_ITERS {
        let key: [u8; 32] = rng.fixed();
        let len = (rng.next() as usize) % (MAX_INPUT_LEN + 1);
        let mut input = rng.bytes(len);

        // Frequently inject valid v1 or v2 preambles to exercise version detection and AEAD.
        if len >= 40 && (rng.next() & 1) == 0 {
            input[0..4].copy_from_slice(b"NDRP");
            input[4] = if (rng.next() & 3) == 0 { 0x01 } else { 0x02 };
            input[5..8].copy_from_slice(&[0x01, 0x00, 0x00]);
            input[28..32].copy_from_slice(&[0, 0, 0, 0]);
            if input[32..39] == [0u8; 7] {
                input[32] = 1;
            }
            input[39] = 0;
        }

        let mut out = Vec::new();
        let res = open_stream_auto(&key, Cursor::new(&input), &mut out);
        assert!(
            res.is_err(),
            "random v1/v2 garbage must never decrypt as Ok"
        );
    }

    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs() < 30,
        "fuzz_open_stream_auto_v2_preambles_no_panic exceeded time bound: {elapsed:?}"
    );
}

#[test]
fn fuzz_stream_opener_and_sealer_resume_v2_no_panic() {
    let mut rng = XorShift64::new(0xDEAD_BEEF_CAFE_0005);
    let started = Instant::now();

    for _ in 0..FUZZ_ITERS {
        let key: [u8; 32] = rng.fixed();
        let preamble_len = if (rng.next() & 1) == 0 {
            40
        } else {
            (rng.next() as usize) % 96
        };
        let mut preamble = rng.bytes(preamble_len);
        if preamble_len == 40 && (rng.next() & 1) == 0 {
            preamble[0..4].copy_from_slice(b"NDRP");
            preamble[4] = 0x02;
            preamble[5..8].copy_from_slice(&[0x01, 0x00, 0x00]);
            preamble[28..32].copy_from_slice(&[0, 0, 0, 0]);
            if preamble[32..39] == [0u8; 7] {
                preamble[32] = 1;
            }
            preamble[39] = 0;
        }
        let next_index = (rng.next() & 0xFFFF) as u32;
        let declared_len = rng.next();
        let meta_len = (rng.next() % 5000) as usize;
        let meta_bytes = if (rng.next() & 1) == 0 {
            vec![b'a'; meta_len.min(4100)]
        } else {
            rng.bytes(meta_len.min(256))
        };
        let emitted = rng.next();
        let total_decrypted = rng.next();

        if let Ok(mut opener) = StreamOpener::resume_v2(
            &key,
            &preamble,
            next_index,
            declared_len,
            meta_bytes.len() as u32,
            meta_bytes.clone(),
            emitted,
            total_decrypted,
        ) {
            let chunk_len = (rng.next() as usize) % 256;
            let frame = rng.bytes(chunk_len);
            let is_final = (rng.next() & 1) == 1;
            let _ = opener.open_chunk(next_index, &frame, is_final);
        }

        // Also fuzz StreamSealer::resume_v2 with arbitrary lengths, metadata, and start indices.
        let salt: [u8; 20] = rng.fixed();
        let nonce_prefix: [u8; 7] = rng.fixed();
        let orig_len = if (rng.next() & 1) == 0 {
            rng.next() % (256 * 1024)
        } else {
            rng.next()
        };
        let start_idx = (rng.next() & 0xFF) as u32;
        if let Ok(mut sealer) =
            StreamSealer::resume_v2(&key, orig_len, &meta_bytes, salt, nonce_prefix, start_idx)
        {
            if !sealer.is_done() {
                let need = sealer.next_plaintext_needed();
                let pt = vec![0x42u8; need];
                let _ = sealer.prepare_next_chunk(&pt);
            }
        }
    }

    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs() < 30,
        "fuzz_stream_opener_and_sealer_resume_v2_no_panic exceeded time bound: {elapsed:?}"
    );
}

#[test]
fn fuzz_split_step_prepare_open_batch_finish_and_poison_no_panic() {
    let mut rng = XorShift64::new(0xDEAD_BEEF_CAFE_0006);
    let started = Instant::now();

    for _ in 0..FUZZ_ITERS {
        let key: [u8; 32] = rng.fixed();
        let mut preamble = [0u8; 40];
        preamble[0..4].copy_from_slice(b"NDRP");
        preamble[4] = if (rng.next() & 1) == 0 { 0x01 } else { 0x02 };
        preamble[5..8].copy_from_slice(&[0x01, 0x00, 0x00]);
        preamble[8..28].copy_from_slice(&rng.fixed::<20>());
        let mut np: [u8; 7] = rng.fixed();
        if np == [0u8; 7] {
            np[0] = 1;
        }
        preamble[32..39].copy_from_slice(&np);

        let mut opener = StreamOpener::new(&key, &preamble).expect("valid preamble");

        let batch_len = (rng.next() as usize) % 6;
        let flags_len = if (rng.next() & 7) == 0 {
            (rng.next() as usize) % 6
        } else {
            batch_len
        };
        let lens: Vec<usize> = (0..batch_len)
            .map(|_| match rng.next() % 5 {
                0 => 65_552,
                1 => 16,
                2 => 0,
                3 => 70_000,
                _ => (rng.next() as usize) % 65_600,
            })
            .collect();
        let flags: Vec<bool> = (0..flags_len).map(|_| (rng.next() & 1) == 1).collect();
        let start_idx = if (rng.next() & 3) == 0 {
            (rng.next() % 4) as u32
        } else {
            0
        };

        let prep = opener.prepare_open_batch(start_idx, &lens, &flags);
        if prep.is_err() {
            assert!(
                opener.is_poisoned(),
                "failed prepare_open_batch must permanently poison opener"
            );
            assert!(opener.prepare_open_chunk(0, 65_552, false).is_err());
            continue;
        }

        if (rng.next() & 3) == 0 {
            opener.poison();
            assert!(opener.is_poisoned());
            assert!(opener.finish_open_chunk(0, &[0u8; 16], true).is_err());
            continue;
        }

        for (offset, &is_final) in flags.iter().enumerate() {
            let pt_len = if is_final {
                (rng.next() as usize) % 512
            } else {
                65_536
            };
            let pt = rng.bytes(pt_len);
            let res = opener.finish_open_chunk(start_idx + offset as u32, &pt, is_final);
            if res.is_err() {
                assert!(opener.is_poisoned());
                assert!(
                    !opener.is_done(),
                    "failed finish_open_chunk must not mark opener done"
                );
                break;
            }
        }
    }

    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs() < 30,
        "fuzz_split_step_prepare_open_batch_finish_and_poison_no_panic exceeded time bound: {elapsed:?}"
    );
}
