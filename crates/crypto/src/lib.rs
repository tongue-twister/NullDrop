//! NullDrop crypto core.
//!
//! Wire format is defined normatively in `docs/FORMAT.md`.

#![forbid(unsafe_code)]

pub mod format;
mod incremental;
pub mod metadata;
pub mod password;
mod stream;
#[cfg(target_arch = "wasm32")]
mod wasm;

pub use format::FormatError;
pub use incremental::{StreamOpener, StreamSealer};
pub use metadata::{
    open_stream_auto, open_stream_v2, seal_stream_v2, validate_metadata_bytes, WireVersion,
};
pub use password::{
    derive_wrapping_key, unwrap_dek_with_password, wrap_dek_with_password,
    wrap_dek_with_password_and_salt, PasswordError, WRAPPED_DEK_LEN, WRAP_AAD_PREFIX,
};
pub use stream::{generate_file_key, open_stream, seal_stream};

#[cfg(feature = "test-vectors")]
pub use metadata::seal_stream_v2_deterministic;
#[cfg(feature = "test-vectors")]
pub use stream::seal_stream_deterministic;

/// Wire format version this crate targets (see `docs/FORMAT.md`).
pub const FORMAT_VERSION: u8 = format::VERSION;

#[cfg(test)]
mod tests {
    use std::io::{Cursor, ErrorKind};

    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    use hkdf::Hkdf;
    use sha2::Sha256;

    use super::*;
    use crate::format::{
        next_purb_bucket, CHUNK_SIZE, HEADER_LEN, HKDF_INFO, MAGIC, NONCE_PREFIX_LEN,
        NONCE_PREFIX_OFFSET, RESERVED2_OFFSET, RESERVED_OFFSET, SALT_LEN, TAG_LEN, VERSION,
    };

    const FRAME_MAX: usize = CHUNK_SIZE as usize + TAG_LEN;

    fn make_valid_preamble(
        salt: [u8; SALT_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
    ) -> [u8; HEADER_LEN] {
        let mut p = [0u8; HEADER_LEN];
        p[0..4].copy_from_slice(&MAGIC);
        p[4] = VERSION;
        let cs = CHUNK_SIZE.to_be_bytes();
        p[5..8].copy_from_slice(&cs[1..4]);
        p[8..8 + SALT_LEN].copy_from_slice(&salt);
        p[NONCE_PREFIX_OFFSET..NONCE_PREFIX_OFFSET + NONCE_PREFIX_LEN]
            .copy_from_slice(&nonce_prefix);
        p
    }

    fn seal_single_chunk_raw(
        key: &[u8; 32],
        preamble: &[u8; HEADER_LEN],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let salt = &preamble[8..8 + SALT_LEN];
        let nonce_prefix = &preamble[NONCE_PREFIX_OFFSET..NONCE_PREFIX_OFFSET + NONCE_PREFIX_LEN];
        let hk = Hkdf::<Sha256>::new(Some(salt), key);
        let mut stream_key = [0u8; 32];
        hk.expand(HKDF_INFO, &mut stream_key).expect("hkdf expand");
        let cipher = Aes256Gcm::new_from_slice(&stream_key).expect("aes key");

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..NONCE_PREFIX_LEN].copy_from_slice(nonce_prefix);
        nonce_bytes[11] = 1; // index = 0, final_flag = 1

        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: preamble,
                },
            )
            .expect("encrypt");

        let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
        out.extend_from_slice(preamble);
        out.extend_from_slice(&ct);
        out
    }

    fn pattern_bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xFF) as u8)
            .collect()
    }

    #[test]
    fn format_version_is_v1() {
        assert_eq!(FORMAT_VERSION, 1);
    }

    #[test]
    fn generate_file_key_is_nonzero_and_distinct() {
        let k1 = generate_file_key();
        let k2 = generate_file_key();
        assert_ne!(k1, [0u8; 32]);
        assert_ne!(k2, [0u8; 32]);
        assert_ne!(k1, k2);
    }

    // --- Header validation tests (6 total, one per Header* variant) ---

    #[test]
    fn header_rejects_bad_magic() {
        let key = [0x11u8; 32];
        let mut preamble = make_valid_preamble([0x22; SALT_LEN], [0x33; NONCE_PREFIX_LEN]);
        preamble[0] = b'X';
        let mut out = Vec::new();
        let err = open_stream(&key, Cursor::new(preamble), &mut out).unwrap_err();
        assert!(matches!(err, FormatError::HeaderMagic), "got {err:?}");
    }

    #[test]
    fn header_rejects_bad_version() {
        let key = [0x11u8; 32];
        let mut preamble = make_valid_preamble([0x22; SALT_LEN], [0x33; NONCE_PREFIX_LEN]);
        preamble[4] = 0x02;
        let mut out = Vec::new();
        let err = open_stream(&key, Cursor::new(preamble), &mut out).unwrap_err();
        assert!(matches!(err, FormatError::HeaderVersion), "got {err:?}");
    }

    #[test]
    fn header_rejects_bad_chunk_size() {
        let key = [0x11u8; 32];
        let mut preamble = make_valid_preamble([0x22; SALT_LEN], [0x33; NONCE_PREFIX_LEN]);
        preamble[5..8].copy_from_slice(&[0x00, 0x80, 0x00]); // 32 KiB
        let mut out = Vec::new();
        let err = open_stream(&key, Cursor::new(preamble), &mut out).unwrap_err();
        assert!(matches!(err, FormatError::HeaderChunkSize), "got {err:?}");
    }

    #[test]
    fn header_rejects_nonzero_reserved() {
        let key = [0x11u8; 32];
        let mut preamble = make_valid_preamble([0x22; SALT_LEN], [0x33; NONCE_PREFIX_LEN]);
        preamble[RESERVED_OFFSET + 3] = 0x01;
        let mut out = Vec::new();
        let err = open_stream(&key, Cursor::new(preamble), &mut out).unwrap_err();
        assert!(
            matches!(err, FormatError::HeaderReservedNonzero),
            "got {err:?}"
        );
    }

    #[test]
    fn header_rejects_nonzero_reserved2() {
        let key = [0x11u8; 32];
        let mut preamble = make_valid_preamble([0x22; SALT_LEN], [0x33; NONCE_PREFIX_LEN]);
        preamble[RESERVED2_OFFSET] = 0x01;
        let mut out = Vec::new();
        let err = open_stream(&key, Cursor::new(preamble), &mut out).unwrap_err();
        assert!(
            matches!(err, FormatError::HeaderReserved2Nonzero),
            "got {err:?}"
        );
    }

    #[test]
    fn header_rejects_zero_nonce_prefix() {
        // Option A: construct the 40-byte preamble directly by hand with
        // nonce_prefix = [0u8; 7] and feed it to open_stream. No seal hook.
        let key = [0x11u8; 32];
        let preamble = make_valid_preamble([0x22; SALT_LEN], [0u8; NONCE_PREFIX_LEN]);
        let mut out = Vec::new();
        let err = open_stream(&key, Cursor::new(preamble), &mut out).unwrap_err();
        assert!(
            matches!(err, FormatError::HeaderNoncePrefixZero),
            "got {err:?}"
        );
    }

    #[cfg(feature = "test-vectors")]
    #[test]
    fn header_seal_deterministic_rejects_zero_nonce_prefix() {
        let key = [0x11u8; 32];
        let mut out = Vec::new();
        let err = seal_stream_deterministic(
            &key,
            0,
            [0x22; SALT_LEN],
            [0u8; NONCE_PREFIX_LEN],
            Cursor::new(Vec::<u8>::new()),
            &mut out,
        )
        .unwrap_err();
        assert!(
            matches!(err, FormatError::HeaderNoncePrefixZero),
            "got {err:?}"
        );
    }

    // --- Canary & length-prefix tests ---

    #[test]
    fn canary_valid_preamble_and_zero_len_chunk_opens_to_empty() {
        let key = [0x42u8; 32];
        let preamble = make_valid_preamble([0x55; SALT_LEN], [0x66; NONCE_PREFIX_LEN]);
        let stream = seal_single_chunk_raw(&key, &preamble, &0u64.to_be_bytes());
        let mut out = Vec::new();
        open_stream(&key, Cursor::new(stream), &mut out).expect("canary must open cleanly");
        assert!(out.is_empty());
    }

    #[test]
    fn length_prefix_exceeding_plaintext_returns_length_prefix_invalid() {
        let key = [0x42u8; 32];
        let preamble = make_valid_preamble([0x55; SALT_LEN], [0x66; NONCE_PREFIX_LEN]);
        let mut payload = Vec::new();
        payload.extend_from_slice(&100u64.to_be_bytes());
        payload.extend_from_slice(&[0xAA; 10]); // only 10 bytes, declared 100
        let stream = seal_single_chunk_raw(&key, &preamble, &payload);
        let mut out = Vec::new();
        let err = open_stream(&key, Cursor::new(stream), &mut out).unwrap_err();
        assert!(
            matches!(err, FormatError::LengthPrefixInvalid),
            "got {err:?}"
        );
    }

    // --- Negative tests (all return ChunkAuth) ---

    #[test]
    fn negative_wrong_key_returns_chunk_auth() {
        let key = generate_file_key();
        let wrong_key = generate_file_key();
        let data = pattern_bytes(1000);
        let mut sealed = Vec::new();
        seal_stream(&key, data.len() as u64, Cursor::new(&data), &mut sealed).unwrap();

        let mut out = Vec::new();
        let err = open_stream(&wrong_key, Cursor::new(&sealed), &mut out).unwrap_err();
        assert!(matches!(err, FormatError::ChunkAuth), "got {err:?}");
    }

    #[test]
    fn negative_truncated_stream_returns_chunk_auth() {
        let key = generate_file_key();
        let data = pattern_bytes(131_073); // 3 chunks
        let mut sealed = Vec::new();
        seal_stream(&key, data.len() as u64, Cursor::new(&data), &mut sealed).unwrap();

        // Drop the final chunk (keep preamble + first 2 full frames)
        let truncated = &sealed[..HEADER_LEN + 2 * FRAME_MAX];
        let mut out = Vec::new();
        let err = open_stream(&key, Cursor::new(truncated), &mut out).unwrap_err();
        assert!(matches!(err, FormatError::ChunkAuth), "got {err:?}");
    }

    #[test]
    fn negative_reordered_chunk_returns_chunk_auth() {
        let key = generate_file_key();
        let data = pattern_bytes(131_073); // 3 chunks
        let mut sealed = Vec::new();
        seal_stream(&key, data.len() as u64, Cursor::new(&data), &mut sealed).unwrap();

        // Swap frame 0 and frame 1
        let mut reordered = sealed.clone();
        let f0 = sealed[HEADER_LEN..HEADER_LEN + FRAME_MAX].to_vec();
        let f1 = sealed[HEADER_LEN + FRAME_MAX..HEADER_LEN + 2 * FRAME_MAX].to_vec();
        reordered[HEADER_LEN..HEADER_LEN + FRAME_MAX].copy_from_slice(&f1);
        reordered[HEADER_LEN + FRAME_MAX..HEADER_LEN + 2 * FRAME_MAX].copy_from_slice(&f0);

        let mut out = Vec::new();
        let err = open_stream(&key, Cursor::new(&reordered), &mut out).unwrap_err();
        assert!(matches!(err, FormatError::ChunkAuth), "got {err:?}");
    }

    #[test]
    fn negative_duplicated_chunk_returns_chunk_auth() {
        let key = generate_file_key();
        let data = pattern_bytes(131_073); // 3 chunks
        let mut sealed = Vec::new();
        seal_stream(&key, data.len() as u64, Cursor::new(&data), &mut sealed).unwrap();

        // Replace frame 1 with a copy of frame 0
        let mut dup = sealed.clone();
        let f0 = sealed[HEADER_LEN..HEADER_LEN + FRAME_MAX].to_vec();
        dup[HEADER_LEN + FRAME_MAX..HEADER_LEN + 2 * FRAME_MAX].copy_from_slice(&f0);

        let mut out = Vec::new();
        let err = open_stream(&key, Cursor::new(&dup), &mut out).unwrap_err();
        assert!(matches!(err, FormatError::ChunkAuth), "got {err:?}");
    }

    #[test]
    fn negative_extended_stream_returns_chunk_auth() {
        let key = generate_file_key();
        let data = pattern_bytes(70_000); // 2 chunks
        let mut sealed = Vec::new();
        seal_stream(&key, data.len() as u64, Cursor::new(&data), &mut sealed).unwrap();

        // Append extra bytes after valid stream
        let mut extended = sealed.clone();
        extended.extend_from_slice(&[0u8; 32]);

        let mut out = Vec::new();
        let err = open_stream(&key, Cursor::new(&extended), &mut out).unwrap_err();
        assert!(matches!(err, FormatError::ChunkAuth), "got {err:?}");
    }

    #[test]
    fn negative_zero_frames_returns_chunk_auth() {
        let key = generate_file_key();
        let preamble = make_valid_preamble([0x22; SALT_LEN], [0x33; NONCE_PREFIX_LEN]);
        let mut out = Vec::new();
        let err = open_stream(&key, Cursor::new(preamble), &mut out).unwrap_err();
        assert!(matches!(err, FormatError::ChunkAuth), "got {err:?}");
    }

    #[test]
    fn seal_short_reader_returns_unexpected_eof() {
        let key = generate_file_key();
        let data = vec![0xABu8; 10];
        let mut sealed = Vec::new();
        let err = seal_stream(&key, 50, Cursor::new(&data), &mut sealed).unwrap_err();
        match err {
            FormatError::Io(io_err) => assert_eq!(io_err.kind(), ErrorKind::UnexpectedEof),
            other => panic!("expected Io(UnexpectedEof), got {other:?}"),
        }
    }

    // --- Padding round-trip tests ---

    #[test]
    fn padding_round_trip_exact_purb_buckets() {
        let key = generate_file_key();
        let lengths: [usize; 9] = [
            0, 1, 65_534, 65_535, 65_536, 65_537, 131_072, 131_073, 1_048_576,
        ];

        for len in lengths {
            let input = pattern_bytes(len);
            let mut sealed = Vec::new();
            seal_stream(&key, len as u64, Cursor::new(&input), &mut sealed)
                .unwrap_or_else(|e| panic!("seal failed for len={len}: {e}"));

            let unpadded_len = 8 + len as u64;
            let min_chunks = unpadded_len.div_ceil(u64::from(CHUNK_SIZE));
            let unpadded_total = HEADER_LEN as u64 + unpadded_len + (TAG_LEN as u64) * min_chunks;
            let expected_bucket = next_purb_bucket(unpadded_total);
            assert_eq!(
                sealed.len() as u64,
                expected_bucket,
                "sealed total length mismatch for len={len}"
            );

            let mut opened = Vec::new();
            open_stream(&key, Cursor::new(&sealed), &mut opened)
                .unwrap_or_else(|e| panic!("open failed for len={len}: {e}"));
            assert_eq!(opened, input, "round-trip mismatch for len={len}");
        }
    }

    #[test]
    fn incremental_sealer_and_opener_cross_check_all_lengths() {
        let key = generate_file_key();
        let lengths: [usize; 9] = [
            0, 1, 65_534, 65_535, 65_536, 65_537, 131_072, 131_073, 1_048_576,
        ];

        for len in lengths {
            let input = pattern_bytes(len);
            let mut sealer = StreamSealer::new(&key, len as u64)
                .unwrap_or_else(|e| panic!("StreamSealer::new failed for len={len}: {e}"));

            let mut wire_chunks: Vec<Vec<u8>> = Vec::new();
            let mut full_stream = Vec::new();
            let mut offset = 0usize;
            while !sealer.is_done() {
                let need = sealer.next_plaintext_needed();
                let next_final = sealer.next_is_final();
                let (chunk, is_final) = sealer
                    .seal_next_chunk(&input[offset..offset + need])
                    .unwrap_or_else(|e| panic!("seal_next_chunk failed for len={len}: {e}"));
                assert_eq!(is_final, next_final);
                offset += need;
                full_stream.extend_from_slice(&chunk);
                wire_chunks.push(chunk);
            }
            assert_eq!(offset, len);
            assert_eq!(wire_chunks.len() as u32, sealer.total_chunks());
            assert_eq!(full_stream.len() as u64, sealer.total_wire_bytes());

            // 1. Open with existing open_stream -> byte-identical plaintext
            let mut opened_stream = Vec::new();
            open_stream(&key, Cursor::new(&full_stream), &mut opened_stream)
                .unwrap_or_else(|e| panic!("open_stream failed for len={len}: {e}"));
            assert_eq!(opened_stream, input);

            // 2. Open with incremental StreamOpener -> byte-identical plaintext
            let (preamble, frame0) = wire_chunks[0].split_at(HEADER_LEN);
            let mut opener = StreamOpener::new(&key, preamble)
                .unwrap_or_else(|e| panic!("StreamOpener::new failed for len={len}: {e}"));
            let mut opened_inc = Vec::new();
            let total = wire_chunks.len();
            for (idx, chunk) in wire_chunks.iter().enumerate() {
                let frame = if idx == 0 { frame0 } else { chunk.as_slice() };
                let is_final = idx + 1 == total;
                let pt = opener
                    .open_chunk(idx as u32, frame, is_final)
                    .unwrap_or_else(|e| panic!("open_chunk failed for len={len} idx={idx}: {e}"));
                opened_inc.extend_from_slice(&pt);
            }
            assert!(opener.is_done());
            assert_eq!(opened_inc, input);
        }
    }

    #[cfg(feature = "test-vectors")]
    #[test]
    fn incremental_deterministic_matches_seal_stream_byte_for_byte() {
        let key = [0x33u8; 32];
        let salt = [0x44u8; SALT_LEN];
        let nonce_prefix = [0x55u8; NONCE_PREFIX_LEN];
        let lengths: [usize; 9] = [
            0, 1, 65_534, 65_535, 65_536, 65_537, 131_072, 131_073, 1_048_576,
        ];

        for len in lengths {
            let input = pattern_bytes(len);
            let mut expected = Vec::new();
            seal_stream_deterministic(
                &key,
                len as u64,
                salt,
                nonce_prefix,
                Cursor::new(&input),
                &mut expected,
            )
            .unwrap();

            let mut sealer =
                StreamSealer::new_deterministic(&key, len as u64, salt, nonce_prefix).unwrap();
            let mut actual = Vec::new();
            let mut offset = 0usize;
            while !sealer.is_done() {
                let need = sealer.next_plaintext_needed();
                let (chunk, _) = sealer
                    .seal_next_chunk(&input[offset..offset + need])
                    .unwrap();
                offset += need;
                actual.extend_from_slice(&chunk);
            }
            assert_eq!(actual, expected, "byte mismatch for len={len}");
        }
    }

    #[test]
    fn incremental_resume_sealer_and_opener_match_stream_all_lengths() {
        let key = generate_file_key();
        let lengths: [usize; 9] = [
            0, 1, 65_534, 65_535, 65_536, 65_537, 131_072, 131_073, 1_048_576,
        ];

        for len in lengths {
            let input = pattern_bytes(len);

            // Seal first half, interrupt, resume second half
            let mut sealer1 = StreamSealer::new(&key, len as u64).unwrap();
            let salt = sealer1.salt();
            let nonce_prefix = sealer1.nonce_prefix();
            let split_at = sealer1.total_chunks() / 2;

            let mut wire_chunks: Vec<Vec<u8>> = Vec::new();
            let mut full_stream = Vec::new();
            let mut offset = 0usize;
            for _ in 0..split_at {
                let need = sealer1.next_plaintext_needed();
                let (chunk, _) = sealer1
                    .seal_next_chunk(&input[offset..offset + need])
                    .unwrap();
                offset += need;
                full_stream.extend_from_slice(&chunk);
                wire_chunks.push(chunk);
            }
            assert_eq!(offset as u64, sealer1.file_offset());
            assert_eq!(sealer1.current_chunk_index(), split_at);

            let mut sealer2 =
                StreamSealer::resume(&key, len as u64, salt, nonce_prefix, split_at).unwrap();
            assert_eq!(sealer2.file_offset(), offset as u64);
            while !sealer2.is_done() {
                let need = sealer2.next_plaintext_needed();
                let (chunk, _) = sealer2
                    .seal_next_chunk(&input[offset..offset + need])
                    .unwrap();
                offset += need;
                full_stream.extend_from_slice(&chunk);
                wire_chunks.push(chunk);
            }
            assert_eq!(offset, len);

            // Must open identically via open_stream
            let mut opened_full = Vec::new();
            open_stream(&key, Cursor::new(&full_stream), &mut opened_full).unwrap();
            assert_eq!(opened_full, input, "open_stream mismatch for len={len}");

            // Now test StreamOpener interrupted after chunk 0 (or split_at) and resumed
            let (preamble, frame0) = wire_chunks[0].split_at(HEADER_LEN);
            let total = wire_chunks.len();
            let open_split = (total / 2).max(1).min(total);
            let mut opener1 = StreamOpener::new(&key, preamble).unwrap();
            let mut opened_resumed = Vec::new();

            for (idx, chunk) in wire_chunks.iter().enumerate().take(open_split) {
                let frame = if idx == 0 { frame0 } else { chunk.as_slice() };
                let is_final = idx + 1 == total;
                let pt = opener1.open_chunk(idx as u32, frame, is_final).unwrap();
                opened_resumed.extend_from_slice(&pt);
            }

            if open_split < total {
                let mut opener2 = StreamOpener::resume(
                    &key,
                    preamble,
                    opener1.next_index(),
                    opener1.declared_len().unwrap(),
                    opener1.emitted_file_bytes(),
                    opener1.total_decrypted_bytes(),
                )
                .unwrap();
                for (idx, chunk) in wire_chunks.iter().enumerate().skip(open_split) {
                    let is_final = idx + 1 == total;
                    let pt = opener2.open_chunk(idx as u32, chunk, is_final).unwrap();
                    opened_resumed.extend_from_slice(&pt);
                }
                assert!(opener2.is_done());
            } else {
                assert!(opener1.is_done());
            }
            assert_eq!(
                opened_resumed, input,
                "resumed opener mismatch for len={len}"
            );
        }
    }
}
