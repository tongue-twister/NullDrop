//! Wire format v2 (encrypted metadata) unit & cross-check tests.

use std::io::Cursor;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

use nulldrop_crypto::format::{
    next_purb_bucket, FormatError, CHUNK_SIZE, HEADER_LEN, HKDF_INFO_V2, MAGIC, MAX_METADATA_BYTES,
    NONCE_PREFIX_LEN, NONCE_PREFIX_OFFSET, SALT_LEN, TAG_LEN, VERSION_V2,
};
use nulldrop_crypto::{
    generate_file_key, open_stream, open_stream_auto, open_stream_v2, seal_stream, seal_stream_v2,
    StreamOpener, StreamSealer, WireVersion,
};

fn pattern_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8)
        .collect()
}

fn make_v2_preamble(
    salt: [u8; SALT_LEN],
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
) -> [u8; HEADER_LEN] {
    let mut p = [0u8; HEADER_LEN];
    p[0..4].copy_from_slice(&MAGIC);
    p[4] = VERSION_V2;
    let cs = CHUNK_SIZE.to_be_bytes();
    p[5..8].copy_from_slice(&cs[1..4]);
    p[8..8 + SALT_LEN].copy_from_slice(&salt);
    p[NONCE_PREFIX_OFFSET..NONCE_PREFIX_OFFSET + NONCE_PREFIX_LEN].copy_from_slice(&nonce_prefix);
    p
}

fn seal_v2_single_chunk_raw(
    key: &[u8; 32],
    preamble: &[u8; HEADER_LEN],
    plaintext: &[u8],
) -> Vec<u8> {
    let salt = &preamble[8..8 + SALT_LEN];
    let nonce_prefix = &preamble[NONCE_PREFIX_OFFSET..NONCE_PREFIX_OFFSET + NONCE_PREFIX_LEN];
    let hk = Hkdf::<Sha256>::new(Some(salt), key);
    let mut stream_key = [0u8; 32];
    hk.expand(HKDF_INFO_V2, &mut stream_key)
        .expect("hkdf expand");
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

#[test]
fn seal_v2_with_metadata_then_open() {
    let key = generate_file_key();
    let meta = br#"{"filename":"report.pdf","mime":"application/pdf"}"#;
    let data = b"NullDrop v2 encrypted metadata payload!";
    let mut sealed = Vec::new();
    seal_stream_v2(
        &key,
        data.len() as u64,
        meta,
        Cursor::new(data),
        &mut sealed,
    )
    .unwrap();

    assert_eq!(sealed[4], VERSION_V2);
    assert_eq!(next_purb_bucket(sealed.len() as u64), sealed.len() as u64);

    let mut opened = Vec::new();
    let out_meta = open_stream_v2(&key, Cursor::new(&sealed), &mut opened).unwrap();
    assert_eq!(opened, data);
    assert_eq!(out_meta, meta);
}

#[test]
fn seal_v2_empty_metadata_then_open() {
    let key = generate_file_key();
    let data = pattern_bytes(1024);
    let mut sealed = Vec::new();
    seal_stream_v2(
        &key,
        data.len() as u64,
        b"",
        Cursor::new(&data),
        &mut sealed,
    )
    .unwrap();

    let mut opened = Vec::new();
    let out_meta = open_stream_v2(&key, Cursor::new(&sealed), &mut opened).unwrap();
    assert_eq!(opened, data);
    assert!(out_meta.is_empty());
}

#[test]
fn seal_v2_metadata_too_large_rejected() {
    let key = generate_file_key();
    let oversized = vec![b'a'; MAX_METADATA_BYTES + 1];
    let mut sealed = Vec::new();
    let err = seal_stream_v2(&key, 0, &oversized, Cursor::new(&[]), &mut sealed).unwrap_err();
    assert!(
        matches!(err, FormatError::MetadataTooLarge(actual, max) if actual == MAX_METADATA_BYTES + 1 && max == MAX_METADATA_BYTES),
        "got {err:?}"
    );

    let err_inc = StreamSealer::new_v2(&key, 0, &oversized).err().unwrap();
    assert!(matches!(err_inc, FormatError::MetadataTooLarge(_, _)));
}

#[test]
fn seal_v2_invalid_utf8_metadata_rejected() {
    let key = generate_file_key();
    let bad_utf8 = [0xFFu8, 0xFE, 0xFD];
    let mut sealed = Vec::new();
    let err = seal_stream_v2(&key, 0, &bad_utf8, Cursor::new(&[]), &mut sealed).unwrap_err();
    assert!(
        matches!(err, FormatError::MetadataInvalidUtf8),
        "got {err:?}"
    );
}

#[test]
fn open_v2_metadata_too_large_rejected() {
    let key = [0x42u8; 32];
    let preamble = make_v2_preamble([0x11; SALT_LEN], [0x22; NONCE_PREFIX_LEN]);
    let mut pt = Vec::new();
    pt.extend_from_slice(&0u64.to_be_bytes());
    pt.extend_from_slice(&((MAX_METADATA_BYTES as u32) + 1).to_be_bytes());
    pt.extend_from_slice(&vec![b'a'; MAX_METADATA_BYTES + 1]);
    let stream = seal_v2_single_chunk_raw(&key, &preamble, &pt);

    let mut out = Vec::new();
    let err = open_stream_v2(&key, Cursor::new(&stream), &mut out).unwrap_err();
    assert!(
        matches!(err, FormatError::MetadataTooLarge(_, _)),
        "got {err:?}"
    );
}

#[test]
fn open_v2_metadata_invalid_utf8_rejected() {
    let key = [0x42u8; 32];
    let preamble = make_v2_preamble([0x11; SALT_LEN], [0x22; NONCE_PREFIX_LEN]);
    let mut pt = Vec::new();
    pt.extend_from_slice(&0u64.to_be_bytes());
    pt.extend_from_slice(&3u32.to_be_bytes());
    pt.extend_from_slice(&[0xFF, 0xFE, 0xFD]);
    let stream = seal_v2_single_chunk_raw(&key, &preamble, &pt);

    let mut out = Vec::new();
    let err = open_stream_v2(&key, Cursor::new(&stream), &mut out).unwrap_err();
    assert!(
        matches!(err, FormatError::MetadataInvalidUtf8),
        "got {err:?}"
    );
}

#[test]
fn open_v2_length_prefix_exceeding_body_rejected() {
    let key = [0x42u8; 32];
    let preamble = make_v2_preamble([0x11; SALT_LEN], [0x22; NONCE_PREFIX_LEN]);
    let meta = br#"{"filename":"a.txt"}"#;
    let mut pt = Vec::new();
    pt.extend_from_slice(&500u64.to_be_bytes());
    pt.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    pt.extend_from_slice(meta);
    pt.extend_from_slice(&[0u8; 10]); // only 10 bytes, declared 500
    let stream = seal_v2_single_chunk_raw(&key, &preamble, &pt);

    let mut out = Vec::new();
    let err = open_stream_v2(&key, Cursor::new(&stream), &mut out).unwrap_err();
    assert!(
        matches!(err, FormatError::LengthPrefixInvalid),
        "got {err:?}"
    );
}

#[test]
fn open_stream_auto_handles_v1_and_v2() {
    let key = generate_file_key();
    let data = pattern_bytes(70_000);

    let mut v1_stream = Vec::new();
    seal_stream(&key, data.len() as u64, Cursor::new(&data), &mut v1_stream).unwrap();
    let mut out_v1 = Vec::new();
    let (ver1, meta1) = open_stream_auto(&key, Cursor::new(&v1_stream), &mut out_v1).unwrap();
    assert_eq!(ver1, WireVersion::V1);
    assert!(meta1.is_empty());
    assert_eq!(out_v1, data);

    let meta = br#"{"filename":"big.bin","mime":"application/octet-stream"}"#;
    let mut v2_stream = Vec::new();
    seal_stream_v2(
        &key,
        data.len() as u64,
        meta,
        Cursor::new(&data),
        &mut v2_stream,
    )
    .unwrap();
    let mut out_v2 = Vec::new();
    let (ver2, meta2) = open_stream_auto(&key, Cursor::new(&v2_stream), &mut out_v2).unwrap();
    assert_eq!(ver2, WireVersion::V2);
    assert_eq!(meta2, meta);
    assert_eq!(out_v2, data);
}

#[test]
fn v1_open_stream_on_v2_stream_fails_header_version() {
    let key = generate_file_key();
    let mut v2_stream = Vec::new();
    seal_stream_v2(
        &key,
        5,
        br#"{"filename":"x.txt"}"#,
        Cursor::new(b"hello"),
        &mut v2_stream,
    )
    .unwrap();

    let mut out = Vec::new();
    let err = open_stream(&key, Cursor::new(&v2_stream), &mut out).unwrap_err();
    assert!(matches!(err, FormatError::HeaderVersion), "got {err:?}");
}

#[test]
fn incremental_v2_sealer_opener_and_resume_cross_check() {
    let key = generate_file_key();
    let meta = br#"{"filename":"resume_test.bin","mime":"application/octet-stream"}"#;
    let lengths: [usize; 7] = [0, 1, 65_500, 65_536, 131_072, 131_073, 262_200];

    for len in lengths {
        let input = pattern_bytes(len);
        let mut sealer = StreamSealer::new_v2(&key, len as u64, meta).unwrap();
        let salt = sealer.salt();
        let nonce_prefix = sealer.nonce_prefix();
        let split_at = sealer.total_chunks() / 2;

        // Full incremental seal
        let mut wire_chunks = Vec::new();
        let mut full_stream = Vec::new();
        let mut offset = 0usize;
        while !sealer.is_done() {
            let need = sealer.next_plaintext_needed();
            let (chunk, _) = sealer
                .seal_next_chunk(&input[offset..offset + need])
                .unwrap();
            offset += need;
            full_stream.extend_from_slice(&chunk);
            wire_chunks.push(chunk);
        }
        assert_eq!(offset, len);
        assert_eq!(full_stream.len() as u64, sealer.total_wire_bytes());
        assert_eq!(
            next_purb_bucket(full_stream.len() as u64),
            full_stream.len() as u64
        );

        // Verify open_stream_v2 matches
        let mut opened_full = Vec::new();
        let out_meta = open_stream_v2(&key, Cursor::new(&full_stream), &mut opened_full).unwrap();
        assert_eq!(opened_full, input);
        assert_eq!(out_meta, meta);

        // Verify resumed StreamSealer::resume_v2 produces byte-identical output
        let mut resumed_stream = Vec::new();
        let mut off_r = 0usize;
        let mut s1 =
            StreamSealer::resume_v2(&key, len as u64, meta, salt, nonce_prefix, 0).unwrap();
        for _ in 0..split_at {
            let need = s1.next_plaintext_needed();
            let (chunk, _) = s1.seal_next_chunk(&input[off_r..off_r + need]).unwrap();
            off_r += need;
            resumed_stream.extend_from_slice(&chunk);
        }
        let mut s2 =
            StreamSealer::resume_v2(&key, len as u64, meta, salt, nonce_prefix, split_at).unwrap();
        assert_eq!(s2.file_offset(), off_r as u64);
        while !s2.is_done() {
            let need = s2.next_plaintext_needed();
            let (chunk, _) = s2.seal_next_chunk(&input[off_r..off_r + need]).unwrap();
            off_r += need;
            resumed_stream.extend_from_slice(&chunk);
        }
        assert_eq!(
            resumed_stream, full_stream,
            "resume_v2 mismatch for len={len}"
        );

        // Verify StreamOpener auto-detect + resume_v2
        let (preamble, frame0) = wire_chunks[0].split_at(HEADER_LEN);
        let total = wire_chunks.len();
        let open_split = (total / 2).max(1).min(total);
        let mut opener1 = StreamOpener::new(&key, preamble).unwrap();
        assert_eq!(opener1.wire_version(), VERSION_V2);
        let mut opened_resumed = Vec::new();
        for (idx, chunk) in wire_chunks.iter().enumerate().take(open_split) {
            let frame = if idx == 0 { frame0 } else { chunk.as_slice() };
            let is_final = idx + 1 == total;
            let pt = opener1.open_chunk(idx as u32, frame, is_final).unwrap();
            opened_resumed.extend_from_slice(&pt);
        }
        assert_eq!(opener1.metadata_bytes(), Some(meta.as_slice()));

        if open_split < total {
            let mut opener2 = StreamOpener::resume_v2(
                &key,
                preamble,
                opener1.next_index(),
                opener1.declared_len().unwrap(),
                opener1.metadata_len().unwrap(),
                opener1.metadata_bytes().unwrap().to_vec(),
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
        assert_eq!(opened_resumed, input, "opener resume_v2 mismatch len={len}");
    }
}

#[test]
fn v2_purb_bucket_accounts_for_metadata_length() {
    let key = generate_file_key();
    let meta = vec![b'x'; 2000];
    let data = pattern_bytes(100);
    let mut sealed = Vec::new();
    seal_stream_v2(
        &key,
        data.len() as u64,
        &meta,
        Cursor::new(&data),
        &mut sealed,
    )
    .unwrap();

    let unpadded_len = 8u64 + 4 + meta.len() as u64 + data.len() as u64;
    let min_chunks = unpadded_len.div_ceil(u64::from(CHUNK_SIZE));
    let unpadded_total = HEADER_LEN as u64 + unpadded_len + (TAG_LEN as u64) * min_chunks;
    assert_eq!(sealed.len() as u64, next_purb_bucket(unpadded_total));
}
