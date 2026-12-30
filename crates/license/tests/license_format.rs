use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nulldrop_license::{
    decode_pubkey, der_to_pem, generate_keypair, generate_license_id, id_hash,
    load_keypair_from_pkcs8_der, parse_blob_unverified, parse_duration_secs, pem_to_der, sign_blob,
    verify_blob, LicenseError, LicensePayload,
};

fn sample_payload(not_before: &str, expires_at: &str) -> LicensePayload {
    LicensePayload {
        v: 1,
        id: generate_license_id().unwrap(),
        tier: "pro".to_string(),
        max_ttl_secs: 7_776_000,
        max_drop_bytes: 26_843_545_600,
        max_uses: 1,
        not_before: not_before.to_string(),
        expires_at: expires_at.to_string(),
    }
}

#[test]
fn keygen_creates_valid_keypair() {
    let (der, pubkey) = generate_keypair().unwrap();
    assert_ne!(pubkey, [0u8; 32]);
    let kp = load_keypair_from_pkcs8_der(&der).unwrap();
    let pem = der_to_pem("PRIVATE KEY", &der);
    let roundtrip_der = pem_to_der(&pem).unwrap();
    assert_eq!(roundtrip_der, der);
    let _kp2 = load_keypair_from_pkcs8_der(&roundtrip_der).unwrap();
    let b64_pub = URL_SAFE_NO_PAD.encode(pubkey);
    assert_eq!(b64_pub.len(), 43);
    assert_eq!(decode_pubkey(&b64_pub).unwrap(), pubkey);
    let _ = kp;
}

#[test]
fn issue_signs_and_verify_roundtrip() {
    let (der, pubkey) = generate_keypair().unwrap();
    let kp = load_keypair_from_pkcs8_der(&der).unwrap();
    let payload = sample_payload("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z");
    let blob = sign_blob(&payload, &kp).unwrap();
    assert!(blob.starts_with("ndl1."));

    let now = 1_780_000_000; // mid-2026
    let verified = verify_blob(&blob, &pubkey, now).unwrap();
    assert_eq!(verified, payload);
}

#[test]
fn verify_rejects_tampered_blob() {
    let (der, pubkey) = generate_keypair().unwrap();
    let kp = load_keypair_from_pkcs8_der(&der).unwrap();
    let payload = sample_payload("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z");
    let blob = sign_blob(&payload, &kp).unwrap();

    let mut parts: Vec<String> = blob.split('.').map(String::from).collect();
    let mut payload_chars: Vec<u8> = parts[1].as_bytes().to_vec();
    payload_chars[0] = if payload_chars[0] == b'A' { b'B' } else { b'A' };
    parts[1] = String::from_utf8(payload_chars).unwrap();
    let tampered = parts.join(".");

    let err = verify_blob(&tampered, &pubkey, 1_780_000_000).unwrap_err();
    assert!(matches!(err, LicenseError::InvalidSignature), "got {err:?}");
}

#[test]
fn verify_rejects_wrong_pubkey() {
    let (der1, _) = generate_keypair().unwrap();
    let (_, pubkey2) = generate_keypair().unwrap();
    let kp1 = load_keypair_from_pkcs8_der(&der1).unwrap();
    let payload = sample_payload("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z");
    let blob = sign_blob(&payload, &kp1).unwrap();

    let err = verify_blob(&blob, &pubkey2, 1_780_000_000).unwrap_err();
    assert!(matches!(err, LicenseError::InvalidSignature), "got {err:?}");
}

#[test]
fn verify_rejects_bad_version_prefix() {
    let (der, pubkey) = generate_keypair().unwrap();
    let kp = load_keypair_from_pkcs8_der(&der).unwrap();
    let payload = sample_payload("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z");
    let blob = sign_blob(&payload, &kp).unwrap();
    let bad = blob.replacen("ndl1.", "ndl2.", 1);

    let err = verify_blob(&bad, &pubkey, 1_780_000_000).unwrap_err();
    assert!(matches!(err, LicenseError::BadVersion), "got {err:?}");
}

#[test]
fn verify_rejects_wrong_part_count() {
    let (_, pubkey) = generate_keypair().unwrap();
    for bad in ["ndl1.onlytwo", "ndl1.a.b.c", ""] {
        let err = verify_blob(bad, &pubkey, 1_780_000_000).unwrap_err();
        assert!(matches!(err, LicenseError::Malformed(_)), "got {err:?}");
    }
}

#[test]
fn verify_rejects_base64_padding() {
    let (der, pubkey) = generate_keypair().unwrap();
    let kp = load_keypair_from_pkcs8_der(&der).unwrap();
    let payload = sample_payload("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z");
    let blob = sign_blob(&payload, &kp).unwrap();

    let padded_sig = format!("{blob}=");
    let err = verify_blob(&padded_sig, &pubkey, 1_780_000_000).unwrap_err();
    assert!(matches!(err, LicenseError::Malformed(_)), "got {err:?}");

    let parts: Vec<&str> = blob.split('.').collect();
    let padded_payload = format!("ndl1.{}==.{}", parts[1], parts[2]);
    let err = verify_blob(&padded_payload, &pubkey, 1_780_000_000).unwrap_err();
    assert!(matches!(err, LicenseError::Malformed(_)), "got {err:?}");
}

#[test]
fn verify_rejects_expired() {
    let (der, pubkey) = generate_keypair().unwrap();
    let kp = load_keypair_from_pkcs8_der(&der).unwrap();
    let payload = sample_payload("2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z");
    let blob = sign_blob(&payload, &kp).unwrap();

    let after = 1_800_000_000;
    let err = verify_blob(&blob, &pubkey, after).unwrap_err();
    assert!(matches!(err, LicenseError::Expired), "got {err:?}");
}

#[test]
fn verify_rejects_not_yet_valid() {
    let (der, pubkey) = generate_keypair().unwrap();
    let kp = load_keypair_from_pkcs8_der(&der).unwrap();
    let payload = sample_payload("2027-01-01T00:00:00Z", "2027-02-01T00:00:00Z");
    let blob = sign_blob(&payload, &kp).unwrap();

    let before = 1_780_000_000;
    let err = verify_blob(&blob, &pubkey, before).unwrap_err();
    assert!(matches!(err, LicenseError::NotYetValid), "got {err:?}");
}

#[test]
fn verify_rejects_wrong_max_uses() {
    let (der, pubkey) = generate_keypair().unwrap();
    let kp = load_keypair_from_pkcs8_der(&der).unwrap();
    let mut payload = sample_payload("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z");
    payload.max_uses = 2;

    // sign_blob rejects max_uses != 1 directly
    assert!(matches!(
        sign_blob(&payload, &kp).unwrap_err(),
        LicenseError::WrongUses(2)
    ));

    // Also construct a validly signed blob with max_uses=2 to confirm verify_blob rejects it.
    let json = serde_json::to_vec(&payload).unwrap();
    let payload_b64 = URL_SAFE_NO_PAD.encode(&json);
    let mut msg = Vec::new();
    msg.extend_from_slice(b"nulldrop/v1/license\0ndl1.");
    msg.extend_from_slice(payload_b64.as_bytes());
    let sig = kp.sign(&msg);
    let blob = format!(
        "ndl1.{payload_b64}.{}",
        URL_SAFE_NO_PAD.encode(sig.as_ref())
    );

    let err = verify_blob(&blob, &pubkey, 1_780_000_000).unwrap_err();
    assert!(matches!(err, LicenseError::WrongUses(2)), "got {err:?}");
}

#[test]
fn parse_blob_unverified_extracts_payload() {
    let (der, _) = generate_keypair().unwrap();
    let kp = load_keypair_from_pkcs8_der(&der).unwrap();
    let payload = sample_payload("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z");
    let blob = sign_blob(&payload, &kp).unwrap();

    let parsed = parse_blob_unverified(&blob).unwrap();
    assert_eq!(parsed, payload);
}

#[test]
fn id_hash_is_deterministic_and_distinct() {
    let a = [0x11u8; 16];
    let b = [0x22u8; 16];
    assert_eq!(id_hash(&a), id_hash(&a));
    assert_ne!(id_hash(&a), id_hash(&b));
}

#[test]
fn duration_parsing_works_and_rejects_zero() {
    assert_eq!(parse_duration_secs("30d").unwrap(), 2_592_000);
    assert_eq!(parse_duration_secs("90d").unwrap(), 7_776_000);
    assert_eq!(parse_duration_secs("2160h").unwrap(), 7_776_000);
    assert_eq!(parse_duration_secs("7776000s").unwrap(), 7_776_000);
    assert!(parse_duration_secs("0s").is_err());
    assert!(parse_duration_secs("0d").is_err());
}

#[test]
fn verify_and_parse_reject_oversized_blob() {
    let (_, pubkey) = generate_keypair().unwrap();
    let huge_payload = "A".repeat(nulldrop_license::MAX_LICENSE_BLOB_LEN + 1);
    let huge_sig = "B".repeat(86);
    let oversized = format!("ndl1.{huge_payload}.{huge_sig}");
    assert!(oversized.len() > nulldrop_license::MAX_LICENSE_BLOB_LEN);

    let err = verify_blob(&oversized, &pubkey, 1_780_000_000).unwrap_err();
    assert!(matches!(err, LicenseError::Malformed(_)), "got {err:?}");

    let err2 = parse_blob_unverified(&oversized).unwrap_err();
    assert!(matches!(err2, LicenseError::Malformed(_)), "got {err2:?}");
}
