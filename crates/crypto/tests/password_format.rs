//! Known-answer and negative tests for password-based DEK wrapping
//! (`docs/FORMAT.md §8`, `crates/crypto/src/password.rs`).

use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use nulldrop_crypto::password::{
    derive_wrapping_key, unwrap_dek_with_password, wrap_dek_with_password,
    wrap_dek_with_password_and_salt, PasswordError, ARGON2_M_COST_KIB, ARGON2_P_COST,
    ARGON2_T_COST, SALT_LEN, WRAPPED_DEK_LEN,
};
use zeroize::Zeroizing;

#[test]
fn kat_argon2id_rfc9106() {
    // RFC 9106 §5.3 official Argon2id test vector:
    // p = 4, T = 32, m = 32 KiB, t = 3, v = 0x13
    // P = 0x01 * 32, S = 0x02 * 16, K = 0x03 * 8, X = 0x04 * 12
    let password = [0x01u8; 32];
    let salt = [0x02u8; 16];
    let secret = [0x03u8; 8];
    let ad = AssociatedData::new(&[0x04u8; 12]).expect("valid AD");

    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .output_len(32)
        .data(ad)
        .build()
        .expect("valid RFC 9106 params");
    let argon2 = Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params)
        .expect("argon2 with secret");
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(&password, &salt, &mut out)
        .expect("argon2id hash");

    assert_eq!(
        hex::encode(out),
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    );

    // Also verify NullDrop's normative params constants.
    assert_eq!(ARGON2_M_COST_KIB, 65_536);
    assert_eq!(ARGON2_T_COST, 3);
    assert_eq!(ARGON2_P_COST, 4);
}

#[test]
fn derive_wrapping_key_is_deterministic() {
    let salt = [0x42u8; SALT_LEN];
    let (k1, n1): (Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>) =
        derive_wrapping_key(b"correct horse battery staple", &salt).unwrap();
    let (k2, n2): (Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>) =
        derive_wrapping_key(b"correct horse battery staple", &salt).unwrap();
    assert_eq!(*k1, *k2);
    assert_eq!(*n1, *n2);
    assert_eq!(n1.len(), 12);
    assert_ne!(*k1, [0u8; 32]);
}

#[test]
fn derive_wrapping_key_zeroizing_nonce_differs_across_salts() {
    let salt1 = [0x01u8; SALT_LEN];
    let salt2 = [0x02u8; SALT_LEN];
    let (_k1, n1): (Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>) =
        derive_wrapping_key(b"same-password", &salt1).unwrap();
    let (_k2, n2): (Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>) =
        derive_wrapping_key(b"same-password", &salt2).unwrap();
    assert_eq!(n1.len(), 12);
    assert_eq!(n2.len(), 12);
    assert_ne!(*n1, *n2);
}

#[test]
fn wrap_unwrap_roundtrip() {
    let dek = [0xABu8; 32];
    let password = b"my strong passphrase";
    let (salt, wrapped) = wrap_dek_with_password(password, &dek).unwrap();
    assert_eq!(salt.len(), SALT_LEN);
    assert_eq!(wrapped.len(), WRAPPED_DEK_LEN);
    assert_ne!(&wrapped[..32], &dek);

    let unwrapped = unwrap_dek_with_password(password, &salt, &wrapped).unwrap();
    assert_eq!(*unwrapped, dek);
}

#[test]
fn wrong_password_fails() {
    let dek = [0xCDu8; 32];
    let salt = [0x11u8; SALT_LEN];
    let wrapped = wrap_dek_with_password_and_salt(b"password-one", &dek, &salt).unwrap();

    let err = unwrap_dek_with_password(b"password-two", &salt, &wrapped).unwrap_err();
    assert!(matches!(err, PasswordError::UnwrapFailed), "got {err:?}");
    assert_eq!(err.to_string(), "invalid password or corrupted link");
}

#[test]
fn tampered_salt_fails() {
    let dek = [0xEFu8; 32];
    let salt = [0x22u8; SALT_LEN];
    let wrapped = wrap_dek_with_password_and_salt(b"secret", &dek, &salt).unwrap();

    let mut bad_salt = salt;
    bad_salt[0] ^= 0x01;
    let err = unwrap_dek_with_password(b"secret", &bad_salt, &wrapped).unwrap_err();
    assert!(matches!(err, PasswordError::UnwrapFailed), "got {err:?}");
}

#[test]
fn tampered_wrapped_fails() {
    let dek = [0x77u8; 32];
    let salt = [0x33u8; SALT_LEN];
    let wrapped = wrap_dek_with_password_and_salt(b"secret", &dek, &salt).unwrap();

    // Flip ciphertext byte
    let mut bad_ct = wrapped;
    bad_ct[0] ^= 0x80;
    let err = unwrap_dek_with_password(b"secret", &salt, &bad_ct).unwrap_err();
    assert!(matches!(err, PasswordError::UnwrapFailed), "got {err:?}");

    // Flip tag byte
    let mut bad_tag = wrapped;
    bad_tag[WRAPPED_DEK_LEN - 1] ^= 0x01;
    let err = unwrap_dek_with_password(b"secret", &salt, &bad_tag).unwrap_err();
    assert!(matches!(err, PasswordError::UnwrapFailed), "got {err:?}");
}

#[test]
fn distinct_salts_distinct_keys() {
    let dek = [0x55u8; 32];
    let salt1 = [0x01u8; SALT_LEN];
    let salt2 = [0x02u8; SALT_LEN];
    let w1 = wrap_dek_with_password_and_salt(b"same-password", &dek, &salt1).unwrap();
    let w2 = wrap_dek_with_password_and_salt(b"same-password", &dek, &salt2).unwrap();
    assert_ne!(w1, w2);
}
