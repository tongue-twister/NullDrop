//! Client-side password-based DEK wrapping (`docs/FORMAT.md §8`).
//!
//! Derives a 32-byte AES-256-GCM wrapping key and 12-byte nonce from a UTF-8
//! password and 16-byte random salt via Argon2id (`m = 65536 KiB`, `t = 3`,
//! `p = 4`, `outlen = 44`), then wraps the 32-byte DEK with AAD
//! `b"nulldrop/v1/pw-wrap\0" || salt`.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use thiserror::Error;
use zeroize::Zeroizing;

pub const SALT_LEN: usize = 16;
pub const WRAPPED_DEK_LEN: usize = 48;
pub const WRAP_AAD_PREFIX: &[u8] = b"nulldrop/v1/pw-wrap\0";

pub const ARGON2_M_COST_KIB: u32 = 65_536;
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 4;

const KDF_OUT_LEN: usize = 44;
const AAD_LEN: usize = WRAP_AAD_PREFIX.len() + SALT_LEN;

#[derive(Debug, Error)]
pub enum PasswordError {
    #[error("argon2 derivation failed")]
    KdfFailed,
    #[error("invalid password or corrupted link")]
    UnwrapFailed,
    #[error("invalid parameters")]
    BadParams,
}

fn build_aad(salt: &[u8; SALT_LEN]) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    aad[..WRAP_AAD_PREFIX.len()].copy_from_slice(WRAP_AAD_PREFIX);
    aad[WRAP_AAD_PREFIX.len()..].copy_from_slice(salt);
    aad
}

/// Derived AES-256-GCM wrapping key (32 bytes) and nonce (12 bytes), both
/// zeroized on drop.
pub type WrappingKeyAndNonce = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>);

/// Derive wrapping key (32 bytes) + AEAD nonce (12 bytes) from password and salt
/// using Argon2id (`m = 65536 KiB`, `t = 3`, `p = 4`, `outlen = 44`).
pub fn derive_wrapping_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<WrappingKeyAndNonce, PasswordError> {
    let params = Params::new(
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(KDF_OUT_LEN),
    )
    .map_err(|_| PasswordError::BadParams)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = Zeroizing::new([0u8; KDF_OUT_LEN]);
    argon2
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|_| PasswordError::KdfFailed)?;

    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&out[..32]);
    let mut nonce = Zeroizing::new([0u8; 12]);
    nonce.copy_from_slice(&out[32..44]);
    Ok((key, nonce))
}

/// Wrap a 32-byte DEK with `password` using a fresh 16-byte OS CSPRNG salt.
pub fn wrap_dek_with_password(
    password: &[u8],
    dek: &[u8; 32],
) -> Result<([u8; SALT_LEN], [u8; WRAPPED_DEK_LEN]), PasswordError> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::getrandom(&mut salt).map_err(|_| PasswordError::KdfFailed)?;
    let wrapped = wrap_dek_with_password_and_salt(password, dek, &salt)?;
    Ok((salt, wrapped))
}

/// Deterministic variant of [`wrap_dek_with_password`] with an explicit salt
/// (used for known-answer tests).
///
/// # Security
/// Because the AES-256-GCM wrapping key AND 12-byte nonce are deterministically
/// derived from `(password, salt)` via Argon2id, reusing the same `(password, salt)`
/// pair to wrap two different DEKs causes catastrophic AES-GCM nonce reuse.
/// Production callers MUST use [`wrap_dek_with_password`] with a fresh OS CSPRNG salt.
pub fn wrap_dek_with_password_and_salt(
    password: &[u8],
    dek: &[u8; 32],
    salt: &[u8; SALT_LEN],
) -> Result<[u8; WRAPPED_DEK_LEN], PasswordError> {
    let (key, nonce_bytes) = derive_wrapping_key(password, salt)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| PasswordError::BadParams)?;
    let aad = build_aad(salt);

    let ct = cipher
        .encrypt(
            Nonce::from_slice(nonce_bytes.as_ref()),
            Payload {
                msg: dek.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| PasswordError::KdfFailed)?;

    let wrapped: [u8; WRAPPED_DEK_LEN] = ct.try_into().map_err(|_| PasswordError::BadParams)?;
    Ok(wrapped)
}

/// Unwrap a 48-byte password-wrapped DEK. Fails with
/// [`PasswordError::UnwrapFailed`] on wrong password, tampered salt/ciphertext,
/// or KDF failure (non-oracle).
pub fn unwrap_dek_with_password(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    wrapped: &[u8; WRAPPED_DEK_LEN],
) -> Result<Zeroizing<[u8; 32]>, PasswordError> {
    let (key, nonce_bytes) =
        derive_wrapping_key(password, salt).map_err(|_| PasswordError::UnwrapFailed)?;
    let cipher =
        Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| PasswordError::UnwrapFailed)?;
    let aad = build_aad(salt);

    let pt = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes.as_ref()),
                Payload {
                    msg: wrapped.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| PasswordError::UnwrapFailed)?,
    );

    if pt.len() != 32 {
        return Err(PasswordError::UnwrapFailed);
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&pt);
    Ok(dek)
}
