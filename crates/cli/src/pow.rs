//! Proof-of-work solver matching the relay's normative algorithm (docs/ABUSE.md §3):
//! `SHA-256(raw_nonce_bytes(32) || uint64_be(counter))` with MSB-first leading zero bits.

use std::sync::atomic::{AtomicBool, Ordering};

use sha2::{Digest, Sha256};

use crate::error::CliError;

pub fn solve_pow(
    nonce_hex: &str,
    difficulty: u8,
    interrupted: &AtomicBool,
) -> Result<u64, CliError> {
    if nonce_hex.len() != 64 {
        return Err(CliError::General(
            "relay returned invalid PoW nonce".to_string(),
        ));
    }
    let nonce_vec = hex::decode(nonce_hex)
        .map_err(|_| CliError::General("relay returned non-hex PoW nonce".to_string()))?;
    let nonce_bytes: [u8; 32] = nonce_vec
        .try_into()
        .map_err(|_| CliError::General("relay returned invalid PoW nonce length".to_string()))?;

    let mut input = [0u8; 40];
    input[..32].copy_from_slice(&nonce_bytes);

    let mut counter: u64 = 0;
    loop {
        if (counter & 0x0FFF) == 0 && interrupted.load(Ordering::SeqCst) {
            return Err(CliError::Interrupted);
        }
        input[32..40].copy_from_slice(&counter.to_be_bytes());
        let digest = Sha256::digest(input);
        if leading_zero_bits(&digest) >= u32::from(difficulty) {
            return Ok(counter);
        }
        counter = counter
            .checked_add(1)
            .ok_or_else(|| CliError::General("PoW counter exhausted".to_string()))?;
    }
}

fn leading_zero_bits(bytes: &[u8]) -> u32 {
    let mut count = 0u32;
    for &b in bytes {
        if b == 0 {
            count += 8;
        } else {
            count += b.leading_zeros();
            break;
        }
    }
    count
}
