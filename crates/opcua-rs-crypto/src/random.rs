//! CSPRNG helpers (aws-lc `RAND_bytes`).

use crate::{CryptoError, SecurityPolicy};

/// Returns `len` bytes from the operating system backed CSPRNG of aws-lc.
///
/// A CSPRNG failure is unrecoverable: the process is aborted rather than returning
/// predictable bytes. Use [`try_random_bytes`] to handle the error instead.
pub fn random_bytes(len: usize) -> Vec<u8> {
    match try_random_bytes(len) {
        Ok(v) => v,
        Err(_) => std::process::abort(),
    }
}

/// Fallible variant of [`random_bytes`].
pub fn try_random_bytes(len: usize) -> Result<Vec<u8>, CryptoError> {
    let mut buf = vec![0u8; len];
    aws_lc_rs::rand::fill(&mut buf).map_err(|_| CryptoError::Rng)?;
    Ok(buf)
}

/// Random nonce of [`SecurityPolicy::nonce_length`] bytes (empty for `None`).
pub fn random_nonce(policy: SecurityPolicy) -> Vec<u8> {
    random_bytes(policy.nonce_length())
}
