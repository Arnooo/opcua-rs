//! Encryption of user identity token secrets (OPC 10000-4 §7.41.2.2, "legacy" format):
//!
//! ```text
//! plain = UInt32 length (LE) | secret | server nonce      length = len(secret) + len(nonce)
//! data  = asymmetric_encrypt(server certificate, plain)
//! ```

use aws_lc_rs::constant_time::verify_slices_are_equal;
use zeroize::Zeroizing;

use crate::{Certificate, CryptoError, PrivateKey, SecurityPolicy};

/// Maximum size of an encrypted user secret accepted (64 KiB).
const MAX_USER_SECRET: usize = 64 * 1024;
/// Minimum server nonce length accepted.
const MIN_NONCE: usize = 32;

/// Encrypts a user secret (password, issued token) for the server.
///
/// Errors for policy `None` (secrets are then sent in clear by the caller, which should only
/// be allowed over an encrypted channel) or when the nonce is shorter than 32 bytes.
pub fn encrypt_user_secret(
    policy: SecurityPolicy,
    server_cert: &Certificate,
    secret: &[u8],
    server_nonce: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if policy.is_none() {
        return Err(CryptoError::UnsupportedOperation {
            policy: policy.name(),
            operation: "user secret encryption",
        });
    }
    if server_nonce.len() < MIN_NONCE {
        return Err(CryptoError::NonceInvalid);
    }
    let total = secret
        .len()
        .checked_add(server_nonce.len())
        .filter(|&t| t <= MAX_USER_SECRET)
        .ok_or(CryptoError::InvalidArgument("user secret too large"))?;
    let len = u32::try_from(total).map_err(|_| CryptoError::InvalidArgument("user secret too large"))?;
    let mut plain = Zeroizing::new(Vec::with_capacity(4 + total));
    plain.extend_from_slice(&len.to_le_bytes());
    plain.extend_from_slice(secret);
    plain.extend_from_slice(server_nonce);
    policy.asymmetric_encrypt(server_cert, &plain)
}

/// Decrypts a user secret and checks its length prefix and server nonce suffix (constant-time
/// comparison). Returns only the secret.
pub fn decrypt_user_secret(
    policy: SecurityPolicy,
    key: &PrivateKey,
    data: &[u8],
    server_nonce: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if policy.is_none() {
        return Err(CryptoError::UnsupportedOperation {
            policy: policy.name(),
            operation: "user secret decryption",
        });
    }
    if server_nonce.len() < MIN_NONCE {
        return Err(CryptoError::NonceInvalid);
    }
    if data.len() > MAX_USER_SECRET * 2 {
        return Err(CryptoError::IdentityTokenInvalid("encrypted secret too large"));
    }
    let plain = Zeroizing::new(
        policy
            .asymmetric_decrypt(key, data)
            .map_err(|_| CryptoError::IdentityTokenInvalid("cannot decrypt user secret"))?,
    );
    let (len_bytes, body) = plain
        .split_first_chunk::<4>()
        .ok_or(CryptoError::IdentityTokenInvalid("user secret too short"))?;
    let len = usize::try_from(u32::from_le_bytes(*len_bytes))
        .map_err(|_| CryptoError::IdentityTokenInvalid("invalid length prefix"))?;
    if len != body.len() {
        return Err(CryptoError::IdentityTokenInvalid("invalid length prefix"));
    }
    let secret_len = len
        .checked_sub(server_nonce.len())
        .ok_or(CryptoError::IdentityTokenInvalid(
            "user secret shorter than nonce",
        ))?;
    let (secret, nonce) = body
        .split_at_checked(secret_len)
        .ok_or(CryptoError::IdentityTokenInvalid("invalid length prefix"))?;
    verify_slices_are_equal(nonce, server_nonce).map_err(|_| CryptoError::NonceInvalid)?;
    Ok(Zeroizing::new(secret.to_vec()))
}
