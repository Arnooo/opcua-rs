//! Server-side password store: Argon2id hashes in PHC string format.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

use crate::{CryptoError, random_bytes};

/// Upper bounds on the Argon2 parameters accepted by [`verify_password`], so that a tampered
/// password file cannot make verification consume unbounded memory or CPU.
const MAX_M_COST_KIB: u32 = 256 * 1024;
const MAX_T_COST: u32 = 16;
const MAX_P_COST: u32 = 8;
/// Maximum accepted password length (bytes).
const MAX_PASSWORD_LEN: usize = 4096;

/// Hashes a password with Argon2id (v19, m = 19 MiB, t = 2, p = 1 — the OWASP recommended
/// minimum) and a random 16-byte salt. Returns a PHC string (`$argon2id$v=19$...`).
pub fn hash_password(password: &str) -> Result<String, CryptoError> {
    if password.len() > MAX_PASSWORD_LEN {
        return Err(CryptoError::PasswordHash("password too long"));
    }
    let salt_bytes = random_bytes(16);
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|_| CryptoError::PasswordHash("invalid salt"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default());
    argon
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| CryptoError::PasswordHash("hashing failed"))
}

/// Verifies a password against a PHC string produced by [`hash_password`].
///
/// Only Argon2id hashes with bounded parameters are accepted; the final comparison is constant
/// time. Any malformed input returns `false`.
pub fn verify_password(password: &str, phc: &str) -> bool {
    if password.len() > MAX_PASSWORD_LEN || phc.len() > 512 {
        return false;
    }
    let Ok(hash) = PasswordHash::new(phc) else {
        return false;
    };
    if hash.algorithm != Algorithm::Argon2id.ident() {
        return false;
    }
    let Ok(params) = Params::try_from(&hash) else {
        return false;
    };
    if params.m_cost() > MAX_M_COST_KIB || params.t_cost() > MAX_T_COST || params.p_cost() > MAX_P_COST {
        return false;
    }
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .verify_password(password.as_bytes(), &hash)
        .is_ok()
}
