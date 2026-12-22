//! Helpers shared by the fuzz targets and the seed generator.
//!
//! Panics are the fuzzer's crash signal: the `assert!`s below are oracles (round-trip and
//! size invariants), not error handling.

use std::sync::OnceLock;

use opcua_rs_crypto::{Certificate, MessageSecurityMode, PrivateKey, SecurityPolicy, SymmetricKeys};
use opcua_rs_types::{BinaryDecode, BinaryEncode, DecodingOptions, decode_from_slice};

/// node-opcua test certificate (2048 bits) used as the fixed "server" identity.
const SERVER_CERT_PEM: &[u8] =
    include_bytes!("../../crates/opcua-rs-crypto/tests/fixtures/node-opcua-crypto/server_cert_2048.pem");
const SERVER_KEY_PEM: &[u8] =
    include_bytes!("../../crates/opcua-rs-crypto/tests/fixtures/node-opcua-crypto/server_key_2048.pem");

/// The fixed receiver identity of the asymmetric target.
pub fn server_identity() -> &'static (Certificate, PrivateKey) {
    static ID: OnceLock<(Certificate, PrivateKey)> = OnceLock::new();
    ID.get_or_init(|| {
        let cert = Certificate::from_pem(SERVER_CERT_PEM).expect("fixture certificate");
        let key = PrivateKey::from_pem(SERVER_KEY_PEM).expect("fixture key");
        (cert, key)
    })
}

/// All (policy, mode) combinations used by the channel targets; the first input byte selects one.
pub const COMBINATIONS: [(SecurityPolicy, MessageSecurityMode); 7] = [
    (SecurityPolicy::None, MessageSecurityMode::None),
    (SecurityPolicy::Basic256Sha256, MessageSecurityMode::Sign),
    (
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    ),
    (SecurityPolicy::Aes128Sha256RsaOaep, MessageSecurityMode::Sign),
    (
        SecurityPolicy::Aes128Sha256RsaOaep,
        MessageSecurityMode::SignAndEncrypt,
    ),
    (SecurityPolicy::Aes256Sha256RsaPss, MessageSecurityMode::Sign),
    (
        SecurityPolicy::Aes256Sha256RsaPss,
        MessageSecurityMode::SignAndEncrypt,
    ),
];

/// Select a (policy, mode) combination from a byte.
pub fn combination(b: u8) -> (SecurityPolicy, MessageSecurityMode) {
    COMBINATIONS[usize::from(b) % COMBINATIONS.len()]
}

/// Fixed symmetric keys of a policy (deterministic nonces), so that seeds sealed by
/// `gen_seeds` open in the target.
pub fn symmetric_keys(policy: SecurityPolicy) -> SymmetricKeys {
    let n = policy.nonce_length();
    let secret = vec![0x11u8; n];
    let seed = vec![0x22u8; n];
    policy.derive_keys(&secret, &seed)
}

/// Round-trip oracle: `encode(decode(x))` must have the announced `byte_len`, decode again
/// with the same limits, and be a fixed point of decode∘encode.
pub fn check_round_trip<T>(value: &T, opts: &DecodingOptions)
where
    T: BinaryEncode + BinaryDecode,
{
    let mut first = Vec::new();
    if value.encode(&mut first).is_err() {
        // values that cannot be re-encoded (e.g. inconsistent matrix dimensions) are fine
        return;
    }
    assert_eq!(
        first.len(),
        value.byte_len(),
        "byte_len does not match the encoded size"
    );
    let again: T = decode_from_slice(&first, opts).expect("re-decoding an encoded value failed");
    let mut second = Vec::new();
    again.encode(&mut second).expect("re-encoding failed");
    assert_eq!(first, second, "encoding is not stable");
}
