//! Helpers shared by the fuzz targets and the seed generator.
//!
//! Panics are the fuzzer's crash signal: the `assert!`s below are oracles (round-trip and
//! size invariants), not error handling.

use std::sync::OnceLock;

use opcua_rs_crypto::{
    Certificate, EccCurve, EphemeralKey, MessageSecurityMode, PrivateKey, SecurityPolicy, SymmetricKeys,
};
use opcua_rs_types::{BinaryDecode, BinaryEncode, DecodingOptions, decode_from_slice};

/// node-opcua test certificate (2048 bits) used as the fixed "server" identity.
const SERVER_CERT_PEM: &[u8] =
    include_bytes!("../../crates/opcua-rs-crypto/tests/fixtures/node-opcua-crypto/server_cert_2048.pem");
const SERVER_KEY_PEM: &[u8] =
    include_bytes!("../../crates/opcua-rs-crypto/tests/fixtures/node-opcua-crypto/server_key_2048.pem");

/// ECC P-256 test identity (OpenSSL-made fixture of the crypto crate): signer of the ECC seeds
/// and sender of the fixed EccEncryptedSecret target.
const ECC_CERT_DER: &[u8] =
    include_bytes!("../../crates/opcua-rs-crypto/tests/fixtures/ecc/client_p256_cert.der");
const ECC_KEY_PEM: &[u8] =
    include_bytes!("../../crates/opcua-rs-crypto/tests/fixtures/ecc/client_p256_key.pem");

/// The fixed ECC P-256 identity of the ECC targets.
pub fn ecc_identity() -> &'static (Certificate, PrivateKey) {
    static ID: OnceLock<(Certificate, PrivateKey)> = OnceLock::new();
    ID.get_or_init(|| {
        let cert = Certificate::from_der(ECC_CERT_DER).expect("fixture certificate");
        let key = PrivateKey::from_pem(ECC_KEY_PEM).expect("fixture key");
        (cert, key)
    })
}

/// Fixed ephemeral keys of the "server" of the ECC targets (one per curve).
pub fn ecc_server_ephemeral(curve: EccCurve) -> EphemeralKey {
    let mut scalar = vec![0x42u8; curve.coordinate_size()];
    if let Some(first) = scalar.first_mut() {
        *first = 0x2a;
    }
    EphemeralKey::from_private_scalar(curve, &scalar).expect("fixed ephemeral key")
}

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
pub const COMBINATIONS: [(SecurityPolicy, MessageSecurityMode); 11] = [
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
    (SecurityPolicy::EccNistP256, MessageSecurityMode::Sign),
    (SecurityPolicy::EccNistP256, MessageSecurityMode::SignAndEncrypt),
    (SecurityPolicy::EccNistP384, MessageSecurityMode::Sign),
    (SecurityPolicy::EccNistP384, MessageSecurityMode::SignAndEncrypt),
];

/// Select a (policy, mode) combination from a byte.
pub fn combination(b: u8) -> (SecurityPolicy, MessageSecurityMode) {
    COMBINATIONS[usize::from(b) % COMBINATIONS.len()]
}

/// Fixed symmetric keys of a policy (deterministic nonces), so that seeds sealed by
/// `gen_seeds` open in the target. ECC policies get keys of the right lengths (HKDF is
/// exercised by `ecc_open`).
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
