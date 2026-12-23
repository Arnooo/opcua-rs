//! OPC UA security policies, X.509 certificates and PKI trust store (port of node-opcua-crypto,
//! node-opcua-certificate-manager and the crypto parts of node-opcua-secure-channel).
//!
//! Part of [opcua-rs](https://github.com/Arnooo/opcua-rs), a Rust port of node-opcua.
//!
//! All cryptographic primitives come from [aws-lc-rs](https://docs.rs/aws-lc-rs) (constant-time
//! RSA, ECDSA / ECDH on NIST P-256 and P-384, AES, HMAC, HKDF, SHA, CSPRNG). Certificates are parsed with `x509-parser` and generated with
//! `rcgen` (aws-lc-rs backend).
//!
//! ```
//! use opcua_rs_crypto::{SecurityPolicy, random_nonce};
//!
//! let policy = SecurityPolicy::from_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256").unwrap();
//! let client_nonce = random_nonce(policy);
//! let server_nonce = random_nonce(policy);
//! // keys used by the client to secure the messages it sends
//! let client_keys = policy.derive_keys(&server_nonce, &client_nonce);
//! let mut chunk = vec![0u8; 64];
//! let signature = policy.symmetric_sign(&client_keys, &chunk);
//! policy.symmetric_verify(&client_keys, &chunk, &signature).unwrap();
//! policy.symmetric_encrypt(&client_keys, &mut chunk).unwrap();
//! policy.symmetric_decrypt(&client_keys, &mut chunk).unwrap();
//! assert_eq!(chunk, vec![0u8; 64]);
//! ```
//!
//! See `docs/API-crypto.md` for an overview.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod certificate;
mod csr;
mod ecc;
mod ecc_secret;
mod encoding;
mod error;
mod keys;
mod own_certificate;
mod password;
mod pki;
mod policy;
mod random;
mod trust_list;
mod user_token;

pub use certificate::{Certificate, ExtendedKeyUsage, KeyUsage, MAX_CERTIFICATE_SIZE};
pub use csr::{CertificateRequestParams, RequestSubject, create_certificate_request};
pub use ecc::{EccCurve, EphemeralKey, KeyType};
pub use ecc_secret::{
    ECC_ENCRYPTED_SECRET_TYPE_ID, EccSecretOptions, decrypt_ecc_user_secret, encrypt_ecc_user_secret,
    encrypt_ecc_user_secret_with, sign_ephemeral_key, verify_ephemeral_key,
};
pub use error::CryptoError;
pub use keys::PrivateKey;
pub use password::{hash_password, verify_password};
pub use pki::{
    CertificateManager, CertificateUsage, OwnCertificateParams, PkiOptions, VerifyContext,
    create_self_signed_certificate, create_self_signed_certificate_for,
};
pub use policy::{MessageSecurityMode, RsaPadding, SecurityPolicy, SymmetricKeys, p_sha256};
pub use random::{random_bytes, random_nonce, try_random_bytes};
pub use trust_list::TrustListContent;
pub use user_token::{decrypt_user_secret, encrypt_user_secret};

/// Re-export of `zeroize` (used in return types).
pub use zeroize;
