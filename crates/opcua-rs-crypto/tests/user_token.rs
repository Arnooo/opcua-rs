//! User identity token secret encryption and password store tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use opcua_rs_crypto::{
    OwnCertificateParams, SecurityPolicy, create_self_signed_certificate, decrypt_user_secret,
    encrypt_user_secret, hash_password, random_nonce, verify_password,
};

const POLICIES: [SecurityPolicy; 3] = [
    SecurityPolicy::Basic256Sha256,
    SecurityPolicy::Aes128Sha256RsaOaep,
    SecurityPolicy::Aes256Sha256RsaPss,
];

/// Builds a raw plain text block (`len | secret | nonce`) with an arbitrary length prefix and
/// encrypts it like a (possibly malicious) client would.
fn encrypt_raw(
    policy: SecurityPolicy,
    cert: &opcua_rs_crypto::Certificate,
    prefix: u32,
    body: &[u8],
) -> Vec<u8> {
    let mut plain = prefix.to_le_bytes().to_vec();
    plain.extend_from_slice(body);
    policy.asymmetric_encrypt(cert, &plain).unwrap()
}

#[test]
fn user_secret_round_trip_and_rejections() {
    let (cert, key) =
        create_self_signed_certificate(&OwnCertificateParams::new("urn:server", "server")).unwrap();
    for policy in POLICIES {
        let nonce = random_nonce(policy);
        for secret in [&b""[..], b"p", b"correct horse battery staple", &[0xaa; 500]] {
            let enc = encrypt_user_secret(policy, &cert, secret, &nonce).unwrap();
            let dec = decrypt_user_secret(policy, &key, &enc, &nonce).unwrap();
            assert_eq!(&dec[..], secret);
        }
        let enc = encrypt_user_secret(policy, &cert, b"secret", &nonce).unwrap();

        // nonce mismatch
        let other_nonce = random_nonce(policy);
        let err = decrypt_user_secret(policy, &key, &enc, &other_nonce).unwrap_err();
        assert_eq!(err.status_code_name(), "BadNonceInvalid");
        // short nonce refused
        assert!(decrypt_user_secret(policy, &key, &enc, &nonce[..16]).is_err());
        assert!(encrypt_user_secret(policy, &cert, b"secret", &nonce[..16]).is_err());

        // truncated cipher text
        let err = decrypt_user_secret(policy, &key, &enc[..enc.len() - 1], &nonce).unwrap_err();
        assert_eq!(err.status_code_name(), "BadIdentityTokenInvalid");
        // tampered cipher text
        let mut tampered = enc.clone();
        tampered[0] ^= 1;
        assert!(decrypt_user_secret(policy, &key, &tampered, &nonce).is_err());

        let mut body = b"secret".to_vec();
        body.extend_from_slice(&nonce);
        let good_len = u32::try_from(body.len()).unwrap();
        let ok = encrypt_raw(policy, &cert, good_len, &body);
        assert_eq!(
            &decrypt_user_secret(policy, &key, &ok, &nonce).unwrap()[..],
            b"secret"
        );
        for bad_len in [good_len + 1, good_len - 1, u32::MAX, 0, 31] {
            let enc = encrypt_raw(policy, &cert, bad_len, &body);
            let err = decrypt_user_secret(policy, &key, &enc, &nonce).unwrap_err();
            assert_eq!(err.status_code_name(), "BadIdentityTokenInvalid", "len {bad_len}");
        }
        // plain text shorter than the length prefix itself
        let enc = policy.asymmetric_encrypt(&cert, &[1, 2]).unwrap();
        assert!(decrypt_user_secret(policy, &key, &enc, &nonce).is_err());
    }
    // policy None
    assert!(encrypt_user_secret(SecurityPolicy::None, &cert, b"x", &[0; 32]).is_err());
    assert!(decrypt_user_secret(SecurityPolicy::None, &key, b"x", &[0; 32]).is_err());
}

#[test]
fn password_hash_and_verify() {
    let phc = hash_password("s3cret-pässword").unwrap();
    assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{phc}");
    assert!(verify_password("s3cret-pässword", &phc));
    assert!(!verify_password("s3cret-password", &phc));
    assert!(!verify_password("", &phc));
    // salts are random
    assert_ne!(phc, hash_password("s3cret-pässword").unwrap());
    // malformed or unsupported hashes are refused
    assert!(!verify_password("x", ""));
    assert!(!verify_password("x", "plain text"));
    assert!(!verify_password("x", &phc.replace("argon2id", "argon2i")));
    // hostile parameters (4 GiB memory) are refused without hashing
    let hostile = phc.replace("m=19456", "m=4194304");
    assert!(!verify_password("s3cret-pässword", &hostile));
    let empty = hash_password("").unwrap();
    assert!(verify_password("", &empty));
    assert!(hash_password(&"x".repeat(5000)).is_err());
}
