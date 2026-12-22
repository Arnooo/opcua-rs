//! Security policy tests: known-answer vectors, round trips, tamper detection, sizes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::OnceLock;

use opcua_rs_crypto::{
    Certificate, CryptoError, MessageSecurityMode, OwnCertificateParams, PrivateKey, RsaPadding,
    SecurityPolicy, SymmetricKeys, create_self_signed_certificate, p_sha256, random_bytes, random_nonce,
};

const POLICIES: [SecurityPolicy; 3] = [
    SecurityPolicy::Basic256Sha256,
    SecurityPolicy::Aes128Sha256RsaOaep,
    SecurityPolicy::Aes256Sha256RsaPss,
];

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cert_and_key(bits: usize) -> &'static (Certificate, PrivateKey) {
    static K2048: OnceLock<(Certificate, PrivateKey)> = OnceLock::new();
    static K3072: OnceLock<(Certificate, PrivateKey)> = OnceLock::new();
    static K4096: OnceLock<(Certificate, PrivateKey)> = OnceLock::new();
    let cell = match bits {
        2048 => &K2048,
        3072 => &K3072,
        4096 => &K4096,
        _ => unreachable!(),
    };
    cell.get_or_init(|| {
        let mut p = OwnCertificateParams::new("urn:test:policy", "PolicyTest");
        p.key_bits = bits;
        create_self_signed_certificate(&p).unwrap()
    })
}

#[test]
fn uris_round_trip() {
    for p in SecurityPolicy::ALL {
        assert_eq!(SecurityPolicy::from_uri(p.uri()), Some(p));
    }
    assert_eq!(
        SecurityPolicy::Aes128Sha256RsaOaep.uri(),
        "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep"
    );
    assert_eq!(
        SecurityPolicy::from_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic128Rsa15"),
        None
    );
    assert_eq!(SecurityPolicy::from_uri(""), None);
    assert_eq!(
        SecurityPolicy::Aes256Sha256RsaPss.asymmetric_signature_algorithm_uri(),
        "http://opcfoundation.org/UA/security/rsa-pss-sha2-256"
    );
    assert_eq!(
        SecurityPolicy::Aes256Sha256RsaPss.asymmetric_encryption_algorithm_uri(),
        "http://opcfoundation.org/UA/security/rsa-oaep-sha2-256"
    );
    assert_eq!(
        SecurityPolicy::Basic256Sha256.asymmetric_signature_algorithm_uri(),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    );
    assert_eq!(
        SecurityPolicy::Aes128Sha256RsaOaep.asymmetric_encryption_algorithm_uri(),
        "http://www.w3.org/2001/04/xmlenc#rsa-oaep"
    );
    assert_eq!(
        MessageSecurityMode::from_u32(3),
        Some(MessageSecurityMode::SignAndEncrypt)
    );
    assert_eq!(MessageSecurityMode::from_u32(0), None);
}

#[test]
fn sizes() {
    let none = SecurityPolicy::None;
    assert!(none.is_none());
    assert_eq!(none.nonce_length(), 0);
    assert_eq!(none.symmetric_signature_size(), 0);
    assert_eq!(none.symmetric_block_size(), 1);
    assert!(random_nonce(none).is_empty());
    for p in POLICIES {
        assert_eq!(p.nonce_length(), 32);
        assert_eq!(random_nonce(p).len(), 32);
        assert_eq!(p.symmetric_signature_size(), 32);
        assert_eq!(p.symmetric_block_size(), 16);
        assert_eq!(p.min_max_key_bits(), (2048, 4096));
        assert_eq!(p.asymmetric_cipher_block_size(2048), 256);
        assert_eq!(p.asymmetric_signature_size(4096), 512);
    }
    // OAEP-SHA1: n - 42, OAEP-SHA256: n - 66, PKCS#1 v1.5: n - 11
    assert_eq!(
        SecurityPolicy::Basic256Sha256.asymmetric_plain_block_size(2048),
        214
    );
    assert_eq!(
        SecurityPolicy::Aes128Sha256RsaOaep.asymmetric_plain_block_size(4096),
        470
    );
    assert_eq!(
        SecurityPolicy::Aes256Sha256RsaPss.asymmetric_plain_block_size(2048),
        190
    );
    assert_eq!(
        SecurityPolicy::Aes256Sha256RsaPss.asymmetric_plain_block_size(4096),
        446
    );
    assert_eq!(RsaPadding::Pkcs1v15.plain_block_size(2048), 245);
    assert_eq!(
        SecurityPolicy::Basic256Sha256.symmetric_encryption_key_length(),
        32
    );
    assert_eq!(
        SecurityPolicy::Aes128Sha256RsaOaep.symmetric_encryption_key_length(),
        16
    );
    assert_eq!(
        SecurityPolicy::Aes256Sha256RsaPss.symmetric_encryption_key_length(),
        32
    );
    assert_eq!(random_bytes(17).len(), 17);
    assert_ne!(random_bytes(32), random_bytes(32));
}

/// TLS 1.2 PRF test vector (P_SHA256, secret / "test label" + seed, 100 bytes), published on
/// the IETF TLS mailing list (<https://mailarchive.ietf.org/arch/msg/tls/fzVCzk-z3FShgGJ6DOXqM1ydxms/>);
/// cross-checked with node-opcua-crypto `makePseudoRandomBuffer(.., "SHA256")`.
#[test]
fn p_sha256_known_answer() {
    let secret = unhex("9bbe436ba940f017b17652849a71db35");
    let mut seed = b"test label".to_vec();
    seed.extend(unhex("a0ba9f936cda311827a6f796ffd5198c"));
    let expected = unhex(
        "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14
         baf9af0fa022f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a7
         2e5a5110fff70187347b66",
    );
    assert_eq!(&*p_sha256(&secret, &seed, 100), &expected);
}

/// Derived keys, HMAC and AES-CBC output for fixed nonces, generated with node-opcua-crypto
/// 6.x `computeDerivedKeys` + node:crypto (`createHmac`, `createCipheriv` without padding).
/// secret = 00..1f, seed = 80..9f, data = 00..3f.
#[test]
fn derive_keys_sign_encrypt_known_answer_node_opcua() {
    let secret: Vec<u8> = (0..32).collect();
    let seed: Vec<u8> = (0x80..0xa0).collect();
    let data: Vec<u8> = (0..64).collect();
    let sig_key = unhex("a32cfbeae0a5afe142dadbecb94195a2685c99541cf5b71e9efd592a4b3648ff");
    let hmac = unhex("abb6f5e12067be6b9aef2b0e6145b7027113724608713267f4420819b999f8c1");
    let cases = [
        (
            SecurityPolicy::Basic256Sha256,
            "e7689712d1babf38c6352b86e5c0881a52af7b418d551caa289df8cf84278e70",
            "8081af129e631f1a8c56f073c2d50ce8",
            "3dfd3bad6295914d23d6e6d13122ffd0f45a70254ab5b510c45bf774d92b567282f336166b16ea4cd7ee32cd17ef313ea4c144b59742d374cfb4d18d96571dd6",
        ),
        (
            SecurityPolicy::Aes128Sha256RsaOaep,
            "e7689712d1babf38c6352b86e5c0881a",
            "52af7b418d551caa289df8cf84278e70",
            "8edc350330f5c72acf76ac8cff7c38d62569d4da78ea89ebb2a2d76414c95c18ea2c7b9737ad729c74901ff02bd5fcea67fa18914577395ce41f442619907478",
        ),
        (
            SecurityPolicy::Aes256Sha256RsaPss,
            "e7689712d1babf38c6352b86e5c0881a52af7b418d551caa289df8cf84278e70",
            "8081af129e631f1a8c56f073c2d50ce8",
            "3dfd3bad6295914d23d6e6d13122ffd0f45a70254ab5b510c45bf774d92b567282f336166b16ea4cd7ee32cd17ef313ea4c144b59742d374cfb4d18d96571dd6",
        ),
    ];
    for (policy, enc, iv, cipher) in cases {
        let keys = policy.derive_keys(&secret, &seed);
        assert_eq!(keys.signing_key(), &sig_key[..], "{policy}");
        assert_eq!(keys.encrypting_key(), &unhex(enc)[..], "{policy}");
        assert_eq!(keys.iv(), &unhex(iv)[..], "{policy}");
        assert_eq!(policy.symmetric_sign(&keys, &data), hmac, "{policy}");
        let mut buf = data.clone();
        policy.symmetric_encrypt(&keys, &mut buf).unwrap();
        assert_eq!(buf, unhex(cipher), "{policy}");
        policy.symmetric_decrypt(&keys, &mut buf).unwrap();
        assert_eq!(buf, data);
    }
}

/// NIST SP 800-38A F.2.1 (CBC-AES128) and F.2.5 (CBC-AES256).
#[test]
fn aes_cbc_nist_vectors() {
    let iv = unhex("000102030405060708090a0b0c0d0e0f");
    let plain = unhex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51
         30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    );
    let cases = [
        (
            SecurityPolicy::Aes128Sha256RsaOaep,
            "2b7e151628aed2a6abf7158809cf4f3c",
            "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2
             73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7",
        ),
        (
            SecurityPolicy::Aes256Sha256RsaPss,
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d
             39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b",
        ),
    ];
    for (policy, key, cipher) in cases {
        let keys = SymmetricKeys::new(policy, &[7u8; 32], &unhex(key), &iv).unwrap();
        let mut buf = plain.clone();
        policy.symmetric_encrypt(&keys, &mut buf).unwrap();
        assert_eq!(buf, unhex(cipher));
        policy.symmetric_decrypt(&keys, &mut buf).unwrap();
        assert_eq!(buf, plain);
    }
}

#[test]
fn symmetric_errors_and_tamper_detection() {
    for p in POLICIES {
        let keys = p.derive_keys(&random_nonce(p), &random_nonce(p));
        let data = b"hello opc ua chunk".to_vec();
        let mut sig = p.symmetric_sign(&keys, &data);
        assert_eq!(sig.len(), 32);
        p.symmetric_verify(&keys, &data, &sig).unwrap();
        let mut tampered = data.clone();
        tampered[3] ^= 0x01;
        assert!(p.symmetric_verify(&keys, &tampered, &sig).is_err());
        assert!(p.symmetric_verify(&keys, &data, &sig[..31]).is_err());
        assert!(p.symmetric_verify(&keys, &data, &[]).is_err());
        sig[0] ^= 0x80;
        let err = p.symmetric_verify(&keys, &data, &sig).unwrap_err();
        assert_eq!(err.status_code_name(), "BadSecurityChecksFailed");
        // block size
        let mut odd = vec![0u8; 17];
        assert!(p.symmetric_encrypt(&keys, &mut odd).is_err());
        assert!(p.symmetric_decrypt(&keys, &mut odd).is_err());
        let mut empty: [u8; 0] = [];
        p.symmetric_encrypt(&keys, &mut empty).unwrap();
        // keys from another policy are refused
        let other = if p == SecurityPolicy::Aes128Sha256RsaOaep {
            SecurityPolicy::Basic256Sha256
        } else {
            SecurityPolicy::Aes128Sha256RsaOaep
        };
        let mut block = [0u8; 16];
        assert!(other.symmetric_encrypt(&keys, &mut block).is_err());
        assert!(other.symmetric_verify(&keys, &data, &sig).is_err());
        // debug output never shows key bytes
        let dbg = format!("{keys:?}");
        assert!(dbg.contains("redacted"));
        // clone keeps the same keys
        let cloned = keys.clone();
        assert_eq!(cloned.signing_key(), keys.signing_key());
    }
    let none = SecurityPolicy::None;
    let keys = none.derive_keys(&[], &[]);
    assert!(none.symmetric_sign(&keys, b"x").is_empty());
    none.symmetric_verify(&keys, b"x", &[]).unwrap();
    assert!(none.symmetric_verify(&keys, b"x", &[1]).is_err());
    let mut block = [0u8; 16];
    assert!(none.symmetric_encrypt(&keys, &mut block).is_err());
    assert!(SymmetricKeys::new(SecurityPolicy::Basic256Sha256, &[0; 32], &[0; 16], &[0; 16]).is_err());
    assert!(SymmetricKeys::new(SecurityPolicy::Aes128Sha256RsaOaep, &[0; 32], &[0; 16], &[0; 15]).is_err());
}

#[test]
fn asymmetric_round_trips_2048_4096() {
    for bits in [2048, 4096] {
        let (cert, key) = cert_and_key(bits);
        assert_eq!(cert.key_bits(), bits);
        assert_eq!(key.key_bits(), bits);
        for p in POLICIES {
            // signature
            let data = random_bytes(1000);
            let sig = p.asymmetric_sign(key, &data).unwrap();
            assert_eq!(sig.len(), p.asymmetric_signature_size(bits));
            p.asymmetric_verify(cert, &data, &sig).unwrap();
            let mut bad = data.clone();
            bad[999] ^= 1;
            assert!(p.asymmetric_verify(cert, &bad, &sig).is_err());
            let mut bad_sig = sig.clone();
            bad_sig[10] ^= 1;
            assert!(p.asymmetric_verify(cert, &data, &bad_sig).is_err());
            // encryption: sizes spanning several blocks
            let plain_block = p.asymmetric_plain_block_size(bits);
            for len in [
                0,
                1,
                plain_block - 1,
                plain_block,
                plain_block + 1,
                3 * plain_block + 7,
            ] {
                let msg = random_bytes(len);
                let enc = p.asymmetric_encrypt(cert, &msg).unwrap();
                assert_eq!(
                    enc.len(),
                    len.div_ceil(plain_block) * p.asymmetric_cipher_block_size(bits)
                );
                let dec = p.asymmetric_decrypt(key, &enc).unwrap();
                assert_eq!(dec, msg, "{p} {bits} {len}");
                if !enc.is_empty() {
                    let mut tampered = enc.clone();
                    tampered[5] ^= 0x40;
                    let err = p.asymmetric_decrypt(key, &tampered).unwrap_err();
                    assert_eq!(err.status_code_name(), "BadSecurityChecksFailed");
                    assert!(p.asymmetric_decrypt(key, &enc[..enc.len() - 1]).is_err());
                }
            }
        }
    }
}

#[test]
fn pss_and_pkcs1_signatures_are_not_interchangeable() {
    let (cert, key) = cert_and_key(2048);
    let data = b"data";
    let pss = SecurityPolicy::Aes256Sha256RsaPss
        .asymmetric_sign(key, data)
        .unwrap();
    let pkcs1 = SecurityPolicy::Basic256Sha256.asymmetric_sign(key, data).unwrap();
    assert!(
        SecurityPolicy::Basic256Sha256
            .asymmetric_verify(cert, data, &pss)
            .is_err()
    );
    assert!(
        SecurityPolicy::Aes256Sha256RsaPss
            .asymmetric_verify(cert, data, &pkcs1)
            .is_err()
    );
    // PKCS#1 v1.5 signatures are deterministic, PSS signatures are randomized
    assert_eq!(
        pkcs1,
        SecurityPolicy::Basic256Sha256.asymmetric_sign(key, data).unwrap()
    );
    assert_ne!(
        pss,
        SecurityPolicy::Aes256Sha256RsaPss
            .asymmetric_sign(key, data)
            .unwrap()
    );
    // OAEP-SHA1 cipher text is not decryptable as OAEP-SHA256
    let enc = SecurityPolicy::Basic256Sha256
        .asymmetric_encrypt(cert, data)
        .unwrap();
    assert!(
        SecurityPolicy::Aes256Sha256RsaPss
            .asymmetric_decrypt(key, &enc)
            .is_err()
    );
}

#[test]
fn wrong_key_sizes_rejected() {
    // 1024-bit key and certificate from the node-opcua-crypto test fixtures
    let key_1024 = include_bytes!("fixtures/node-opcua-crypto/client_key_1024.pem");
    let err = PrivateKey::from_pem(key_1024).unwrap_err();
    assert_eq!(err.status_code_name(), "BadSecurityChecksFailed");
    let cert_1024 =
        Certificate::from_pem(include_bytes!("fixtures/node-opcua-crypto/client_cert_1024.pem")).unwrap();
    assert_eq!(cert_1024.key_bits(), 1024);
    for p in POLICIES {
        let err = p.asymmetric_encrypt(&cert_1024, b"x").unwrap_err();
        assert!(
            matches!(err, CryptoError::KeySizeNotAllowed { bits: 1024, .. }),
            "{err:?}"
        );
        assert_eq!(err.status_code_name(), "BadCertificatePolicyCheckFailed");
        assert!(p.asymmetric_verify(&cert_1024, b"x", &[0u8; 128]).is_err());
    }
    assert!(PrivateKey::generate(1024).is_err());
    assert!(PrivateKey::generate(2047).is_err());
    let mut params = OwnCertificateParams::new("urn:x", "x");
    params.key_bits = 1024;
    assert!(create_self_signed_certificate(&params).is_err());
    // policy None refuses asymmetric operations
    let (cert, key) = cert_and_key(2048);
    let none = SecurityPolicy::None;
    assert_eq!(
        none.asymmetric_sign(key, b"x").unwrap_err().status_code_name(),
        "BadSecurityPolicyRejected"
    );
    assert!(none.asymmetric_encrypt(cert, b"x").is_err());
    assert!(none.asymmetric_verify(cert, b"x", b"y").is_err());
    assert_eq!(none.asymmetric_plain_block_size(2048), 0);
}

#[test]
fn key_encodings_round_trip() {
    let (cert, key) = cert_and_key(2048);
    let pkcs8 = key.to_pkcs8_der();
    let pkcs1 = key.to_pkcs1_der().unwrap();
    assert_ne!(&pkcs8[..], &pkcs1[..]);
    for k in [
        PrivateKey::from_der(&pkcs8).unwrap(),
        PrivateKey::from_der(&pkcs1).unwrap(),
        PrivateKey::from_pkcs1_der(&pkcs1).unwrap(),
        PrivateKey::from_pem(key.to_pem().as_bytes()).unwrap(),
        PrivateKey::from_pem(key.to_pkcs1_pem().unwrap().as_bytes()).unwrap(),
    ] {
        assert!(k.matches_certificate(cert));
        assert_eq!(&k.to_pkcs8_der()[..], &pkcs8[..]);
    }
    assert!(key.to_pem().starts_with("-----BEGIN PRIVATE KEY-----\n"));
    assert!(
        key.to_pkcs1_pem()
            .unwrap()
            .starts_with("-----BEGIN RSA PRIVATE KEY-----\n")
    );
    let dbg = format!("{key:?}");
    assert_eq!(dbg, "PrivateKey { algorithm: \"RSA\", bits: 2048, .. }");
    assert!(PrivateKey::from_der(b"garbage").is_err());
    assert!(
        PrivateKey::from_pem(
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
        )
        .is_err()
    );
    assert!(PrivateKey::from_pem(cert.to_pem().as_bytes()).is_err());
    let (other_cert, _) = cert_and_key(4096);
    assert!(!key.matches_certificate(other_cert));
}

#[test]
fn node_opcua_fixture_key_and_certificate() {
    let key = PrivateKey::from_pem(include_bytes!("fixtures/node-opcua-crypto/server_key_2048.pem")).unwrap();
    let chain =
        Certificate::chain_from_pem(include_bytes!("fixtures/node-opcua-crypto/server_cert_2048.pem"))
            .unwrap();
    assert_eq!(chain.len(), 2);
    let cert = &chain[0];
    assert!(key.matches_certificate(cert));
    assert_eq!(cert.key_bits(), 2048);
    for p in POLICIES {
        let sig = p.asymmetric_sign(&key, b"payload").unwrap();
        p.asymmetric_verify(cert, b"payload", &sig).unwrap();
        let enc = p.asymmetric_encrypt(cert, b"payload").unwrap();
        assert_eq!(p.asymmetric_decrypt(&key, &enc).unwrap(), b"payload");
    }
    // DER chain parsing
    let mut der = chain[0].to_der();
    der.extend(chain[1].to_der());
    let parsed = Certificate::chain_from_der(&der).unwrap();
    assert_eq!(parsed, chain);
    assert!(Certificate::chain_from_der(&der[..der.len() - 1]).is_err());
    assert_eq!(
        Certificate::from_der(&chain[0].to_der()).unwrap().thumbprint(),
        cert.thumbprint()
    );
    let mut trailing = cert.to_der();
    trailing.push(0);
    assert!(Certificate::from_der(&trailing).is_err());
}
