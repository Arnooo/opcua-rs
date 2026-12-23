//! ECC security policies: known answers from node-opcua, ECDSA, ECDH + HKDF key derivation,
//! EccEncryptedSecret, ECC certificates in the PKI.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use opcua_rs_crypto::{
    Certificate, CertificateManager, CertificateUsage, EccCurve, EccSecretOptions, EphemeralKey, KeyType,
    MessageSecurityMode, OwnCertificateParams, PkiOptions, PrivateKey, SecurityPolicy, VerifyContext,
    create_self_signed_certificate, create_self_signed_certificate_for, decrypt_ecc_user_secret,
    encrypt_ecc_user_secret, encrypt_ecc_user_secret_with, sign_ephemeral_key, verify_ephemeral_key,
};
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyUsagePurpose, SanType};

const ECC: [(SecurityPolicy, EccCurve); 2] = [
    (SecurityPolicy::EccNistP256, EccCurve::NistP256),
    (SecurityPolicy::EccNistP384, EccCurve::NistP384),
];
const DAY: Duration = Duration::from_secs(86_400);

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `name = hex` lines computed by node-opcua (`fixtures/ecc/node_opcua_kat.mjs`).
fn kat() -> &'static HashMap<String, Vec<u8>> {
    static KAT: OnceLock<HashMap<String, Vec<u8>>> = OnceLock::new();
    KAT.get_or_init(|| {
        include_str!("fixtures/ecc/node_opcua_kat.txt")
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| {
                let (k, v) = l.split_once(" = ").unwrap_or((l.trim_end_matches(" ="), ""));
                (k.trim().to_owned(), unhex(v.trim()))
            })
            .collect()
    })
}

fn k(name: &str) -> &'static [u8] {
    kat().get(name).unwrap_or_else(|| panic!("missing {name}"))
}

fn fixture_identity() -> (Certificate, PrivateKey) {
    let cert = Certificate::from_der(include_bytes!("fixtures/ecc/client_p256_cert.der")).unwrap();
    let key = PrivateKey::from_pem(include_bytes!("fixtures/ecc/client_p256_key.pem")).unwrap();
    (cert, key)
}

fn ecc_identity(curve: EccCurve) -> &'static (Certificate, PrivateKey) {
    static P256: OnceLock<(Certificate, PrivateKey)> = OnceLock::new();
    static P384: OnceLock<(Certificate, PrivateKey)> = OnceLock::new();
    let cell = match curve {
        EccCurve::NistP256 => &P256,
        EccCurve::NistP384 => &P384,
    };
    cell.get_or_init(|| {
        let mut p = OwnCertificateParams::new("urn:test:ecc", "ecc test");
        p.dns_names = vec!["localhost".into()];
        create_self_signed_certificate_for(&p, KeyType::Ecc(curve)).unwrap()
    })
}

#[test]
fn policy_parameters() {
    let p = SecurityPolicy::EccNistP256;
    assert_eq!(p.uri(), "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256");
    assert_eq!(SecurityPolicy::from_uri(p.uri()), Some(p));
    assert_eq!(p.name(), "ECC_nistP256");
    assert_eq!(
        (
            p.nonce_length(),
            p.symmetric_signature_size(),
            p.symmetric_signing_key_length(),
            p.symmetric_encryption_key_length()
        ),
        (64, 32, 32, 16)
    );
    assert_eq!(p.asymmetric_signature_size(256), 64);
    assert_eq!(
        p.asymmetric_signature_algorithm_uri(),
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
    );
    assert!(p.asymmetric_encryption_algorithm_uri().is_empty());
    assert!(!p.has_asymmetric_encryption() && p.uses_key_agreement() && !p.legacy_sequence_numbers());
    assert_eq!(p.key_type(), Some(KeyType::Ecc(EccCurve::NistP256)));
    let p = SecurityPolicy::EccNistP384;
    assert_eq!(p.uri(), "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP384");
    assert_eq!(
        (
            p.nonce_length(),
            p.symmetric_signature_size(),
            p.symmetric_signing_key_length(),
            p.symmetric_encryption_key_length()
        ),
        (96, 48, 48, 32)
    );
    assert_eq!(p.asymmetric_signature_size(384), 96);
    for rsa in [
        SecurityPolicy::Basic256Sha256,
        SecurityPolicy::Aes128Sha256RsaOaep,
        SecurityPolicy::Aes256Sha256RsaPss,
    ] {
        assert!(rsa.has_asymmetric_encryption() && rsa.legacy_sequence_numbers() && !rsa.is_ecc());
        assert_eq!(rsa.key_type(), Some(KeyType::Rsa));
    }
    assert_eq!(SecurityPolicy::None.key_type(), None);
}

/// ECDH and HKDF channel keys against node-opcua `computeEccDerivedKeys`.
#[test]
fn channel_keys_match_node_opcua() {
    for (policy, curve) in ECC {
        let n = if curve == EccCurve::NistP256 {
            "p256"
        } else {
            "p384"
        };
        let client = EphemeralKey::from_private_scalar(curve, k(&format!("{n}_client_scalar"))).unwrap();
        let server = EphemeralKey::from_private_scalar(curve, k(&format!("{n}_server_scalar"))).unwrap();
        assert_eq!(client.public_key(), k(&format!("{n}_client_nonce")));
        assert_eq!(server.public_key(), k(&format!("{n}_server_nonce")));
        let secret = client.shared_secret(server.public_key()).unwrap();
        assert_eq!(&*secret, k(&format!("{n}_shared_secret")));
        assert_eq!(*server.shared_secret(client.public_key()).unwrap(), *secret);
        for (mode, m) in [
            (MessageSecurityMode::Sign, "sign"),
            (MessageSecurityMode::SignAndEncrypt, "sign_and_encrypt"),
        ] {
            let (ck, sk) = policy
                .derive_ecc_keys(mode, &secret, client.public_key(), server.public_key())
                .unwrap();
            for (side, keys) in [("client", &ck), ("server", &sk)] {
                assert_eq!(
                    keys.signing_key(),
                    k(&format!("{n}_{m}_{side}_signing")),
                    "{policy} {m} {side}"
                );
                assert_eq!(keys.encrypting_key(), k(&format!("{n}_{m}_{side}_encrypting")));
                assert_eq!(keys.iv(), k(&format!("{n}_{m}_{side}_iv")));
                assert_eq!(keys.can_encrypt(), mode == MessageSecurityMode::SignAndEncrypt);
            }
        }
    }
    assert!(
        SecurityPolicy::Basic256Sha256
            .derive_ecc_keys(MessageSecurityMode::Sign, &[1; 32], &[], &[])
            .is_err()
    );
    assert!(
        SecurityPolicy::EccNistP256
            .derive_ecc_keys(MessageSecurityMode::None, &[1; 32], &[], &[])
            .is_err()
    );
}

#[test]
fn symmetric_layer_with_ecc_keys() {
    for (policy, curve) in ECC {
        let a = EphemeralKey::generate(curve).unwrap();
        let b = EphemeralKey::generate(curve).unwrap();
        let s = a.shared_secret(b.public_key()).unwrap();
        let (client, _) = policy
            .derive_ecc_keys(
                MessageSecurityMode::SignAndEncrypt,
                &s,
                a.public_key(),
                b.public_key(),
            )
            .unwrap();
        let mut data = vec![7u8; 96];
        let sig = policy.symmetric_sign(&client, &data);
        assert_eq!(sig.len(), policy.symmetric_signature_size());
        policy.symmetric_verify(&client, &data, &sig).unwrap();
        let mut bad = sig.clone();
        bad[0] ^= 1;
        assert!(policy.symmetric_verify(&client, &data, &bad).is_err());
        assert!(policy.symmetric_verify(&client, &data, &sig[..32]).is_err() || sig.len() == 32);
        policy.symmetric_encrypt(&client, &mut data).unwrap();
        assert_ne!(data, vec![7u8; 96]);
        policy.symmetric_decrypt(&client, &mut data).unwrap();
        assert_eq!(data, vec![7u8; 96]);
        // sign-only keys cannot encrypt
        let (sign_only, _) = policy
            .derive_ecc_keys(MessageSecurityMode::Sign, &s, a.public_key(), b.public_key())
            .unwrap();
        assert!(policy.symmetric_encrypt(&sign_only, &mut data).is_err());
        let sig = policy.symmetric_sign(&sign_only, &data);
        policy.symmetric_verify(&sign_only, &data, &sig).unwrap();
        // keys of a policy refuse another one
        assert!(
            SecurityPolicy::Basic256Sha256
                .symmetric_verify(&sign_only, &data, &sig)
                .is_err()
        );
    }
}

#[test]
fn ecdsa_signature_from_node_opcua_verifies() {
    let (cert, key) = fixture_identity();
    assert_eq!(cert.ecc_curve(), Some(EccCurve::NistP256));
    assert_eq!(cert.key_type(), Some(KeyType::Ecc(EccCurve::NistP256)));
    assert_eq!(cert.key_bits(), 256);
    assert!(!cert.is_rsa());
    assert!(cert.is_self_signed());
    assert!(key.matches_certificate(&cert));
    let p = SecurityPolicy::EccNistP256;
    p.asymmetric_verify(&cert, k("ecdsa_message"), k("ecdsa_p256_signature"))
        .unwrap();
    let mut bad = k("ecdsa_p256_signature").to_vec();
    bad[10] ^= 1;
    assert!(p.asymmetric_verify(&cert, k("ecdsa_message"), &bad).is_err());
    // a DER (ASN.1) signature is not the OPC UA form
    assert!(
        p.asymmetric_verify(&cert, k("ecdsa_message"), &[0x30, 0x44, 0x02])
            .is_err()
    );
    // wrong curve / wrong family
    assert!(
        SecurityPolicy::EccNistP384
            .asymmetric_verify(&cert, k("ecdsa_message"), k("ecdsa_p256_signature"))
            .is_err()
    );
    assert!(
        SecurityPolicy::Basic256Sha256
            .asymmetric_verify(&cert, k("ecdsa_message"), k("ecdsa_p256_signature"))
            .is_err()
    );
}

#[test]
fn ecdsa_sign_verify_and_key_checks() {
    for (policy, curve) in ECC {
        let (cert, key) = ecc_identity(curve);
        assert!(key.matches_certificate(cert));
        assert_eq!(key.ecc_curve(), Some(curve));
        assert_eq!(key.key_bits(), curve.bits());
        policy.check_certificate(cert).unwrap();
        policy.check_private_key(key).unwrap();
        let sig = policy.asymmetric_sign(key, b"data").unwrap();
        assert_eq!(sig.len(), policy.asymmetric_signature_size(key.key_bits()));
        policy.asymmetric_verify(cert, b"data", &sig).unwrap();
        assert!(policy.asymmetric_verify(cert, b"datA", &sig).is_err());
        // no asymmetric encryption with ECC
        assert!(policy.asymmetric_encrypt(cert, b"x").is_err());
        assert!(policy.asymmetric_decrypt(key, &[0; 64]).is_err());
        // key / certificate of the other curve or of RSA
        let other = if curve == EccCurve::NistP256 {
            EccCurve::NistP384
        } else {
            EccCurve::NistP256
        };
        let (other_cert, other_key) = ecc_identity(other);
        assert!(policy.check_certificate(other_cert).is_err());
        assert!(policy.asymmetric_sign(other_key, b"data").is_err());
        assert!(!other_key.matches_certificate(cert));
        assert!(SecurityPolicy::Basic256Sha256.asymmetric_sign(key, b"x").is_err());
        assert!(SecurityPolicy::Basic256Sha256.check_certificate(cert).is_err());
        // PEM round trip and PKCS#1 refused
        let again = PrivateKey::from_pem(key.to_pem().as_bytes()).unwrap();
        assert!(again.matches_certificate(cert));
        assert!(key.to_pkcs1_der().is_err());
        assert!(format!("{key:?}").contains("ECDSA"));
    }
    let (rsa_cert, rsa_key) =
        create_self_signed_certificate(&OwnCertificateParams::new("urn:r", "r")).unwrap();
    assert!(SecurityPolicy::EccNistP256.check_certificate(&rsa_cert).is_err());
    assert!(
        SecurityPolicy::EccNistP256
            .asymmetric_sign(&rsa_key, b"x")
            .is_err()
    );
    assert_eq!(rsa_key.key_type(), KeyType::Rsa);
}

#[test]
fn sec1_pem_keys_are_accepted() {
    // "EC PRIVATE KEY" (RFC 5915) as written by `openssl ec`
    let (cert, _) = fixture_identity();
    let key = PrivateKey::from_pem(include_bytes!("fixtures/ecc/client_p256_key_sec1.pem")).unwrap();
    assert!(key.matches_certificate(&cert));
    assert_eq!(key.ecc_curve(), Some(EccCurve::NistP256));
}

#[test]
fn ecc_secret_from_node_opcua_decrypts() {
    let (cert, _) = fixture_identity();
    let receiver = EphemeralKey::from_private_scalar(EccCurve::NistP256, k("p256_server_scalar")).unwrap();
    let p = SecurityPolicy::EccNistP256;
    let blob = k("secret_blob");
    let secret = decrypt_ecc_user_secret(p, &receiver, &cert, blob, k("secret_nonce")).unwrap();
    assert_eq!(&*secret, k("secret_password"));
    // wrong nonce, tampered bytes, other receiver key
    assert!(decrypt_ecc_user_secret(p, &receiver, &cert, blob, &[0; 32]).is_err());
    for i in [0, 4, 9, 20, blob.len() / 2, blob.len() - 70, blob.len() - 1] {
        let mut t = blob.to_vec();
        t[i] ^= 0x01;
        assert!(
            decrypt_ecc_user_secret(p, &receiver, &cert, &t, k("secret_nonce")).is_err(),
            "byte {i}"
        );
    }
    let other = EphemeralKey::generate(EccCurve::NistP256).unwrap();
    assert!(decrypt_ecc_user_secret(p, &other, &cert, blob, k("secret_nonce")).is_err());
    assert!(
        decrypt_ecc_user_secret(p, &receiver, &cert, &blob[..blob.len() - 1], k("secret_nonce")).is_err()
    );
}

/// Our encoder gives the same bytes as node-opcua for the same keys and time; only the
/// ECDSA signature (randomized) differs.
#[test]
fn ecc_secret_matches_node_opcua_encoding() {
    let (cert, key) = fixture_identity();
    let sender = EphemeralKey::from_private_scalar(EccCurve::NistP256, k("p256_client_scalar")).unwrap();
    let receiver = EphemeralKey::from_private_scalar(EccCurve::NistP256, k("p256_server_scalar")).unwrap();
    // 2026-12-22T12:00:00Z in 100 ns ticks since 1601
    let ticks = 1_797_940_800i64 * 10_000_000 + 116_444_736_000_000_000;
    let ours = encrypt_ecc_user_secret_with(
        SecurityPolicy::EccNistP256,
        &key,
        None,
        receiver.public_key(),
        k("secret_password"),
        k("secret_nonce"),
        &EccSecretOptions {
            sender_key: Some(&sender),
            signing_time: Some(ticks),
        },
    )
    .unwrap();
    let theirs = k("secret_blob");
    assert_eq!(ours.len(), theirs.len());
    assert_eq!(ours[..ours.len() - 64], theirs[..theirs.len() - 64]);
    let back = decrypt_ecc_user_secret(
        SecurityPolicy::EccNistP256,
        &receiver,
        &cert,
        &ours,
        k("secret_nonce"),
    )
    .unwrap();
    assert_eq!(&*back, k("secret_password"));
}

#[test]
fn ecc_secret_round_trip() {
    for (policy, curve) in ECC {
        let (client_cert, client_key) = ecc_identity(curve);
        let (server_cert, server_key) = create_self_signed_certificate_for(
            &OwnCertificateParams::new("urn:test:server", "server"),
            KeyType::Ecc(curve),
        )
        .unwrap();
        // the server announces a signed ephemeral key
        let eph = EphemeralKey::generate(curve).unwrap();
        let sig = sign_ephemeral_key(policy, &server_key, &eph).unwrap();
        verify_ephemeral_key(policy, &server_cert, eph.public_key(), &sig).unwrap();
        assert!(verify_ephemeral_key(policy, client_cert, eph.public_key(), &sig).is_err());
        let nonce = [9u8; 32];
        for secret in [&b""[..], b"x", b"0123456789abcdef", &[0xa5; 300][..]] {
            for chain in [None, Some(client_cert.as_der())] {
                let blob =
                    encrypt_ecc_user_secret(policy, client_key, chain, eph.public_key(), secret, &nonce)
                        .unwrap();
                let back = decrypt_ecc_user_secret(policy, &eph, client_cert, &blob, &nonce).unwrap();
                assert_eq!(&*back, secret);
                // signed by someone else
                assert!(decrypt_ecc_user_secret(policy, &eph, &server_cert, &blob, &nonce).is_err());
            }
        }
        // a signer certificate in the secret must be the channel certificate
        let blob = encrypt_ecc_user_secret(
            policy,
            client_key,
            Some(server_cert.as_der()),
            eph.public_key(),
            b"pw",
            &nonce,
        )
        .unwrap();
        assert!(decrypt_ecc_user_secret(policy, &eph, client_cert, &blob, &nonce).is_err());
        // RSA policies have no EccEncryptedSecret
        assert!(
            encrypt_ecc_user_secret(
                SecurityPolicy::Basic256Sha256,
                client_key,
                None,
                eph.public_key(),
                b"pw",
                &nonce
            )
            .is_err()
        );
    }
}

fn rcgen_ecc_key(key: &PrivateKey) -> rcgen::KeyPair {
    let alg = match key.ecc_curve().unwrap() {
        EccCurve::NistP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
        EccCurve::NistP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
    };
    let der = key.to_pkcs8_der();
    rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &rustls_pki_types::PrivatePkcs8KeyDer::from(der.as_slice()),
        alg,
    )
    .unwrap()
}

fn dn(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn
}

#[test]
fn pki_verifies_ecdsa_chains() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = CertificateManager::new(
        tmp.path(),
        PkiOptions {
            ignore_missing_crl: true,
            ..Default::default()
        },
    )
    .unwrap();
    // P-384 CA signing a P-256 leaf (ecdsa-with-SHA384 over a P-256 key)
    let ca_key = PrivateKey::generate_ecc(EccCurve::NistP384).unwrap();
    let ca_rkey = rcgen_ecc_key(&ca_key);
    let mut p = CertificateParams::default();
    p.distinguished_name = dn("ECC CA");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.not_before = (SystemTime::now() - DAY).into();
    p.not_after = (SystemTime::now() + 30 * DAY).into();
    let ca = p.self_signed(&ca_rkey).unwrap();
    let ca_ours = Certificate::from_der(ca.der()).unwrap();
    assert!(ca_ours.is_self_signed() && ca_ours.is_ca());

    let leaf_key = PrivateKey::generate_ecc(EccCurve::NistP256).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = dn("ecc leaf");
    p.subject_alt_names = vec![SanType::URI("urn:test:ecc-leaf".to_owned().try_into().unwrap())];
    p.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::ContentCommitment,
        KeyUsagePurpose::KeyAgreement,
    ];
    p.not_before = (SystemTime::now() - DAY).into();
    p.not_after = (SystemTime::now() + 10 * DAY).into();
    let leaf = p.signed_by(&rcgen_ecc_key(&leaf_key), &ca, &ca_rkey).unwrap();
    let leaf = Certificate::from_der(leaf.der()).unwrap();
    leaf.is_signed_by(&ca_ours).unwrap();
    assert!(leaf.key_usage().unwrap().key_agreement);

    let ctx = VerifyContext {
        security_policy: Some(SecurityPolicy::EccNistP256),
        usage: Some(CertificateUsage::Client),
        chain: vec![ca_ours.clone()],
        ..Default::default()
    };
    assert_eq!(
        pki.verify(&leaf, &ctx).unwrap_err().status_code_name(),
        "BadCertificateUntrusted"
    );
    pki.trust(&ca_ours).unwrap();
    pki.verify(&leaf, &ctx).unwrap();
    // the leaf is not a P-384 or an RSA certificate
    for policy in [SecurityPolicy::EccNistP384, SecurityPolicy::Basic256Sha256] {
        let ctx = VerifyContext {
            security_policy: Some(policy),
            chain: vec![ca_ours.clone()],
            ..Default::default()
        };
        assert_eq!(
            pki.verify(&leaf, &ctx).unwrap_err().status_code_name(),
            "BadCertificatePolicyCheckFailed"
        );
    }
    // a forged leaf: same issuer name, other CA key
    let impostor = rcgen_ecc_key(&PrivateKey::generate_ecc(EccCurve::NistP384).unwrap());
    let mut p = CertificateParams::default();
    p.distinguished_name = dn("ECC CA");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let fake_ca = p.self_signed(&impostor).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = dn("forged");
    let forged = p
        .signed_by(&rcgen_ecc_key(&leaf_key), &fake_ca, &impostor)
        .unwrap();
    let forged = Certificate::from_der(forged.der()).unwrap();
    assert!(forged.is_signed_by(&ca_ours).is_err());
    assert_eq!(
        pki.verify(&forged, &ctx).unwrap_err().status_code_name(),
        "BadCertificateInvalid"
    );
}

#[test]
fn own_certificates_per_key_type() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = CertificateManager::new(tmp.path(), PkiOptions::default()).unwrap();
    let mut params = OwnCertificateParams::new("urn:test:app", "app");
    params.dns_names = vec!["localhost".into()];
    let all = pki
        .ensure_own_certificates(
            &params,
            &[
                SecurityPolicy::None,
                SecurityPolicy::Basic256Sha256,
                SecurityPolicy::EccNistP256,
                SecurityPolicy::Aes256Sha256RsaPss,
                SecurityPolicy::EccNistP384,
            ],
        )
        .unwrap();
    let types: Vec<_> = all.iter().map(|(c, _)| c.key_type().unwrap()).collect();
    assert_eq!(
        types,
        vec![
            KeyType::Rsa,
            KeyType::Ecc(EccCurve::NistP256),
            KeyType::Ecc(EccCurve::NistP384)
        ]
    );
    assert!(tmp.path().join("own/certs/certificate.der").is_file());
    assert!(
        tmp.path()
            .join("own/ecc-nistP256/certs/certificate.der")
            .is_file()
    );
    assert!(
        tmp.path()
            .join("own/ecc-nistP256/private/private_key.pem")
            .is_file()
    );
    assert!(
        tmp.path()
            .join("own/ecc-nistP384/certs/certificate.der")
            .is_file()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &str| {
            std::fs::metadata(tmp.path().join(p))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode("own/ecc-nistP256/private"), 0o700);
        assert_eq!(mode("own/ecc-nistP256/private/private_key.pem"), 0o600);
    }
    for (cert, key) in &all {
        assert!(key.matches_certificate(cert));
        assert_eq!(cert.application_uri(), Some("urn:test:app"));
        // a self-signed own ECC certificate verifies once trusted
        if let Some(curve) = cert.ecc_curve() {
            let ku = cert.key_usage().unwrap();
            assert!(ku.digital_signature && ku.key_agreement && ku.key_cert_sign && !ku.key_encipherment);
            let policy = ECC.iter().find(|(_, c)| *c == curve).unwrap().0;
            let ctx = VerifyContext {
                security_policy: Some(policy),
                usage: Some(CertificateUsage::Server),
                host_name: Some("localhost".into()),
                ..Default::default()
            };
            pki.trust(cert).unwrap();
            pki.verify(cert, &ctx).unwrap();
        }
    }
    // loading again gives the same certificates
    let again = pki
        .ensure_own_certificate_for(&params, KeyType::Ecc(EccCurve::NistP256))
        .unwrap();
    assert_eq!(again.0, all[1].0);
    let rsa = pki.ensure_own_certificate(&params).unwrap();
    assert_eq!(rsa.0, all[0].0);
}
