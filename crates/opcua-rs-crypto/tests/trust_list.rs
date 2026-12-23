//! Replacement of the trust list and of the own certificate, certificate requests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fs;
use std::path::Path;

use aws_lc_rs::signature::UnparsedPublicKey;
use opcua_rs_crypto::*;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType, IsCa, KeyIdMethod,
    KeyUsagePurpose, RevokedCertParams, SanType, SerialNumber,
};
use x509_parser::prelude::{FromDer, ParsedExtension, X509CertificationRequest};

struct Ca {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
    ours: Certificate,
}

fn ours(c: &rcgen::Certificate) -> Certificate {
    Certificate::from_der(c.der()).unwrap()
}

fn ecc_key() -> rcgen::KeyPair {
    rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
}

fn ca(name: &str, parent: Option<&Ca>) -> Ca {
    let key = ecc_key();
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let cert = match parent {
        Some(ca) => p.signed_by(&key, &ca.cert, &ca.key),
        None => p.self_signed(&key),
    }
    .unwrap();
    let ours = ours(&cert);
    Ca { cert, key, ours }
}

fn leaf(name: &str, ca: &Ca, serial: u64) -> Certificate {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, name);
    p.subject_alt_names = vec![SanType::URI(format!("urn:{name}").try_into().unwrap())];
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.serial_number = Some(SerialNumber::from(serial));
    ours(&p.signed_by(&ecc_key(), &ca.cert, &ca.key).unwrap())
}

fn crl(ca: &Ca, revoked: &[u64]) -> Vec<u8> {
    let now = time::OffsetDateTime::now_utc();
    let params = CertificateRevocationListParams {
        this_update: now,
        next_update: now + time::Duration::days(30),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|s| RevokedCertParams {
                serial_number: SerialNumber::from(*s),
                revocation_time: now,
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    };
    params.signed_by(&ca.cert, &ca.key).unwrap().der().to_vec()
}

fn self_signed(name: &str) -> (Certificate, PrivateKey) {
    let p = OwnCertificateParams::new(format!("urn:{name}"), name);
    create_self_signed_certificate_for(&p, KeyType::Ecc(EccCurve::NistP256)).unwrap()
}

fn files(dir: &Path) -> usize {
    fs::read_dir(dir).unwrap().count()
}

#[test]
fn replacing_the_trust_list() {
    let dir = tempfile::tempdir().unwrap();
    let pki = CertificateManager::new(dir.path(), PkiOptions::default()).unwrap();
    let root = ca("root", None);
    let (a, b) = (self_signed("a").0, self_signed("b").0);
    let good = leaf("good", &root, 1);
    let revoked = leaf("revoked", &root, 2);
    pki.trust(&a).unwrap();
    // a file with two certificates, of which one stays
    let trusted = dir.path().join("trusted/certs");
    fs::write(
        trusted.join("bundle.pem"),
        format!("{}{}", a.to_pem(), b.to_pem()),
    )
    .unwrap();
    // `good` is known as rejected
    assert!(pki.verify(&good, &VerifyContext::default()).is_err());
    assert_eq!(pki.latest_rejected(10_000).unwrap(), vec![good.clone()]);
    assert!(pki.latest_rejected(10).unwrap().is_empty());

    let content = TrustListContent {
        trusted_certificates: vec![b.clone(), root.ours.clone()],
        trusted_crls: vec![crl(&root, &[2])],
        ..Default::default()
    };
    pki.check_trust_list(&content).unwrap();
    // evaluated without side effect
    pki.verify_with(&content, &good, &VerifyContext::default())
        .unwrap();
    assert!(!pki.is_trusted(&b) && pki.is_trusted(&a));
    assert!(matches!(
        pki.verify_with(&content, &a, &VerifyContext::default()),
        Err(CryptoError::CertificateUntrusted)
    ));

    pki.replace_trust_list(&content).unwrap();
    assert!(pki.is_trusted(&b) && !pki.is_trusted(&a));
    pki.verify(&good, &VerifyContext::default()).unwrap();
    assert!(matches!(
        pki.verify(&revoked, &VerifyContext::default()),
        Err(CryptoError::CertificateRevoked)
    ));
    assert_eq!(files(&trusted), 2);
    // what is read back, also by a new manager
    let reread = CertificateManager::new(dir.path(), PkiOptions::default())
        .unwrap()
        .trust_list()
        .unwrap();
    assert_eq!(reread.trusted_crls, content.trusted_crls);
    assert_eq!(reread.trusted_certificates.len(), 2);
    pki.replace_trust_list(&TrustListContent::default()).unwrap();
    assert_eq!(pki.trust_list().unwrap(), TrustListContent::default());
    assert_eq!(files(&trusted), 0);
}

#[test]
fn a_failed_replacement_is_undone() {
    let dir = tempfile::tempdir().unwrap();
    let pki = CertificateManager::new(dir.path(), PkiOptions::default()).unwrap();
    let (a, b, c) = (self_signed("a").0, self_signed("b").0, self_signed("c").0);
    let before = TrustListContent {
        trusted_certificates: vec![a],
        ..Default::default()
    };
    pki.replace_trust_list(&before).unwrap();
    // the file of `c` cannot be written: a folder has its name
    let blocked = dir
        .path()
        .join("trusted/certs")
        .join(format!("{}.der", c.thumbprint_hex()));
    fs::create_dir(&blocked).unwrap();
    let after = TrustListContent {
        trusted_certificates: vec![b, c],
        ..Default::default()
    };
    assert!(pki.replace_trust_list(&after).is_err());
    fs::remove_dir(&blocked).unwrap();
    assert_eq!(pki.trust_list().unwrap(), before);
    assert_eq!(pki.trusted_certificates(), before.trusted_certificates);
}

#[test]
fn checks_of_a_trust_list() {
    let dir = tempfile::tempdir().unwrap();
    let pki = CertificateManager::new(dir.path(), PkiOptions::default()).unwrap();
    let root = ca("root", None);
    let sub = ca("sub", Some(&root));
    let device = leaf("device", &sub, 1);
    // the issuers must be there
    let mut content = TrustListContent {
        trusted_certificates: vec![device.clone()],
        ..Default::default()
    };
    assert!(matches!(
        pki.check_trust_list(&content),
        Err(CryptoError::CertificateChainIncomplete)
    ));
    content.issuer_certificates = vec![sub.ours.clone(), root.ours.clone()];
    content.issuer_crls = vec![crl(&sub, &[]), crl(&root, &[])];
    pki.check_trust_list(&content).unwrap();
    // an issuer must be a CA, a CRL must be one
    let mut bad = content.clone();
    bad.issuer_certificates.push(device.clone());
    assert!(matches!(
        pki.check_trust_list(&bad),
        Err(CryptoError::CertificateIssuerUseNotAllowed(_))
    ));
    let mut bad = content.clone();
    bad.trusted_crls.push(b"not a CRL".to_vec());
    assert!(pki.check_trust_list(&bad).is_err());

    // removal
    let thumbprint = |c: &Certificate| c.thumbprint();
    assert!(matches!(
        pki.trust_list_without(&content, &thumbprint(&sub.ours), false),
        Err(CryptoError::CertificateChainIncomplete)
    ));
    assert!(matches!(
        pki.trust_list_without(&content, &thumbprint(&device), false),
        Err(CryptoError::InvalidArgument(_))
    ));
    let content = pki
        .trust_list_without(&content, &thumbprint(&device), true)
        .unwrap();
    assert!(content.trusted_certificates.is_empty());
    assert_eq!(content.issuer_crls.len(), 2);
    // the CRL of the removed CA goes with it
    let content = pki
        .trust_list_without(&content, &thumbprint(&sub.ours), false)
        .unwrap();
    assert_eq!(content.issuer_crls.len(), 1);
}

#[test]
fn own_certificate_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let pki = CertificateManager::new(dir.path(), PkiOptions::default()).unwrap();
    let p256 = KeyType::Ecc(EccCurve::NistP256);
    let params = OwnCertificateParams::new("urn:own", "own");
    let (_, old_key) = pki.ensure_own_certificate_for(&params, p256).unwrap();
    let (cert, key) = self_signed("own");
    assert!(pki.install_own_certificate(&cert, &old_key).is_err());
    pki.install_own_certificate(&cert, &key).unwrap();
    assert_eq!(pki.ensure_own_certificate_for(&params, p256).unwrap().0, cert);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(pki.own_private_key_path_for(p256)), 0o600);
        pki.store_pending_key(&key).unwrap();
        let pending = pki
            .own_private_key_path_for(p256)
            .with_file_name("pending_private_key.pem");
        assert_eq!(mode(pending), 0o600);
    }

    // interrupted between the two renames: finished at the next start
    let (cert2, key2) = self_signed("own");
    let (cert_path, key_path) = (
        pki.own_certificate_path_for(p256),
        pki.own_private_key_path_for(p256),
    );
    fs::write(cert_path.with_file_name("certificate.der.new"), cert2.as_der()).unwrap();
    fs::write(&key_path, key2.to_pem().as_bytes()).unwrap();
    assert_eq!(pki.ensure_own_certificate_for(&params, p256).unwrap().0, cert2);
    // interrupted before: forgotten
    let (cert3, key3) = self_signed("own");
    fs::write(cert_path.with_file_name("certificate.der.new"), cert3.as_der()).unwrap();
    fs::write(
        key_path.with_file_name("private_key.pem.new"),
        key3.to_pem().as_bytes(),
    )
    .unwrap();
    assert_eq!(pki.ensure_own_certificate_for(&params, p256).unwrap().0, cert2);
    assert!(!cert_path.with_file_name("certificate.der.new").exists());
    assert!(!key_path.with_file_name("private_key.pem.new").exists());

    // pending keys
    pki.store_pending_key(&key3).unwrap();
    assert!(
        pki.pending_key(p256)
            .unwrap()
            .unwrap()
            .matches_certificate(&cert3)
    );
    assert!(pki.pending_key(KeyType::Rsa).unwrap().is_none());
    pki.clear_pending_key(p256).unwrap();
    pki.clear_pending_key(p256).unwrap();
    assert!(pki.pending_key(p256).unwrap().is_none());
}

#[test]
fn certificate_requests() {
    for (key_type, algorithm) in [
        (
            KeyType::Rsa,
            &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256
                as &dyn aws_lc_rs::signature::VerificationAlgorithm,
        ),
        (
            KeyType::Ecc(EccCurve::NistP256),
            &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
        ),
        (
            KeyType::Ecc(EccCurve::NistP384),
            &aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1,
        ),
    ] {
        let params = OwnCertificateParams::new("urn:own", "own name");
        let (cert, key) = create_self_signed_certificate_for(&params, key_type).unwrap();
        for subject in [RequestSubject::Of(&cert), RequestSubject::Name("CN=own name")] {
            let der = create_certificate_request(
                &CertificateRequestParams {
                    subject,
                    application_uri: "urn:own",
                    dns_names: &["host".to_owned()],
                    ip_addresses: &["127.0.0.1".parse().unwrap()],
                },
                &key,
            )
            .unwrap();
            let (rest, csr) = X509CertificationRequest::from_der(&der).unwrap();
            assert!(rest.is_empty());
            let info = &csr.certification_request_info;
            assert_eq!(info.subject.to_string(), "CN=own name");
            assert_eq!(info.subject_pki.raw, cert.public_key_der());
            UnparsedPublicKey::new(algorithm, info.subject_pki.raw)
                .verify(info.raw, &csr.signature_value.data)
                .unwrap();
            let san = csr.requested_extensions().unwrap().find_map(|e| match e {
                ParsedExtension::SubjectAlternativeName(n) => Some(n.general_names.len()),
                _ => None,
            });
            assert_eq!(san, Some(3));
        }
    }
}
