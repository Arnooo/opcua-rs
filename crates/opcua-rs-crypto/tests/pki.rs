//! PKI / certificate manager tests (temporary folders).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime};

use opcua_rs_crypto::{
    Certificate, CertificateManager, CertificateUsage, CryptoError, OwnCertificateParams, PkiOptions,
    PrivateKey, SecurityPolicy, VerifyContext, create_self_signed_certificate,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyUsagePurpose, RevokedCertParams, SanType, SerialNumber,
};

const DAY: Duration = Duration::from_secs(86_400);

fn rcgen_key(key: &PrivateKey) -> rcgen::KeyPair {
    let der = key.to_pkcs8_der();
    rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &rustls_pki_types::PrivatePkcs8KeyDer::from(der.as_slice()),
        &rcgen::PKCS_RSA_SHA256,
    )
    .unwrap()
}

fn dn(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn
}

struct Ca {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
    ours: Certificate,
}

fn make_ca(cn: &str) -> Ca {
    let key = rcgen_key(&PrivateKey::generate(2048).unwrap());
    let mut p = CertificateParams::default();
    p.distinguished_name = dn(cn);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    p.not_before = (SystemTime::now() - DAY).into();
    p.not_after = (SystemTime::now() + 365 * DAY).into();
    let cert = p.self_signed(&key).unwrap();
    let ours = Certificate::from_der(cert.der()).unwrap();
    Ca { cert, key, ours }
}

struct LeafSpec<'a> {
    uri: &'a str,
    serial: u8,
    not_before: SystemTime,
    not_after: SystemTime,
    key_usages: Vec<KeyUsagePurpose>,
    eku: Vec<ExtendedKeyUsagePurpose>,
}

impl Default for LeafSpec<'_> {
    fn default() -> Self {
        Self {
            uri: "urn:test:leaf",
            serial: 0x42,
            not_before: SystemTime::now() - DAY,
            not_after: SystemTime::now() + 30 * DAY,
            key_usages: vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::ContentCommitment,
                KeyUsagePurpose::KeyEncipherment,
                KeyUsagePurpose::DataEncipherment,
            ],
            eku: vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
        }
    }
}

/// Leaf certificate signed by `ca`, or self-signed when `ca` is `None`.
fn make_leaf(ca: Option<&Ca>, spec: &LeafSpec<'_>) -> (Certificate, PrivateKey) {
    let key = PrivateKey::generate(2048).unwrap();
    let rkey = rcgen_key(&key);
    let mut p = CertificateParams::default();
    p.distinguished_name = dn("leaf");
    p.subject_alt_names = vec![
        SanType::URI(spec.uri.to_owned().try_into().unwrap()),
        SanType::DnsName("leaf.example.com".to_owned().try_into().unwrap()),
        SanType::IpAddress("10.0.0.7".parse().unwrap()),
    ];
    p.serial_number = Some(SerialNumber::from_slice(&[0x01, spec.serial]));
    p.not_before = spec.not_before.into();
    p.not_after = spec.not_after.into();
    p.key_usages = spec.key_usages.clone();
    p.extended_key_usages = spec.eku.clone();
    p.key_identifier_method = KeyIdMethod::Sha256;
    let cert = match ca {
        Some(ca) => p.signed_by(&rkey, &ca.cert, &ca.key).unwrap(),
        None => p.self_signed(&rkey).unwrap(),
    };
    (Certificate::from_der(cert.der()).unwrap(), key)
}

fn crl(ca: &Ca, revoked: &[u8]) -> Vec<u8> {
    let params = CertificateRevocationListParams {
        this_update: (SystemTime::now() - DAY).into(),
        next_update: (SystemTime::now() + 30 * DAY).into(),
        crl_number: SerialNumber::from_slice(&[1]),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|&s| RevokedCertParams {
                serial_number: SerialNumber::from_slice(&[0x01, s]),
                revocation_time: (SystemTime::now() - DAY).into(),
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    };
    params.signed_by(&ca.cert, &ca.key).unwrap().der().to_vec()
}

fn pki(dir: &Path) -> CertificateManager {
    CertificateManager::new(dir, PkiOptions::default()).unwrap()
}

fn status(r: Result<(), CryptoError>) -> &'static str {
    match r {
        Ok(()) => "Good",
        Err(e) => e.status_code_name(),
    }
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn manager_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CertificateManager>();
    assert_send_sync::<Certificate>();
    assert_send_sync::<PrivateKey>();
}

#[test]
fn folder_layout_and_own_certificate() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("pki");
    let m = pki(&root);
    for sub in [
        "own/certs",
        "own/private",
        "trusted/certs",
        "trusted/crl",
        "issuers/certs",
        "issuers/crl",
        "rejected",
    ] {
        assert!(root.join(sub).is_dir(), "{sub}");
    }
    let mut params = OwnCertificateParams::new("urn:opcua-rs:test-server", "Test Server");
    params.dns_names = vec!["myhost".into(), "myhost.local".into()];
    params.ip_addresses = vec!["192.168.1.10".parse::<IpAddr>().unwrap()];
    params.organization = Some("opcua-rs".into());
    let (cert, key) = m.ensure_own_certificate(&params).unwrap();
    assert_eq!(cert.application_uri(), Some("urn:opcua-rs:test-server"));
    assert_eq!(
        cert.dns_names(),
        &["myhost".to_string(), "myhost.local".to_string()]
    );
    assert_eq!(cert.ip_addresses(), &["192.168.1.10".parse::<IpAddr>().unwrap()]);
    assert_eq!(cert.subject_common_name(), Some("Test Server"));
    assert!(cert.subject().contains("CN=Test Server"));
    assert!(cert.subject().contains("O=opcua-rs"));
    assert_eq!(cert.subject(), cert.issuer());
    assert!(cert.is_self_signed());
    assert_eq!(cert.key_bits(), 2048);
    assert_eq!(cert.signature_algorithm_oid(), "1.2.840.113549.1.1.11");
    let ku = cert.key_usage().unwrap();
    assert!(ku.digital_signature && ku.non_repudiation && ku.key_encipherment);
    assert!(ku.data_encipherment && ku.key_cert_sign);
    let eku = cert.extended_key_usage().unwrap();
    assert!(eku.server_auth && eku.client_auth);
    let now = SystemTime::now();
    assert!(cert.is_valid_at(now));
    let validity = cert.not_after().duration_since(cert.not_before()).unwrap();
    assert!(validity >= 365 * DAY && validity <= 366 * DAY, "{validity:?}");
    assert!(key.matches_certificate(&cert));
    assert_eq!(cert.thumbprint().len(), 20);
    assert_eq!(cert.thumbprint_hex().len(), 40);

    // files and permissions
    assert!(m.own_certificate_path().is_file());
    assert!(m.own_private_key_path().is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&root.join("own/private")), 0o700);
        assert_eq!(mode(&m.own_private_key_path()), 0o600);
    }
    let pem = std::fs::read_to_string(m.own_private_key_path()).unwrap();
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));

    // second call loads the same certificate
    let (cert2, key2) = m.ensure_own_certificate(&params).unwrap();
    assert_eq!(cert2, cert);
    assert!(key2.matches_certificate(&cert));

    // own certificate is usable for every policy and verifies once trusted
    let ctx = VerifyContext {
        security_policy: Some(SecurityPolicy::Aes256Sha256RsaPss),
        application_uri: Some("urn:opcua-rs:test-server".into()),
        host_name: Some("MyHost.local".into()),
        usage: Some(CertificateUsage::Server),
        ..Default::default()
    };
    assert_eq!(status(m.verify(&cert, &ctx)), "BadCertificateUntrusted");
    m.trust(&cert).unwrap();
    assert_eq!(status(m.verify(&cert, &ctx)), "Good");

    // a missing key next to an existing certificate is an error, nothing is overwritten
    std::fs::remove_file(m.own_private_key_path()).unwrap();
    assert!(m.ensure_own_certificate(&params).is_err());
    assert!(m.own_certificate_path().is_file());
}

#[test]
fn key_sizes_for_own_certificate() {
    let tmp = tempfile::tempdir().unwrap();
    let m = pki(tmp.path());
    let mut params = OwnCertificateParams::new("urn:x", "x");
    params.key_bits = 3072;
    params.validity_days = 10;
    let (cert, key) = m.ensure_own_certificate(&params).unwrap();
    assert_eq!(cert.key_bits(), 3072);
    assert_eq!(key.key_bits(), 3072);
    let validity = cert.not_after().duration_since(cert.not_before()).unwrap();
    assert!(validity <= 11 * DAY);
}

/// Regression (security review): every unknown certificate presented by a peer used to be
/// written to `rejected/`, without bound.
#[test]
fn rejected_folder_is_bounded() {
    let tmp = tempfile::tempdir().unwrap();
    let m = CertificateManager::new(
        tmp.path(),
        PkiOptions {
            max_rejected_certificates: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let ctx = VerifyContext::default();
    for _ in 0..4 {
        let (cert, _) = make_leaf(None, &LeafSpec::default());
        assert_eq!(status(m.verify(&cert, &ctx)), "BadCertificateUntrusted");
    }
    assert_eq!(files_in(&tmp.path().join("rejected")).len(), 2);
}

#[test]
fn unknown_rejected_then_trusted_then_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let m = pki(tmp.path());
    let (cert, _) = make_leaf(None, &LeafSpec::default());
    assert!(cert.is_self_signed());
    let ctx = VerifyContext::default();
    assert_eq!(status(m.verify(&cert, &ctx)), "BadCertificateUntrusted");
    let rejected_name = format!("{}.der", cert.thumbprint_hex());
    assert_eq!(
        files_in(&tmp.path().join("rejected")),
        vec![rejected_name.clone()]
    );
    assert_eq!(m.rejected_certificates().unwrap(), vec![cert.clone()]);
    // verifying again does not duplicate the file
    assert_eq!(status(m.verify(&cert, &ctx)), "BadCertificateUntrusted");
    assert_eq!(files_in(&tmp.path().join("rejected")).len(), 1);

    m.trust(&cert).unwrap();
    assert!(files_in(&tmp.path().join("rejected")).is_empty());
    assert_eq!(
        files_in(&tmp.path().join("trusted/certs")),
        vec![rejected_name.clone()]
    );
    assert!(m.is_trusted(&cert));
    assert_eq!(status(m.verify(&cert, &ctx)), "Good");

    m.reject(&cert).unwrap();
    assert!(files_in(&tmp.path().join("trusted/certs")).is_empty());
    assert_eq!(files_in(&tmp.path().join("rejected")), vec![rejected_name]);
    assert_eq!(status(m.verify(&cert, &ctx)), "BadCertificateUntrusted");

    // state survives a new manager on the same folder
    m.trust(&cert).unwrap();
    let m2 = pki(tmp.path());
    assert_eq!(status(m2.verify(&cert, &ctx)), "Good");
}

#[test]
fn auto_accept_unknown() {
    let tmp = tempfile::tempdir().unwrap();
    let m = CertificateManager::new(
        tmp.path(),
        PkiOptions {
            auto_accept_unknown: true,
            ..Default::default()
        },
    )
    .unwrap();
    let (cert, _) = make_leaf(None, &LeafSpec::default());
    assert_eq!(status(m.verify(&cert, &VerifyContext::default())), "Good");
    assert!(m.is_trusted(&cert));
    assert_eq!(files_in(&tmp.path().join("trusted/certs")).len(), 1);
}

#[test]
fn validity_period() {
    let tmp = tempfile::tempdir().unwrap();
    let m = pki(tmp.path());
    let now = SystemTime::now();
    let (expired, _) = make_leaf(
        None,
        &LeafSpec {
            not_before: now - 10 * DAY,
            not_after: now - DAY,
            ..Default::default()
        },
    );
    let (future, _) = make_leaf(
        None,
        &LeafSpec {
            not_before: now + DAY,
            not_after: now + 10 * DAY,
            ..Default::default()
        },
    );
    m.trust(&expired).unwrap();
    m.trust(&future).unwrap();
    let ctx = VerifyContext::default();
    assert_eq!(status(m.verify(&expired, &ctx)), "BadCertificateTimeInvalid");
    assert_eq!(status(m.verify(&future, &ctx)), "BadCertificateTimeInvalid");
    // with an explicit verification time inside the period it is fine
    let ctx = VerifyContext {
        now: Some(now - 5 * DAY),
        ..Default::default()
    };
    assert_eq!(status(m.verify(&expired, &ctx)), "Good");
}

#[test]
fn uri_host_and_usage_checks() {
    let tmp = tempfile::tempdir().unwrap();
    let m = pki(tmp.path());
    let (cert, _) = make_leaf(None, &LeafSpec::default());
    m.trust(&cert).unwrap();
    let check = |ctx: VerifyContext| status(m.verify(&cert, &ctx));
    assert_eq!(
        check(VerifyContext {
            application_uri: Some("urn:test:leaf".into()),
            ..Default::default()
        }),
        "Good"
    );
    assert_eq!(
        check(VerifyContext {
            application_uri: Some("urn:test:other".into()),
            ..Default::default()
        }),
        "BadCertificateUriInvalid"
    );
    for (host, expected) in [
        ("leaf.example.com", "Good"),
        ("LEAF.example.com.", "Good"),
        ("10.0.0.7", "Good"),
        ("other.example.com", "BadCertificateHostNameInvalid"),
        ("10.0.0.8", "BadCertificateHostNameInvalid"),
        ("example.com", "BadCertificateHostNameInvalid"),
    ] {
        assert_eq!(
            check(VerifyContext {
                host_name: Some(host.into()),
                ..Default::default()
            }),
            expected,
            "{host}"
        );
    }
    // server-only certificate used as client certificate
    let (server_only, _) = make_leaf(
        None,
        &LeafSpec {
            eku: vec![ExtendedKeyUsagePurpose::ServerAuth],
            ..Default::default()
        },
    );
    m.trust(&server_only).unwrap();
    let ctx = |usage| VerifyContext {
        usage: Some(usage),
        ..Default::default()
    };
    assert_eq!(
        status(m.verify(&server_only, &ctx(CertificateUsage::Server))),
        "Good"
    );
    assert_eq!(
        status(m.verify(&server_only, &ctx(CertificateUsage::Client))),
        "BadCertificateUseNotAllowed"
    );
    // no digitalSignature
    let (no_sig, _) = make_leaf(
        None,
        &LeafSpec {
            key_usages: vec![KeyUsagePurpose::KeyEncipherment],
            ..Default::default()
        },
    );
    m.trust(&no_sig).unwrap();
    assert_eq!(
        status(m.verify(&no_sig, &VerifyContext::default())),
        "BadCertificateUseNotAllowed"
    );
}

#[test]
fn policy_key_size_check() {
    let tmp = tempfile::tempdir().unwrap();
    let m = pki(tmp.path());
    let cert_1024 =
        Certificate::from_pem(include_bytes!("fixtures/node-opcua-crypto/client_cert_1024.pem")).unwrap();
    let ctx = VerifyContext {
        security_policy: Some(SecurityPolicy::Basic256Sha256),
        ..Default::default()
    };
    assert_eq!(
        status(m.verify(&cert_1024, &ctx)),
        "BadCertificatePolicyCheckFailed"
    );
}

#[test]
fn ca_signed_chain_and_revocation() {
    let tmp = tempfile::tempdir().unwrap();
    let ca = make_ca("Test CA");
    let (good, _) = make_leaf(
        Some(&ca),
        &LeafSpec {
            serial: 1,
            ..Default::default()
        },
    );
    let (revoked, _) = make_leaf(
        Some(&ca),
        &LeafSpec {
            serial: 2,
            ..Default::default()
        },
    );
    assert!(!good.is_self_signed());
    assert!(ca.ours.is_self_signed() && ca.ours.is_ca());
    good.is_signed_by(&ca.ours).unwrap();
    let ctx = VerifyContext {
        security_policy: Some(SecurityPolicy::Basic256Sha256),
        ..Default::default()
    };

    // issuer unknown -> chain incomplete, leaf copied to rejected/
    let m = pki(tmp.path());
    assert_eq!(status(m.verify(&good, &ctx)), "BadCertificateChainIncomplete");
    assert_eq!(files_in(&tmp.path().join("rejected")).len(), 1);

    // CA trusted but no CRL -> revocation unknown (unless ignored)
    m.trust(&ca.ours).unwrap();
    assert_eq!(status(m.verify(&good, &ctx)), "BadCertificateRevocationUnknown");
    let lenient = CertificateManager::new(
        tmp.path(),
        PkiOptions {
            ignore_missing_crl: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(status(lenient.verify(&good, &ctx)), "Good");

    // CRL revoking serial 2
    m.add_revocation_list(&crl(&ca, &[2]), true).unwrap();
    assert_eq!(files_in(&tmp.path().join("trusted/crl")).len(), 1);
    assert_eq!(status(m.verify(&good, &ctx)), "Good");
    assert_eq!(status(m.verify(&revoked, &ctx)), "BadCertificateRevoked");

    // a CRL signed by another CA with the same name is ignored
    let tmp2 = tempfile::tempdir().unwrap();
    let m2 = pki(tmp2.path());
    m2.trust(&ca.ours).unwrap();
    let impostor = make_ca("Test CA");
    std::fs::write(tmp2.path().join("trusted/crl/fake.crl"), crl(&impostor, &[1])).unwrap();
    m2.reload().unwrap();
    assert_eq!(status(m2.verify(&good, &ctx)), "BadCertificateRevocationUnknown");

    // a certificate whose issuer name matches but signature does not verify
    let (forged, _) = make_leaf(Some(&impostor), &LeafSpec::default());
    assert_eq!(status(m.verify(&forged, &ctx)), "BadCertificateInvalid");
}

#[test]
fn issuers_folder_builds_chain_but_is_not_trusted() {
    let tmp = tempfile::tempdir().unwrap();
    let m = pki(tmp.path());
    let ca = make_ca("Issuer CA");
    let (leaf, _) = make_leaf(Some(&ca), &LeafSpec::default());
    m.add_issuer(&ca.ours).unwrap();
    m.add_revocation_list(&crl(&ca, &[]), false).unwrap();
    assert_eq!(files_in(&tmp.path().join("issuers/certs")).len(), 1);
    assert_eq!(files_in(&tmp.path().join("issuers/crl")).len(), 1);
    let ctx = VerifyContext::default();
    assert_eq!(status(m.verify(&leaf, &ctx)), "BadCertificateUntrusted");
    // trusting the leaf itself is enough once the chain can be built
    m.trust(&leaf).unwrap();
    assert_eq!(status(m.verify(&leaf, &ctx)), "Good");

    // intermediates sent by the peer are used to build the chain, not to trust it
    let tmp2 = tempfile::tempdir().unwrap();
    let m2 = pki(tmp2.path());
    let ctx_chain = VerifyContext {
        chain: vec![ca.ours.clone()],
        ..Default::default()
    };
    assert_eq!(status(m2.verify(&leaf, &ctx_chain)), "BadCertificateUntrusted");
    m2.trust(&ca.ours).unwrap();
    m2.add_revocation_list(&crl(&ca, &[]), true).unwrap();
    assert_eq!(status(m2.verify(&leaf, &ctx_chain)), "Good");
}

#[test]
fn issuer_must_be_a_ca() {
    let tmp = tempfile::tempdir().unwrap();
    let m = CertificateManager::new(
        tmp.path(),
        PkiOptions {
            ignore_missing_crl: true,
            ..Default::default()
        },
    )
    .unwrap();
    // a non-CA self-signed certificate used as issuer
    let key = PrivateKey::generate(2048).unwrap();
    let rkey = rcgen_key(&key);
    let mut p = CertificateParams::default();
    p.distinguished_name = dn("Not a CA");
    p.is_ca = IsCa::ExplicitNoCa;
    let not_ca = p.self_signed(&rkey).unwrap();
    let fake_ca = Ca {
        ours: Certificate::from_der(not_ca.der()).unwrap(),
        cert: not_ca,
        key: rkey,
    };
    let (leaf, _) = make_leaf(Some(&fake_ca), &LeafSpec::default());
    m.trust(&fake_ca.ours).unwrap();
    assert_eq!(
        status(m.verify(&leaf, &VerifyContext::default())),
        "BadCertificateIssuerUseNotAllowed"
    );
}

#[test]
fn reload_picks_up_manual_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let m = pki(tmp.path());
    let (cert, _) = make_leaf(None, &LeafSpec::default());
    // PEM files with any name are accepted in trusted/certs
    std::fs::write(tmp.path().join("trusted/certs/manual.pem"), cert.to_pem()).unwrap();
    std::fs::write(tmp.path().join("trusted/certs/garbage.der"), b"not a certificate").unwrap();
    assert_eq!(
        status(m.verify(&cert, &VerifyContext::default())),
        "BadCertificateUntrusted"
    );
    m.reload().unwrap();
    assert_eq!(status(m.verify(&cert, &VerifyContext::default())), "Good");
    // reject() removes the manually added file as well
    m.reject(&cert).unwrap();
    assert_eq!(
        files_in(&tmp.path().join("trusted/certs")),
        vec!["garbage.der".to_string()]
    );
    m.reload().unwrap();
    assert!(!m.is_trusted(&cert));
}

#[test]
fn concurrent_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let m = std::sync::Arc::new(pki(tmp.path()));
    let (cert, _) = make_leaf(None, &LeafSpec::default());
    m.trust(&cert).unwrap();
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let m = m.clone();
            let cert = cert.clone();
            std::thread::spawn(move || {
                for _ in 0..20 {
                    m.verify(&cert, &VerifyContext::default()).unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}

/// The self-signed certificate of an application is made with `cA` and `keyCertSign`: trusting it
/// must not let its owner make certificates for other applications.
#[test]
fn application_certificate_is_not_a_ca() {
    let dir = tempfile::tempdir().unwrap();
    let m = CertificateManager::new(
        dir.path(),
        PkiOptions {
            ignore_missing_crl: true,
            ..Default::default()
        },
    )
    .unwrap();
    let (app, key) =
        create_self_signed_certificate(&OwnCertificateParams::new("urn:test:pump", "pump")).unwrap();
    m.trust(&app).unwrap();
    m.verify(&app, &VerifyContext::default()).unwrap();
    // same name, same key
    let mut p = CertificateParams::default();
    p.distinguished_name = dn("pump");
    let key = rcgen_key(&key);
    let issuer = Ca {
        cert: p.self_signed(&key).unwrap(),
        key,
        ours: app,
    };
    let forged = LeafSpec {
        uri: "urn:test:control-room",
        ..Default::default()
    };
    let (forged, _) = make_leaf(Some(&issuer), &forged);
    forged.is_signed_by(&issuer.ours).unwrap();
    assert_eq!(
        status(m.verify(&forged, &VerifyContext::default())),
        "BadCertificateIssuerUseNotAllowed"
    );
}

/// pathLenConstraint: a CA restricted to end certificates cannot make another CA.
#[test]
fn path_length_is_checked() {
    let dir = tempfile::tempdir().unwrap();
    let m = CertificateManager::new(
        dir.path(),
        PkiOptions {
            ignore_missing_crl: true,
            ..Default::default()
        },
    )
    .unwrap();
    let root = make_ca("root");
    let restricted = |is_ca, cn: &str, issuer: &Ca| {
        let key = rcgen_key(&PrivateKey::generate(2048).unwrap());
        let mut p = CertificateParams::default();
        p.distinguished_name = dn(cn);
        p.is_ca = IsCa::Ca(is_ca);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.not_before = (SystemTime::now() - DAY).into();
        p.not_after = (SystemTime::now() + 365 * DAY).into();
        let cert = p.signed_by(&key, &issuer.cert, &issuer.key).unwrap();
        let ours = Certificate::from_der(cert.der()).unwrap();
        Ca { cert, key, ours }
    };
    let workshop = restricted(BasicConstraints::Constrained(0), "workshop", &root);
    let rogue = restricted(BasicConstraints::Unconstrained, "rogue", &workshop);
    m.trust(&root.ours).unwrap();
    let ctx = VerifyContext {
        chain: vec![workshop.ours.clone(), rogue.ours.clone()],
        ..Default::default()
    };
    let (good, _) = make_leaf(Some(&workshop), &LeafSpec::default());
    m.verify(&good, &ctx).unwrap();
    let (bad, _) = make_leaf(Some(&rogue), &LeafSpec::default());
    assert_eq!(status(m.verify(&bad, &ctx)), "BadCertificateIssuerUseNotAllowed");
}

/// The temporary file of a private key is always a new one: what another user left at its place
/// (readable file, open descriptor, link) does not receive the key.
#[cfg(unix)]
#[test]
fn private_key_is_never_written_to_an_existing_file() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let m = CertificateManager::new(dir.path().join("pki"), PkiOptions::default()).unwrap();
    let left = m.own_private_key_path().with_extension("tmp");
    let elsewhere = dir.path().join("elsewhere");
    std::fs::write(&elsewhere, b"").unwrap();
    std::os::unix::fs::symlink(&elsewhere, &left).unwrap();
    m.ensure_own_certificate(&OwnCertificateParams::new("urn:test", "test"))
        .unwrap();
    assert!(std::fs::read(&elsewhere).unwrap().is_empty());
    let key = std::fs::symlink_metadata(m.own_private_key_path()).unwrap();
    assert!(key.is_file());

    std::fs::write(&left, b"").unwrap();
    std::fs::set_permissions(&left, PermissionsExt::from_mode(0o666)).unwrap();
    // kept open, as another user could: its inode number cannot be given to the new file
    let mut open = std::fs::File::open(&left).unwrap();
    let inode = open.metadata().unwrap().ino();
    std::fs::remove_file(m.own_private_key_path()).unwrap();
    std::fs::remove_file(m.own_certificate_path()).unwrap();
    m.ensure_own_certificate(&OwnCertificateParams::new("urn:test", "test"))
        .unwrap();
    let key = std::fs::metadata(m.own_private_key_path()).unwrap();
    assert_eq!(key.permissions().mode() & 0o777, 0o600);
    assert_ne!(key.ino(), inode);
    let mut received = Vec::new();
    std::io::Read::read_to_end(&mut open, &mut received).unwrap();
    assert!(received.is_empty());
}

/// Issue 13: an unknown certificate is trusted once everything else is right, not before.
#[test]
fn auto_accept_does_not_keep_an_invalid_certificate() {
    let tmp = tempfile::tempdir().unwrap();
    let options = PkiOptions {
        auto_accept_unknown: true,
        ..Default::default()
    };
    let m = CertificateManager::new(tmp.path(), options).unwrap();
    let now = SystemTime::now();
    let (expired, _) = make_leaf(
        None,
        &LeafSpec {
            not_before: now - 10 * DAY,
            not_after: now - DAY,
            ..Default::default()
        },
    );
    assert!(m.verify(&expired, &VerifyContext::default()).is_err());
    let (valid, _) = make_leaf(None, &LeafSpec::default());
    let other_uri = VerifyContext {
        application_uri: Some("urn:another".into()),
        ..Default::default()
    };
    assert!(m.verify(&valid, &other_uri).is_err());
    assert!(!m.is_trusted(&expired) && !m.is_trusted(&valid));
}
