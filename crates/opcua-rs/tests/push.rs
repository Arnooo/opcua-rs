//! Files and push certificate management: `opcua-rs` client against `opcua-rs` server.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::Path;
use std::time::Duration;

use opcua_rs::client::{
    Client, ClientError, ClientFile, EventFilterBuilder, FileMode, IdentityToken, MonitoredItemRequest,
    PushCertificateManagement, ReconnectPolicy, Session, SessionEvent, SubscriptionOptions, TrustListFile,
};
use opcua_rs::crypto::{
    Certificate, EccCurve, KeyType, OwnCertificateParams, PrivateKey, create_self_signed_certificate_for,
};
use opcua_rs::server::files::{FileOptions, MemoryFile, install_file};
use opcua_rs::server::push::PushCertificateOptions;
use opcua_rs::server::{
    IdentityCriteria, MessageSecurityMode, SecurityPolicy, Server, ServerHandle, UserStore, WellKnownRole,
    hash_password,
};
use opcua_rs::types::*;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyUsagePurpose, SanType};

const URI: &str = "urn:test:push";
const RSA: SecurityPolicy = SecurityPolicy::Basic256Sha256;
const ENCRYPT: MessageSecurityMode = MessageSecurityMode::SignAndEncrypt;

fn rsa() -> NodeId {
    ObjectTypeId::RsaSha256ApplicationCertificateType.into()
}

fn p256() -> NodeId {
    ObjectTypeId::EccNistP256ApplicationCertificateType.into()
}

struct Fixture {
    server: ServerHandle,
    dir: tempfile::TempDir,
}

async fn start_in(dir: &Path, options: PushCertificateOptions) -> ServerHandle {
    start_with_policies(dir, options, &[RSA, SecurityPolicy::EccNistP256]).await
}

async fn start_with_policies(
    dir: &Path,
    options: PushCertificateOptions,
    policies: &[SecurityPolicy],
) -> ServerHandle {
    let mut users = UserStore::new();
    let hash = hash_password("secret").unwrap();
    for name in ["user1", "security", "engineer"] {
        users.add_user_hash(name, hash.clone(), false);
    }
    let role = |name: &str| IdentityCriteria::UserName(name.into());
    let mut builder = Server::builder()
        .application_name("push")
        .application_uri(URI)
        .endpoint_url("opc.tcp://127.0.0.1:0/push")
        .advertised_host("localhost")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .pki_dir(dir.join("server"))
        .users(users)
        .role_mapping(WellKnownRole::SecurityAdmin, role("security"))
        .role_mapping(WellKnownRole::ConfigureAdmin, role("engineer"))
        .audit_events(true)
        .push_certificate_management(options);
    for policy in policies {
        builder = builder
            .security(*policy, MessageSecurityMode::Sign)
            .security(*policy, ENCRYPT);
    }
    let server = builder.build().unwrap();
    server.start().await.unwrap()
}

async fn start() -> Fixture {
    start_with(PushCertificateOptions {
        apply_delay: Duration::from_millis(100),
        ..Default::default()
    })
    .await
}

async fn start_with(options: PushCertificateOptions) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let server = start_in(dir.path(), options).await;
    Fixture { server, dir }
}

impl Fixture {
    fn client(&self, name: &str, policy: SecurityPolicy, mode: MessageSecurityMode, user: &str) -> Client {
        Client::builder()
            .application_name(name)
            .application_uri(format!("urn:test:{name}"))
            .pki_dir(self.dir.path().join(name))
            .trust_server_certificate_on_first_use(true)
            .request_timeout(Duration::from_secs(10))
            .reconnect(ReconnectPolicy {
                initial_delay: Duration::from_millis(100),
                max_delay: Duration::from_millis(300),
                max_attempts: Some(5),
            })
            .security(policy, mode)
            .identity(IdentityToken::user_name(user, "secret"))
            .build()
            .unwrap()
    }

    async fn connect(&self, client: &Client) -> Session {
        if let Some(c) = client.certificate() {
            self.server.certificate_manager().unwrap().trust(c).unwrap();
        }
        let url = self.server.endpoint_url();
        match client.connect(&url).await {
            Ok(session) => session,
            Err(_) => {
                // the ECC certificate is created at the first connection
                let pki = self.server.certificate_manager().unwrap();
                for c in pki.rejected_certificates().unwrap() {
                    pki.trust(&c).unwrap();
                }
                client.connect(&url).await.unwrap()
            }
        }
    }

    async fn admin(&self) -> Session {
        self.connect(&self.client("admin", RSA, ENCRYPT, "security"))
            .await
    }
}

fn status<T: std::fmt::Debug>(r: Result<T, ClientError>) -> StatusCode {
    match r {
        Err(ClientError::Status(s)) => s,
        other => panic!("{other:?}"),
    }
}

/// The public key of a certificate request, for rcgen.
struct RequestKey {
    bytes: Vec<u8>,
    ecc: bool,
}

impl rcgen::PublicKeyData for RequestKey {
    fn der_bytes(&self) -> &[u8] {
        &self.bytes
    }
    fn algorithm(&self) -> &rcgen::SignatureAlgorithm {
        if self.ecc {
            &rcgen::PKCS_ECDSA_P256_SHA256
        } else {
            &rcgen::PKCS_RSA_SHA256
        }
    }
}

/// Contents of the DER elements of `der`, one level.
fn elements(mut der: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while der.len() > 1 {
        let (length, header) = match der[1] {
            n if n < 0x80 => (usize::from(n), 2),
            n => {
                let n = usize::from(n & 0x7f);
                let length = der[2..2 + n].iter().fold(0, |l, b| (l << 8) | usize::from(*b));
                (length, 2 + n)
            }
        };
        out.push(&der[header..header + length]);
        der = &der[header + length..];
    }
    out
}

/// CertificationRequest → CertificationRequestInfo → subjectPKInfo → subjectPublicKey.
fn request_key(csr: &[u8], ecc: bool) -> RequestKey {
    let info = elements(elements(csr)[0])[0];
    let spki = elements(info)[2];
    RequestKey {
        bytes: elements(spki)[1][1..].to_vec(),
        ecc,
    }
}

struct Ca {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl Ca {
    fn new() -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, "Test CA");
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = p.self_signed(&key).unwrap();
        Self { cert, key }
    }

    fn certificate(&self) -> Certificate {
        Certificate::from_der(self.cert.der()).unwrap()
    }

    fn crl(&self) -> Vec<u8> {
        let now = time::OffsetDateTime::now_utc();
        rcgen::CertificateRevocationListParams {
            this_update: now,
            next_update: now + time::Duration::days(30),
            crl_number: 1u64.into(),
            issuing_distribution_point: None,
            revoked_certs: vec![],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&self.cert, &self.key)
        .unwrap()
        .der()
        .to_vec()
    }

    fn sign(&self, key: &RequestKey, uri: &str, expired: bool) -> Certificate {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, "signed");
        p.subject_alt_names = vec![
            SanType::URI(uri.try_into().unwrap()),
            SanType::DnsName("localhost".try_into().unwrap()),
        ];
        p.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
            KeyUsagePurpose::DataEncipherment,
            KeyUsagePurpose::KeyAgreement,
        ];
        let now = time::OffsetDateTime::now_utc();
        p.not_before = now - time::Duration::days(10);
        p.not_after = now + time::Duration::days(if expired { -1 } else { 10 });
        let cert = p.signed_by(key, &self.cert, &self.key).unwrap();
        Certificate::from_der(cert.der()).unwrap()
    }

    /// Only the issuer lists.
    fn trust_list(&self) -> TrustListDataType {
        TrustListDataType {
            specified_lists: 12,
            issuer_certificates: Some(vec![self.certificate().to_der().into()]),
            issuer_crls: Some(vec![self.crl().into()]),
            ..Default::default()
        }
    }
}

fn self_signed(uri: &str, key_type: KeyType) -> (Certificate, PrivateKey) {
    let mut params = OwnCertificateParams::new(uri, "self signed");
    params.dns_names = vec!["localhost".into()];
    create_self_signed_certificate_for(&params, key_type).unwrap()
}

const ECC: KeyType = KeyType::Ecc(EccCurve::NistP256);

async fn wait_for(what: &str, mut f: impl AsyncFnMut() -> bool) {
    for _ in 0..100 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timeout: {what}");
}

#[tokio::test]
async fn new_certificate_and_trust_list() {
    let f = start().await;
    let session = f.admin().await;
    let session_id = session.session_id();
    let push = PushCertificateManagement::new(&session);
    assert_eq!(push.certificate_types().await.unwrap(), vec![rsa(), p256()]);
    assert_eq!(push.supported_private_key_formats().await.unwrap(), ["PEM"]);

    let ca = Ca::new();
    let csr = push.create_signing_request(&rsa(), "", true).await.unwrap();
    let new = ca.sign(&request_key(&csr, false), URI, false);
    // the CA is not known yet, whatever the client pretends
    let r = push
        .update_certificate(&rsa(), &new, &[ca.certificate()], None)
        .await;
    assert_eq!(status(r), StatusCode::BAD_SECURITY_CHECKS_FAILED);
    let mut trust_list = push.trust_list().await.unwrap();
    let before = trust_list.read(TrustListFile::ALL).await.unwrap();
    assert!(trust_list.write(&ca.trust_list()).await.unwrap());
    // staged: seen by nobody
    assert_eq!(trust_list.read(TrustListFile::ALL).await.unwrap(), before);
    // ... but UpdateCertificate relies on it, in the same transaction
    assert!(push.update_certificate(&rsa(), &new, &[], None).await.unwrap());
    let old = f.server.current_certificate().unwrap();
    assert_ne!(*old, new);
    push.apply_changes().await.unwrap();
    assert_eq!(*f.server.current_certificate().unwrap(), new);
    assert_eq!(
        f.server.endpoints()[1].server_certificate.as_bytes(),
        new.as_der()
    );

    wait_for("the end of the old channel", async || !session.is_connected()).await;
    let _ = session.close().await;
    let client = f.client("admin", RSA, ENCRYPT, "security");
    let pki = client.certificate_manager().unwrap();
    pki.trust(&ca.certificate()).unwrap();
    pki.add_revocation_list(&ca.crl(), true).unwrap();
    let session = f.connect(&client).await;
    assert_ne!(session.session_id(), session_id);
    let push = PushCertificateManagement::new(&session);
    let certificates = push.certificates().await.unwrap();
    assert_eq!(certificates[0], (rsa(), new.to_der()));
    let list = push
        .trust_list()
        .await
        .unwrap()
        .read(TrustListFile::ALL)
        .await
        .unwrap();
    assert_eq!(list.trusted_certificates, before.trusted_certificates);
    assert_eq!(list.issuer_certificates, ca.trust_list().issuer_certificates);
    // the ECC certificate did not change, nor the files after a restart
    session.close().await.unwrap();
    f.server.shutdown().await;
    let server = start_in(f.dir.path(), PushCertificateOptions::default()).await;
    assert_eq!(server.certificate(), Some(&new));
    server.shutdown().await;
}

#[tokio::test]
async fn channels_are_re_established_with_the_new_certificate() {
    let f = start().await;
    let clients = [
        f.client("admin", RSA, ENCRYPT, "security"),
        f.client("user", RSA, ENCRYPT, "user1"),
    ];
    let session = f.connect(&clients[0]).await;
    let user = f.connect(&clients[1]).await;
    let ecc = f
        .connect(&f.client("ecc", SecurityPolicy::EccNistP256, ENCRYPT, "user1"))
        .await;
    let ids = (session.session_id(), user.session_id());
    let push = PushCertificateManagement::new(&session);
    // certificate and key made elsewhere; the clients are told, "first use" being over
    let (new, key) = self_signed(URI, KeyType::Rsa);
    for c in &clients {
        c.certificate_manager().unwrap().trust(&new).unwrap();
    }
    assert!(
        push.update_certificate(&rsa(), &new, &[], Some(&key))
            .await
            .unwrap()
    );
    let mut events = (session.state_events(), user.state_events());
    push.apply_changes().await.unwrap();
    for events in [&mut events.0, &mut events.1] {
        let reconnected = async {
            loop {
                if let Ok(SessionEvent::Reconnected {
                    session_recreated, ..
                }) = events.recv().await
                {
                    assert!(!session_recreated);
                    return;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), reconnected)
            .await
            .unwrap();
    }
    // the sessions survive, over channels secured with the new certificate
    for (s, id) in [(&session, ids.0), (&user, ids.1)] {
        s.server_status().await.unwrap();
        assert_eq!(s.session_id(), id);
        assert_eq!(s.endpoint().unwrap().server_certificate.as_bytes(), new.as_der());
    }
    // the ECC channel is not concerned
    assert!(ecc.is_connected());
    ecc.server_status().await.unwrap();
    f.server.shutdown().await;
}

#[tokio::test]
async fn ecc_certificate_renewed_with_the_same_key() {
    let f = start().await;
    let session = f.admin().await;
    let push = PushCertificateManagement::new(&session);
    let ca = Ca::new();
    let csr = push
        .create_signing_request(&p256(), "CN=renewed/O=ACME", false)
        .await
        .unwrap();
    let new = ca.sign(&request_key(&csr, true), URI, false);
    push.trust_list()
        .await
        .unwrap()
        .write(&ca.trust_list())
        .await
        .unwrap();
    push.update_certificate(&p256(), &new, &[], None).await.unwrap();
    push.apply_changes().await.unwrap();
    assert!(
        f.server
            .endpoints()
            .iter()
            .any(|e| e.server_certificate.as_bytes() == new.as_der())
    );
    // this RSA channel stays
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(session.is_connected());
    f.server.shutdown().await;
}

/// Calls every method of the ServerConfiguration and of the trust list.
async fn all_methods(f: &Fixture, session: &Session) -> Vec<(String, StatusCode)> {
    let calls: Vec<(NodeId, NodeId, String)> = {
        let space = f.server.address_space().read();
        let objects = [
            ObjectId::ServerConfiguration,
            ObjectId::ServerConfiguration_CertificateGroups_DefaultApplicationGroup_TrustList,
        ];
        let mut calls = Vec::new();
        for object in objects.map(|o| o.node_id()) {
            let node = space.find_node(&object).unwrap();
            for id in node.forward_targets(ReferenceTypeId::HasComponent.node_id()) {
                let n = space.find_node(id).unwrap();
                if n.node_class() == NodeClass::Method {
                    calls.push((object.clone(), id.clone(), n.browse_name.name.as_str().to_owned()));
                }
            }
        }
        calls
    };
    assert_eq!(calls.len(), 16);
    let mut out = Vec::new();
    for (object, method, name) in calls {
        let args: Vec<Variant> = match name.as_str() {
            "CreateSigningRequest" => vec![
                NodeId::NULL.into(),
                rsa().into(),
                "".into(),
                false.into(),
                ByteString::null().into(),
            ],
            "UpdateCertificate" => vec![
                NodeId::NULL.into(),
                rsa().into(),
                ByteString::null().into(),
                Vec::<ByteString>::new().into(),
                "".into(),
                ByteString::null().into(),
            ],
            "GetCertificates" => vec![NodeId::NULL.into()],
            "Open" => vec![Variant::Byte(1)],
            "OpenWithMasks" => vec![15u32.into()],
            "Close" | "CloseAndUpdate" | "GetPosition" => vec![1u32.into()],
            "Read" => vec![1u32.into(), 1i32.into()],
            "Write" => vec![1u32.into(), ByteString::null().into()],
            "SetPosition" => vec![1u32.into(), 0u64.into()],
            "AddCertificate" => vec![ByteString::null().into(), true.into()],
            "RemoveCertificate" => vec!["".into(), true.into()],
            _ => vec![],
        };
        let r = session.call(&object, &method, args).await.unwrap();
        out.push((name, r.status_code));
    }
    out
}

#[tokio::test]
async fn role_and_encryption_are_required_by_every_method() {
    let f = start().await;
    // the right user, not the right channel
    for (policy, mode) in [
        (SecurityPolicy::None, MessageSecurityMode::None),
        (RSA, MessageSecurityMode::Sign),
    ] {
        let s = f.connect(&f.client("weak", policy, mode, "security")).await;
        for (name, status) in all_methods(&f, &s).await {
            assert_eq!(
                status,
                StatusCode::BAD_SECURITY_MODE_INSUFFICIENT,
                "{mode:?} {name}"
            );
        }
        // a private key does not even leave the client
        let (c, k) = self_signed(URI, KeyType::Rsa);
        let push = PushCertificateManagement::new(&s);
        let r = push.update_certificate(&rsa(), &c, &[], Some(&k)).await;
        assert_eq!(status(r), StatusCode::BAD_SECURITY_MODE_INSUFFICIENT);
    }
    // the right channel, not the right user
    for user in ["user1", "engineer"] {
        let s = f.connect(&f.client("weak", RSA, ENCRYPT, user)).await;
        for (name, status) in all_methods(&f, &s).await {
            assert_eq!(status, StatusCode::BAD_USER_ACCESS_DENIED, "{user} {name}");
        }
    }
    // the methods are what is checked, not the test
    let s = f.admin().await;
    for (name, status) in all_methods(&f, &s).await {
        assert!(
            status != StatusCode::BAD_USER_ACCESS_DENIED && status != StatusCode::BAD_NOT_IMPLEMENTED,
            "{name}: {status}"
        );
    }
    f.server.shutdown().await;
}

#[tokio::test]
async fn transactions_belong_to_one_session() {
    let f = start().await;
    let (a, b) = (f.admin().await, f.admin().await);
    let (push_a, push_b) = (
        PushCertificateManagement::new(&a),
        PushCertificateManagement::new(&b),
    );
    let pending = StatusCode::BAD_TRANSACTION_PENDING;
    assert_eq!(
        status(push_a.apply_changes().await),
        StatusCode::BAD_NOTHING_TO_DO
    );
    assert_eq!(
        status(push_a.cancel_changes().await),
        StatusCode::BAD_NOTHING_TO_DO
    );

    // opening the trust list for writing starts the transaction
    let id: NodeId = ObjectId::ServerConfiguration_CertificateGroups_DefaultApplicationGroup_TrustList.into();
    let mut file = ClientFile::new(&a, id.clone()).await.unwrap();
    file.open(FileMode::WriteEraseExisting).await.unwrap();
    assert_eq!(
        status(push_a.apply_changes().await),
        StatusCode::BAD_INVALID_STATE
    );
    let list_a = push_a.trust_list().await.unwrap();
    let mut list_b = push_b.trust_list().await.unwrap();
    let (cert, key) = self_signed(URI, KeyType::Rsa);
    assert_eq!(status(list_b.write(&TrustListDataType::default()).await), pending);
    assert_eq!(
        status(push_b.update_certificate(&rsa(), &cert, &[], Some(&key)).await),
        pending
    );
    assert_eq!(
        status(push_b.create_signing_request(&rsa(), "", false).await),
        pending
    );
    assert_eq!(
        status(push_b.apply_changes().await),
        StatusCode::BAD_SESSION_ID_INVALID
    );
    assert_eq!(
        status(push_b.cancel_changes().await),
        StatusCode::BAD_SESSION_ID_INVALID
    );
    assert_eq!(
        status(list_a.add_certificate(&cert).await),
        StatusCode::BAD_INVALID_STATE
    );
    // Close forgets what was written
    file.write(b"garbage").await.unwrap();
    file.close().await.unwrap();
    assert_eq!(status(list_a.add_certificate(&cert).await), pending);
    assert_eq!(status(list_b.add_certificate(&cert).await), pending);
    assert_eq!(status(list_b.remove_certificate(&[0; 20], true).await), pending);
    // nothing staged
    push_a.apply_changes().await.unwrap();

    // cancelled
    push_a
        .update_certificate(&rsa(), &cert, &[], Some(&key))
        .await
        .unwrap();
    push_a.cancel_changes().await.unwrap();
    assert_eq!(
        status(push_a.apply_changes().await),
        StatusCode::BAD_NOTHING_TO_DO
    );
    // the end of the session cancels its transaction
    push_a
        .update_certificate(&rsa(), &cert, &[], Some(&key))
        .await
        .unwrap();
    a.close().await.unwrap();
    assert_eq!(
        status(push_b.apply_changes().await),
        StatusCode::BAD_NOTHING_TO_DO
    );
    push_b
        .update_certificate(&rsa(), &cert, &[], Some(&key))
        .await
        .unwrap();
    assert_ne!(*f.server.current_certificate().unwrap(), cert);
    f.server.shutdown().await;
}

#[tokio::test]
async fn handles_and_timeouts() {
    let f = start_with(PushCertificateOptions {
        activity_timeout: Duration::from_millis(400),
        transaction_timeout: Duration::from_millis(800),
        ..Default::default()
    })
    .await;
    let (a, b) = (f.admin().await, f.admin().await);
    let id: NodeId = ObjectId::ServerConfiguration_CertificateGroups_DefaultApplicationGroup_TrustList.into();
    let methods = {
        let space = f.server.address_space().read();
        ["Open", "CloseAndUpdate", "Write"]
            .map(|n| space.find_child(&id, &QualifiedName::new(0, n)).unwrap().clone())
    };
    let [open, update, write] = &methods;
    let r = a.call(&id, open, vec![Variant::Byte(6)]).await.unwrap();
    let handle = r.output_arguments.unwrap().remove(0);
    let r = b.call(&id, update, vec![handle.clone()]).await.unwrap();
    assert_eq!(r.status_code, StatusCode::BAD_TRANSACTION_PENDING);
    let args = vec![handle.clone(), ByteString::from(vec![0]).into()];
    let r = b.call(&id, write, args).await.unwrap();
    assert_eq!(r.status_code, StatusCode::BAD_INVALID_ARGUMENT);
    for mode in [0u8, 2, 3, 7, 10, 0x16] {
        let r = a.call(&id, open, vec![Variant::Byte(mode)]).await.unwrap();
        assert_eq!(r.status_code, StatusCode::BAD_NOT_SUPPORTED, "{mode}");
    }
    // the file, then the transaction, are given up
    tokio::time::sleep(Duration::from_millis(500)).await;
    let r = a.call(&id, update, vec![handle]).await.unwrap();
    assert_eq!(r.status_code, StatusCode::BAD_INVALID_ARGUMENT);
    tokio::time::sleep(Duration::from_millis(900)).await;
    let r = b.call(&id, open, vec![Variant::Byte(6)]).await.unwrap();
    assert_eq!(r.status_code, StatusCode::GOOD);
    f.server.shutdown().await;
}

#[tokio::test]
async fn invalid_certificates_and_keys() {
    let f = start().await;
    let s = f.admin().await;
    let push = PushCertificateManagement::new(&s);
    let ca = Ca::new();
    push.trust_list()
        .await
        .unwrap()
        .write(&ca.trust_list())
        .await
        .unwrap();
    let csr = push.create_signing_request(&rsa(), "", false).await.unwrap();
    let server_key = request_key(&csr, false);
    let (other, other_key) = self_signed(URI, KeyType::Rsa);
    let (ecc, ecc_key) = self_signed(URI, ECC);
    let update = async |ty: NodeId, c: &Certificate, k: Option<&PrivateKey>| {
        status(push.update_certificate(&ty, c, &[], k).await)
    };
    let failed = StatusCode::BAD_SECURITY_CHECKS_FAILED;
    // unknown private key, key of another certificate, certificate of another type
    assert_eq!(update(rsa(), &other, None).await, failed);
    assert_eq!(update(rsa(), &other, Some(&ecc_key)).await, failed);
    assert_eq!(
        update(rsa(), &ecc, Some(&ecc_key)).await,
        StatusCode::BAD_CERTIFICATE_INVALID
    );
    assert_eq!(
        update(
            ObjectTypeId::HttpsCertificateType.into(),
            &other,
            Some(&other_key)
        )
        .await,
        StatusCode::BAD_INVALID_ARGUMENT
    );
    // of another application, expired
    let c = ca.sign(&server_key, "urn:other", false);
    assert_eq!(
        update(rsa(), &c, None).await,
        StatusCode::BAD_CERTIFICATE_URI_INVALID
    );
    let c = ca.sign(&server_key, URI, true);
    assert_eq!(
        update(rsa(), &c, None).await,
        StatusCode::BAD_CERTIFICATE_TIME_INVALID
    );
    // same name as the CA, other key
    let c = Ca::new().sign(&server_key, URI, false);
    assert!(update(rsa(), &c, None).await.is_bad());
    // tampered
    let mut der = ca.sign(&server_key, URI, false).to_der();
    let last = der.len() - 1;
    der[last] ^= 1;
    let c = Certificate::from_der(&der).unwrap();
    assert!(update(rsa(), &c, None).await.is_bad());
    // raw arguments
    let raw = async |der: Vec<u8>, format: &str, key: &[u8]| {
        let args = vec![
            NodeId::NULL.into(),
            rsa().into(),
            ByteString::from(der).into(),
            Vec::<ByteString>::new().into(),
            format.into(),
            ByteString::from(key.to_vec()).into(),
        ];
        s.call(
            &ObjectId::ServerConfiguration.into(),
            &MethodId::ServerConfiguration_UpdateCertificate.into(),
            args,
        )
        .await
        .unwrap()
        .status_code
    };
    let pem = other_key.to_pem();
    let der = other.to_der();
    assert_eq!(
        raw(b"garbage".to_vec(), "", b"").await,
        StatusCode::BAD_CERTIFICATE_INVALID
    );
    assert_eq!(raw(vec![], "", b"").await, StatusCode::BAD_CERTIFICATE_INVALID);
    assert_eq!(raw(der.clone(), "PEM", b"garbage").await, failed);
    assert_eq!(
        raw(der.clone(), "PEM", b"").await,
        StatusCode::BAD_INVALID_ARGUMENT
    );
    assert_eq!(
        raw(der.clone(), "", pem.as_bytes()).await,
        StatusCode::BAD_INVALID_ARGUMENT
    );
    assert_eq!(raw(der, "PFX", b"0").await, StatusCode::BAD_NOT_SUPPORTED);
    // signing requests
    for subject in ["no name", "CN=", "XX=1", "CN=a/CN=b"] {
        let r = push.create_signing_request(&rsa(), subject, false).await;
        assert_eq!(status(r), StatusCode::BAD_INVALID_ARGUMENT, "{subject}");
    }
    let r = s
        .call(
            &ObjectId::ServerConfiguration.into(),
            &MethodId::ServerConfiguration_CreateSigningRequest.into(),
            vec![
                NodeId::NULL.into(),
                rsa().into(),
                "".into(),
                true.into(),
                ByteString::from(vec![1; 31]).into(),
            ],
        )
        .await
        .unwrap();
    assert_eq!(r.status_code, StatusCode::BAD_INVALID_ARGUMENT);
    // nothing of this is applied
    let before = f.server.current_certificate();
    push.apply_changes().await.unwrap();
    assert_eq!(f.server.current_certificate(), before);
    f.server.shutdown().await;
}

#[tokio::test]
async fn trust_list_limits_and_lockout() {
    let f = start_with(PushCertificateOptions {
        max_trust_list_size: 6_000,
        apply_delay: Duration::from_millis(50),
        ..Default::default()
    })
    .await;
    let admin = f.client("admin", RSA, ENCRYPT, "security");
    let s = f.connect(&admin).await;
    let push = PushCertificateManagement::new(&s);
    let mut list = push.trust_list().await.unwrap();
    // oversized, in one Write or in several
    let big = TrustListDataType {
        specified_lists: 2,
        trusted_crls: Some(vec![vec![0; 7_000].into()]),
        ..Default::default()
    };
    assert_eq!(status(list.write(&big).await), StatusCode::BAD_REQUEST_TOO_LARGE);
    // not CRLs, not certificates, not a TrustListDataType
    let mut bad = big.clone();
    bad.trusted_crls = Some(vec![vec![0; 10].into()]);
    assert_eq!(
        status(list.write(&bad).await),
        StatusCode::BAD_CERTIFICATE_INVALID
    );
    let mut file = ClientFile::new(
        &s,
        ObjectId::ServerConfiguration_CertificateGroups_DefaultApplicationGroup_TrustList.into(),
    )
    .await
    .unwrap();
    assert_eq!(status(file.size().await), StatusCode::BAD_NOT_SUPPORTED);
    file.open(FileMode::Read).await.unwrap();
    let r = file.write(b"x").await;
    assert_eq!(status(r), StatusCode::BAD_INVALID_STATE);
    file.close().await.unwrap();

    // empty: the administrator would be locked out
    let empty = TrustListDataType {
        specified_lists: 15,
        ..Default::default()
    };
    assert!(list.write(&empty).await.unwrap());
    let untrusted = StatusCode::BAD_CERTIFICATE_UNTRUSTED;
    assert_eq!(status(push.apply_changes().await), untrusted);
    // the transaction is over
    assert_eq!(status(push.apply_changes().await), StatusCode::BAD_NOTHING_TO_DO);
    let own = admin.certificate().unwrap().clone();
    assert_eq!(
        status(list.remove_certificate(&own.thumbprint(), true).await),
        untrusted
    );
    let pki = f.server.certificate_manager().unwrap();
    assert!(pki.is_trusted(&own));

    // another client: trusted, connected, then not trusted any more
    let other = f.client("other", RSA, ENCRYPT, "user1");
    let cert = other.certificate().unwrap().clone();
    let url = f.server.endpoint_url();
    assert!(other.connect(&url).await.is_err());
    assert_eq!(push.rejected_list().await.unwrap(), vec![cert.to_der()]);
    list.add_certificate(&cert).await.unwrap();
    assert!(push.rejected_list().await.unwrap().is_empty());
    let connected = other.connect(&url).await.unwrap();
    assert_eq!(
        status(list.remove_certificate(&[7; 20], true).await),
        StatusCode::BAD_INVALID_ARGUMENT
    );
    list.remove_certificate(&cert.thumbprint(), true).await.unwrap();
    wait_for("the end of the untrusted channel", async || {
        !connected.is_connected()
    })
    .await;
    assert!(other.connect(&url).await.is_err());
    assert!(s.is_connected());
    // its session is gone, the one of the administrator is not
    wait_for("the end of the untrusted session", async || {
        f.server.metrics().sessions == 1
    })
    .await;
    f.server.shutdown().await;
}

#[tokio::test]
async fn audit_events_without_private_key() {
    let f = start().await;
    let s = f.admin().await;
    let sub = s
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(50),
            ..Default::default()
        })
        .await
        .unwrap();
    let filter = EventFilterBuilder::new()
        .select("EventType")
        .select("InputArguments")
        .select("CertificateType")
        .select("ClientUserId");
    let mut events = sub
        .monitor_events(vec![MonitoredItemRequest::events(filter)])
        .await
        .unwrap();
    let push = PushCertificateManagement::new(&s);
    let (cert, key) = self_signed(URI, ECC);
    push.update_certificate(&p256(), &cert, &[], Some(&key))
        .await
        .unwrap();
    push.trust_list()
        .await
        .unwrap()
        .write(&Ca::new().trust_list())
        .await
        .unwrap();
    push.apply_changes().await.unwrap();
    let mut seen = Vec::new();
    let secret = key.to_pem();
    let secret = &secret.as_bytes()[60..100];
    let mut updates = 0;
    while seen.len() < 2 {
        let e = tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .unwrap()
            .unwrap()
            .event;
        let text = format!("{e:?}");
        assert!(!text.contains(std::str::from_utf8(secret).unwrap()));
        if let Some(Variant::Array(args)) = e.get("InputArguments")
            && let ArrayValues::Variant(args) = &args.values
            && args.len() == 6
        {
            updates += 1;
            assert_eq!(args[2], ByteString::from(cert.to_der()).into());
            assert_eq!(args[5], Variant::Empty);
        }
        let ty = match e.get("EventType") {
            Some(Variant::NodeId(id)) => id.as_ref().clone(),
            other => panic!("{other:?}"),
        };
        if ty == ObjectTypeId::CertificateUpdatedAuditEventType {
            assert_eq!(e.get("CertificateType"), Some(&p256().into()));
            assert_eq!(e.get("ClientUserId"), Some(&"security".into()));
            seen.push(ty);
        } else if ty == ObjectTypeId::TrustListUpdatedAuditEventType {
            seen.push(ty);
        }
    }
    assert_eq!(updates, 1);
    f.server.shutdown().await;
}

#[tokio::test]
async fn off_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let base = || {
        Server::builder()
            .application_uri(URI)
            .endpoint_url("opc.tcp://127.0.0.1:0")
            .pki_dir(dir.path())
    };
    let server = base().security(RSA, ENCRYPT).build().unwrap();
    let method = MethodId::ServerConfiguration_UpdateCertificate.into();
    let r = server
        .address_space()
        .read()
        .method_handler(&ObjectId::ServerConfiguration.into(), &method);
    assert_eq!(r.err(), Some(StatusCode::BAD_NOT_IMPLEMENTED));
    // no encrypted endpoint, certificate outside of the PKI: refused
    let sign = base()
        .security(RSA, MessageSecurityMode::Sign)
        .push_certificate_management(Default::default());
    assert!(sign.build().is_err());
    let (c, k) = self_signed(URI, KeyType::Rsa);
    let explicit = base()
        .security(RSA, ENCRYPT)
        .certificate(c, k)
        .push_certificate_management(Default::default());
    assert!(explicit.build().is_err());
}

#[tokio::test]
async fn client_files() {
    let f = start().await;
    let content = MemoryFile::new(vec![7u8; 5_000]);
    let node = {
        let mut space = f.server.address_space().write();
        let ns = space.register_namespace("urn:files");
        install_file(
            &mut space,
            FileOptions {
                browse_name: QualifiedName::new(ns, "File"),
                organized_by: Some(ObjectId::ObjectsFolder.into()),
                writable: true,
                max_byte_string_length: 1_000,
                ..Default::default()
            },
            content.clone(),
        )
        .unwrap()
    };
    let s = f.connect(&f.client("files", RSA, ENCRYPT, "engineer")).await;
    let mut file = ClientFile::new(&s, node.node_id().clone()).await.unwrap();
    assert_eq!(file.size().await.unwrap(), 5_000);
    assert_eq!(file.read_all(5_000).await.unwrap(), vec![7u8; 5_000]);
    assert_eq!(
        status(file.read_all(4_999).await),
        StatusCode::BAD_RESPONSE_TOO_LARGE
    );
    assert_eq!(node.open_count(), 0);
    let data: Vec<u8> = (0..12_345u32).map(|i| i.to_le_bytes()[0]).collect();
    file.write_all(&data).await.unwrap();
    assert_eq!(content.content(), data);
    file.open(FileMode::ReadWrite).await.unwrap();
    assert_eq!(
        status(file.open(FileMode::Read).await),
        StatusCode::BAD_INVALID_STATE
    );
    file.set_position(12_340).await.unwrap();
    assert_eq!(file.read(100).await.unwrap(), data[12_340..]);
    assert_eq!(file.position().await.unwrap(), 12_345);
    file.write(b"end").await.unwrap();
    file.close().await.unwrap();
    assert!(!file.is_open());
    assert_eq!(status(file.read(1).await), StatusCode::BAD_INVALID_STATE);
    assert!(content.content().ends_with(b"end"));
    f.server.shutdown().await;
}

/// Security review P-03: the RSA certificate of a server whose secure endpoints are all ECC (it
/// protects the user tokens of the None endpoint) is checked like the others.
#[tokio::test]
async fn certificate_used_by_no_secure_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let policies = [SecurityPolicy::EccNistP256];
    let server = start_with_policies(dir.path(), Default::default(), &policies).await;
    let f = Fixture { server, dir };
    let client = f.client("admin", SecurityPolicy::EccNistP256, ENCRYPT, "security");
    let s = f.connect(&client).await;
    let push = PushCertificateManagement::new(&s);
    assert!(push.certificate_types().await.unwrap().contains(&rsa()));
    let (cert, key) = self_signed("urn:other", KeyType::Rsa);
    let r = push.update_certificate(&rsa(), &cert, &[], Some(&key)).await;
    assert_eq!(status(r), StatusCode::BAD_CERTIFICATE_URI_INVALID);
    f.server.shutdown().await;
}
