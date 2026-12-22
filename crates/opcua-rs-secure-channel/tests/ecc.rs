//! ECC_nistP256 / ECC_nistP384 secure channels: ECDSA-signed OpenSecureChannel, ephemeral
//! ECDH nonces, HKDF keys, renewals, refusals; and the A-01 idle-channel timeouts.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

mod common;

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::BytesMut;
use common::*;
use opcua_rs_crypto::{
    CertificateManager, EccCurve, KeyType, OwnCertificateParams, PkiOptions,
    create_self_signed_certificate_for,
};
use opcua_rs_secure_channel::chunk::{
    AsymmetricSeal, AsymmetricSecurityHeader, AsymmetricSizes, open_asymmetric, open_asymmetric_zeroizing,
    seal_asymmetric,
};
use opcua_rs_secure_channel::*;
use opcua_rs_transport::SECURE_MESSAGE_HEADER_SIZE;
use opcua_rs_types::{
    ByteString, NodeId, OpenSecureChannelRequest, RequestHeader, SecurityTokenRequestType, ServiceRequest,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ECC: [(SecurityPolicy, EccCurve); 2] = [
    (SecurityPolicy::EccNistP256, EccCurve::NistP256),
    (SecurityPolicy::EccNistP384, EccCurve::NistP384),
];
const MODES: [MessageSecurityMode; 2] = [MessageSecurityMode::Sign, MessageSecurityMode::SignAndEncrypt];

type Identity = (Arc<Certificate>, Arc<PrivateKey>);

fn ecc_identity(name: &str, curve: EccCurve) -> Identity {
    static CACHE: OnceLock<std::sync::Mutex<Vec<(String, EccCurve, Identity)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some((_, _, id)) = cache
        .lock()
        .unwrap()
        .iter()
        .find(|(n, c, _)| n == name && *c == curve)
    {
        return id.clone();
    }
    let mut p = OwnCertificateParams::new(format!("urn:localhost:opcua-rs:{name}"), name);
    p.dns_names = vec!["localhost".into()];
    let (c, k) = create_self_signed_certificate_for(&p, KeyType::Ecc(curve)).unwrap();
    let id = (Arc::new(c), Arc::new(k));
    cache.lock().unwrap().push((name.to_owned(), curve, id.clone()));
    id
}

/// Server PKI (RSA certificate + both ECC certificates) and client PKI, trusting each other.
struct EccSetup {
    server: Pki,
    client: Pki,
    server_ecc: Vec<Identity>,
    client_ecc: Vec<Identity>,
}

fn setup() -> EccSetup {
    let (server, client) = trusted_pair(2048, 2048);
    let mut server_ecc = Vec::new();
    let mut client_ecc = Vec::new();
    for (_, curve) in ECC {
        let s = ecc_identity("ecc-server", curve);
        let c = ecc_identity("ecc-client", curve);
        server.manager.trust(&c.0).unwrap();
        client.manager.trust(&s.0).unwrap();
        server_ecc.push(s);
        client_ecc.push(c);
    }
    EccSetup {
        server,
        client,
        server_ecc,
        client_ecc,
    }
}

fn ecc_allowed() -> Vec<(SecurityPolicy, MessageSecurityMode)> {
    let mut v = all_allowed();
    for (p, _) in ECC {
        for m in MODES {
            v.push((p, m));
        }
    }
    v
}

fn ecc_server_config(s: &EccSetup) -> ServerChannelConfig {
    let mut config = server_config(Some(&s.server));
    config.additional_certificates = s.server_ecc.clone();
    config.allowed = ecc_allowed();
    config
}

fn ecc_client_config(
    addr: std::net::SocketAddr,
    s: &EccSetup,
    i: usize,
    mode: MessageSecurityMode,
) -> ClientChannelConfig {
    let (policy, _) = ECC[i];
    let (cert, key) = s.client_ecc[i].clone();
    let mut config = ClientChannelConfig::new(
        format!("opc.tcp://localhost:{}/test", addr.port()),
        ChannelSecurity::new(policy, mode, cert, key),
    );
    config.server_certificate = Some((*s.server_ecc[i].0).clone());
    config.certificate_manager = Some(s.client.manager.clone());
    config.request_timeout = Duration::from_secs(20);
    config
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ecc_channels_all_modes() {
    let s = setup();
    let server = start_server(ecc_server_config(&s)).await;
    for (i, (policy, _)) in ECC.into_iter().enumerate() {
        for mode in MODES {
            let channel = ClientChannel::connect(ecc_client_config(server.addr, &s, i, mode))
                .await
                .unwrap_or_else(|e| panic!("{policy} {mode:?}: {e}"));
            let info = channel.info();
            assert_eq!((info.policy, info.mode), (policy, mode));
            assert_eq!(info.remote_certificate.as_ref(), Some(&*s.server_ecc[i].0));
            exchange_concurrently(&channel, 300).await;
            channel.close().await;
        }
    }
    // the RSA policies of the same server still work
    let rsa = client_config(
        server.addr,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
        Some(&s.client),
        Some(&s.server),
    );
    let channel = ClientChannel::connect(rsa).await.unwrap();
    exchange_concurrently(&channel, 50).await;
    channel.close().await;
    assert!(server.accept_errors.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ecc_token_renewal_while_traffic_flows() {
    let s = setup();
    let mut config = ecc_server_config(&s);
    config.min_token_lifetime = Duration::from_millis(1000);
    config.max_token_lifetime = Duration::from_millis(1500);
    let server = start_server(config).await;
    for i in 0..ECC.len() {
        let channel = ClientChannel::connect(ecc_client_config(
            server.addr,
            &s,
            i,
            MessageSecurityMode::SignAndEncrypt,
        ))
        .await
        .unwrap();
        // 3 lifetimes: without renewal (new ECDH exchange each time) the server would close
        let start = std::time::Instant::now();
        let mut n = 0;
        while start.elapsed() < Duration::from_millis(4500) {
            exchange_concurrently(&channel, 5).await;
            n += 1;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(n > 20);
        assert!(channel.is_connected());
        channel.close().await;
    }
    assert!(server.channel_errors.lock().unwrap().is_empty());
}

#[tokio::test]
async fn ecc_refusals() {
    let s = setup();
    // server without ECC certificates
    let mut config = server_config(Some(&s.server));
    config.allowed = ecc_allowed();
    let server = start_server(config).await;
    let err = ClientChannel::connect(ecc_client_config(server.addr, &s, 0, MessageSecurityMode::Sign))
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_SECURITY_POLICY_REJECTED);

    // ECC policy not allowed
    let mut config = ecc_server_config(&s);
    config.allowed = all_allowed();
    let server = start_server(config).await;
    let err = ClientChannel::connect(ecc_client_config(server.addr, &s, 1, MessageSecurityMode::Sign))
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_SECURITY_POLICY_REJECTED);

    // RSA client certificate with an ECC policy: refused before connecting
    let server = start_server(ecc_server_config(&s)).await;
    let mut cc = ecc_client_config(server.addr, &s, 0, MessageSecurityMode::Sign);
    cc.security.certificate = Some(s.client.cert.clone());
    cc.security.private_key = Some(s.client.key.clone());
    let err = ClientChannel::connect(cc).await.unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_CONFIGURATION_ERROR);

    // P-256 client certificate with ECC_nistP384
    let mut cc = ecc_client_config(server.addr, &s, 1, MessageSecurityMode::Sign);
    cc.security.certificate = Some(s.client_ecc[0].0.clone());
    cc.security.private_key = Some(s.client_ecc[0].1.clone());
    let err = ClientChannel::connect(cc).await.unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_CONFIGURATION_ERROR);

    // untrusted ECC client certificate
    let stranger = ecc_identity("stranger", EccCurve::NistP256);
    let mut cc = ecc_client_config(server.addr, &s, 0, MessageSecurityMode::SignAndEncrypt);
    cc.security.certificate = Some(stranger.0.clone());
    cc.security.private_key = Some(stranger.1.clone());
    let err = ClientChannel::connect(cc).await.unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_CERTIFICATE_UNTRUSTED);
}

fn ecc_open_request(nonce: Vec<u8>, mode: opcua_rs_types::MessageSecurityMode) -> Vec<u8> {
    let request = ServiceRequest::OpenSecureChannel(Box::new(OpenSecureChannelRequest {
        request_header: RequestHeader::new(NodeId::NULL, 1, 10_000),
        client_protocol_version: 0,
        request_type: SecurityTokenRequestType::Issue,
        security_mode: mode,
        client_nonce: ByteString::from(nonce),
        requested_lifetime: 60_000,
    }));
    let mut body = Vec::new();
    request.encode_with_type_id(&mut body).unwrap();
    body
}

async fn raw_hello(stream: &mut TcpStream) {
    let hello = opcua_rs_transport::HelloMessage {
        protocol_version: 0,
        receive_buffer_size: 65536,
        send_buffer_size: 65536,
        max_message_size: 0,
        max_chunk_count: 0,
        endpoint_url: "opc.tcp://localhost".into(),
    };
    stream.write_all(&hello.encode().unwrap()).await.unwrap();
    let mut ack = [0u8; 28];
    stream.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack[..4], b"ACKF");
}

/// A client nonce that is not a point of the curve gets `BadNonceInvalid`; a nonce of the
/// wrong length too.
#[tokio::test]
async fn ecc_invalid_ephemeral_key_rejected() {
    let s = setup();
    let server = start_server(ecc_server_config(&s)).await;
    let (cert, key) = s.client_ecc[0].clone();
    for nonce in [vec![0x11u8; 64], vec![0u8; 64], vec![7u8; 32]] {
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        raw_hello(&mut stream).await;
        let body = ecc_open_request(nonce, opcua_rs_types::MessageSecurityMode::SignAndEncrypt);
        let chunk = seal_asymmetric(
            &AsymmetricSeal {
                channel_id: 0,
                sequence_number: 0,
                request_id: 1,
                policy: SecurityPolicy::EccNistP256,
                sender_certificate: Some(&cert),
                sender_key: Some(&key),
                receiver_certificate: Some(&s.server_ecc[0].0),
            },
            &body,
            65536,
        )
        .unwrap();
        stream.write_all(&chunk).await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..4], b"ERRF");
        let err = opcua_rs_transport::ErrorMessage::decode(&buf[8..]).unwrap();
        assert_eq!(err.error, StatusCode::BAD_NONCE_INVALID, "{}", err.reason);
    }
}

#[test]
fn ecc_opn_chunk_round_trip_and_tampering() {
    for (policy, curve) in ECC {
        let client = ecc_identity("ecc-client", curve);
        let server = ecc_identity("ecc-server", curve);
        let body = ecc_open_request(
            vec![1; policy.nonce_length()],
            opcua_rs_types::MessageSecurityMode::Sign,
        );
        let seal = AsymmetricSeal {
            channel_id: 0,
            sequence_number: 0,
            request_id: 7,
            policy,
            sender_certificate: Some(&client.0),
            sender_key: Some(&client.1),
            receiver_certificate: Some(&server.0),
        };
        let chunk = seal_asymmetric(&seal, &body, 65536).unwrap();
        let (header, header_len) =
            AsymmetricSecurityHeader::decode(&chunk[SECURE_MESSAGE_HEADER_SIZE..]).unwrap();
        assert_eq!(header.security_policy_uri, policy.uri());
        assert_eq!(
            header.receiver_certificate_thumbprint.as_deref(),
            Some(&server.0.thumbprint()[..])
        );
        let total = SECURE_MESSAGE_HEADER_SIZE + header_len;
        let sig = AsymmetricSizes::new(policy, curve.bits(), curve.bits()).signature;
        assert_eq!(sig, curve.signature_size());
        // not encrypted: header | sequence header | body | signature
        assert_eq!(chunk.len(), total + 8 + body.len() + sig);
        assert_eq!(&chunk[total + 8..total + 8 + body.len()], &body[..]);
        let opened =
            open_asymmetric(BytesMut::from(&chunk[..]), total, policy, None, Some(&client.0)).unwrap();
        assert_eq!((opened.sequence_number, opened.request_id), (0, 7));
        assert_eq!(&opened.body[..], &body[..]);
        let z = open_asymmetric_zeroizing(
            BytesMut::from(&chunk[..]),
            total,
            policy,
            Some(&server.1),
            Some(&client.0),
        )
        .unwrap();
        assert_eq!(&z.body[..], &body[..]);
        // every byte is signed
        for j in (0..chunk.len()).step_by(7) {
            let mut t = BytesMut::from(&chunk[..]);
            t[j] ^= 0x01;
            assert!(
                open_asymmetric(t, total, policy, None, Some(&client.0)).is_err(),
                "{policy} byte {j}"
            );
        }
        // wrong sender certificate, truncated
        assert!(open_asymmetric(BytesMut::from(&chunk[..]), total, policy, None, Some(&server.0)).is_err());
        assert!(
            open_asymmetric(
                BytesMut::from(&chunk[..total + 10]),
                total,
                policy,
                None,
                Some(&client.0)
            )
            .is_err()
        );
        // chunk limit
        assert!(seal_asymmetric(&seal, &body, chunk.len() - 1).is_err());
    }
}

/// A-01: a channel without a bound session is closed after `session_bind_timeout`.
#[tokio::test]
async fn channel_without_session_is_closed() {
    let mut config = server_config(None);
    config.session_bind_timeout = Some(Duration::from_millis(300));
    let server = start_server(config).await;
    let cc = client_config(
        server.addr,
        SecurityPolicy::None,
        MessageSecurityMode::None,
        None,
        None,
    );
    let channel = ClientChannel::connect(cc).await.unwrap();
    // requests do not bind a session
    channel.send(read_request(1, 1)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(!channel.is_connected());
    assert_eq!(
        channel.close_reason().map(|(c, _)| c),
        Some(StatusCode::BAD_TIMEOUT)
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        *server.channel_errors.lock().unwrap(),
        vec![StatusCode::BAD_TIMEOUT]
    );
}

/// A-01: a bound session keeps the channel open; unbinding restarts the timeout.
#[tokio::test]
async fn bound_session_keeps_channel_open() {
    let mut config = server_config(None);
    config.session_bind_timeout = Some(Duration::from_millis(300));
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let channel = accept(stream, config).await.unwrap();
        let (mut rx, tx) = channel.split();
        assert!(!tx.is_session_bound());
        assert!(tx.local_certificate().is_none());
        while let Some(Ok(req)) = rx.recv().await {
            // handle 1: "ActivateSession" binds, handle 2: "CloseSession" unbinds
            match req.request.request_handle() {
                1 => tx.mark_session_bound(),
                2 => tx.set_session_bound(false),
                _ => {}
            }
            tx.send(req.request_id, respond(&req.request)).await.unwrap();
        }
        tx.is_session_bound()
    });
    let cc = client_config(addr, SecurityPolicy::None, MessageSecurityMode::None, None, None);
    let channel = ClientChannel::connect(cc).await.unwrap();
    channel.send(read_request(1, 1)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(channel.is_connected());
    channel.send(read_request(2, 1)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(channel.is_connected());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!channel.is_connected());
    assert_eq!(
        channel.close_reason().map(|(c, _)| c),
        Some(StatusCode::BAD_TIMEOUT)
    );
    assert!(!server.await.unwrap());
}

/// `idle_timeout`: a silent channel is closed, an active one is not.
#[tokio::test]
async fn idle_channel_is_closed() {
    let mut config = server_config(None);
    config.session_bind_timeout = None;
    config.idle_timeout = Some(Duration::from_millis(300));
    let server = start_server(config).await;
    let cc = client_config(
        server.addr,
        SecurityPolicy::None,
        MessageSecurityMode::None,
        None,
        None,
    );
    let channel = ClientChannel::connect(cc.clone()).await.unwrap();
    for i in 0..10 {
        channel.send(read_request(i, 1)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(channel.is_connected());
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(!channel.is_connected());
    assert_eq!(
        channel.close_reason().map(|(c, _)| c),
        Some(StatusCode::BAD_TIMEOUT)
    );
}

/// The default is 30 s, and `None` disables the check.
#[tokio::test]
async fn session_bind_timeout_defaults() {
    assert_eq!(
        ServerChannelConfig::default().session_bind_timeout,
        Some(Duration::from_secs(30))
    );
    let mut config = server_config(None);
    config.session_bind_timeout = None;
    let server = start_server(config).await;
    let cc = client_config(
        server.addr,
        SecurityPolicy::None,
        MessageSecurityMode::None,
        None,
        None,
    );
    let channel = ClientChannel::connect(cc).await.unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    channel.send(read_request(1, 1)).await.unwrap();
    channel.close().await;
}

/// PKI holding one RSA and one ECC own certificate feeds a server config.
#[tokio::test]
async fn pki_identities_feed_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let pki = Arc::new(CertificateManager::new(dir.path(), PkiOptions::default()).unwrap());
    let mut params = OwnCertificateParams::new("urn:localhost:opcua-rs:pki-server", "pki server");
    params.dns_names = vec!["localhost".into()];
    let ids = pki
        .ensure_own_certificates(
            &params,
            &[SecurityPolicy::Basic256Sha256, SecurityPolicy::EccNistP256],
        )
        .unwrap();
    let mut ids = ids.into_iter().map(|(c, k)| (Arc::new(c), Arc::new(k)));
    let (rsa_c, rsa_k) = ids.next().unwrap();
    let ecc = ids.next().unwrap();
    let client = ecc_identity("ecc-client", EccCurve::NistP256);
    pki.trust(&client.0).unwrap();
    let config = ServerChannelConfig {
        certificate: Some(rsa_c),
        private_key: Some(rsa_k),
        additional_certificates: vec![ecc.clone()],
        certificate_manager: Some(pki),
        allowed: vec![(SecurityPolicy::EccNistP256, MessageSecurityMode::SignAndEncrypt)],
        ..Default::default()
    };
    let server = start_server(config).await;
    let mut cc = ClientChannelConfig::new(
        format!("opc.tcp://localhost:{}", server.addr.port()),
        ChannelSecurity::new(
            SecurityPolicy::EccNistP256,
            MessageSecurityMode::SignAndEncrypt,
            client.0.clone(),
            client.1.clone(),
        ),
    );
    cc.server_certificate = Some((*ecc.0).clone());
    let channel = ClientChannel::connect(cc).await.unwrap();
    exchange_concurrently(&channel, 20).await;
    channel.close().await;
}
