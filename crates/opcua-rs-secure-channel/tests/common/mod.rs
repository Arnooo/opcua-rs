//! Shared helpers of the integration tests: temporary PKIs, an echo server and a client
//! factory.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use opcua_rs_crypto::{CertificateManager, OwnCertificateParams, PkiOptions, create_self_signed_certificate};
use opcua_rs_secure_channel::*;
use opcua_rs_types::{
    DataValue, GetEndpointsResponse, NodeId, ReadRequest, ReadResponse, ReadValueId, RequestHeader,
    ResponseHeader, Variant,
};
use tokio::net::TcpListener;

pub use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy};

/// A certificate, its key and a PKI folder.
pub struct Pki {
    pub dir: tempfile::TempDir,
    pub manager: Arc<CertificateManager>,
    pub cert: Arc<Certificate>,
    pub key: Arc<PrivateKey>,
}

/// Generated certificates are cached per (name, key size) to keep the tests fast.
fn identity(name: &str, bits: usize) -> (Arc<Certificate>, Arc<PrivateKey>) {
    type Cache = Mutex<Vec<(String, usize, Arc<Certificate>, Arc<PrivateKey>)>>;
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(Vec::new()));
    if let Some((_, _, c, k)) = cache
        .lock()
        .unwrap()
        .iter()
        .find(|(n, b, _, _)| n == name && *b == bits)
    {
        return (c.clone(), k.clone());
    }
    let mut p = OwnCertificateParams::new(format!("urn:localhost:opcua-rs:{name}"), name);
    p.dns_names = vec!["localhost".into()];
    p.ip_addresses = vec!["127.0.0.1".parse().unwrap()];
    p.key_bits = bits;
    let (cert, key) = create_self_signed_certificate(&p).unwrap();
    let (cert, key) = (Arc::new(cert), Arc::new(key));
    cache
        .lock()
        .unwrap()
        .push((name.to_owned(), bits, cert.clone(), key.clone()));
    (cert, key)
}

pub fn pki(name: &str, bits: usize) -> Pki {
    let dir = tempfile::tempdir().unwrap();
    let manager = Arc::new(CertificateManager::new(dir.path(), PkiOptions::default()).unwrap());
    let (cert, key) = identity(name, bits);
    Pki {
        dir,
        manager,
        cert,
        key,
    }
}

/// Server and client PKIs trusting each other.
pub fn trusted_pair(server_bits: usize, client_bits: usize) -> (Pki, Pki) {
    let server = pki("server", server_bits);
    let client = pki("client", client_bits);
    server.manager.trust(&client.cert).unwrap();
    client.manager.trust(&server.cert).unwrap();
    (server, client)
}

pub const SECURE: [(SecurityPolicy, MessageSecurityMode); 6] = [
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

pub fn all_allowed() -> Vec<(SecurityPolicy, MessageSecurityMode)> {
    let mut v = vec![(SecurityPolicy::None, MessageSecurityMode::None)];
    v.extend(SECURE);
    v
}

pub fn server_config(server: Option<&Pki>) -> ServerChannelConfig {
    ServerChannelConfig {
        certificate: server.map(|p| p.cert.clone()),
        private_key: server.map(|p| p.key.clone()),
        certificate_manager: server.map(|p| p.manager.clone()),
        allowed: all_allowed(),
        ..Default::default()
    }
}

pub fn client_config(
    addr: SocketAddr,
    policy: SecurityPolicy,
    mode: MessageSecurityMode,
    client: Option<&Pki>,
    server: Option<&Pki>,
) -> ClientChannelConfig {
    let security = match client {
        Some(c) if !policy.is_none() => ChannelSecurity::new(policy, mode, c.cert.clone(), c.key.clone()),
        _ => ChannelSecurity::none(),
    };
    let mut config = ClientChannelConfig::new(format!("opc.tcp://localhost:{}/test", addr.port()), security);
    config.server_certificate = server.map(|s| (*s.cert).clone());
    config.certificate_manager = client.map(|c| c.manager.clone());
    config.request_timeout = Duration::from_secs(20);
    config
}

/// Echo semantics of the test server:
/// * Read → ReadResponse with `results[i] = UInt32(i)`, answered after a short delay for
///   odd request handles (out of order responses);
/// * Write → ReadResponse whose results are the written values (echo of the payload);
/// * GetEndpoints → empty GetEndpointsResponse;
/// * anything else → ServiceFault BadServiceUnsupported.
pub fn respond(request: &ServiceRequest) -> ServiceResponse {
    let header = request.request_header();
    match request {
        ServiceRequest::Read(r) => ReadResponse {
            response_header: ResponseHeader::new(header, StatusCode::GOOD),
            results: Some(
                (0..r.nodes_to_read.as_ref().map_or(0, Vec::len))
                    .map(|i| DataValue::new(Variant::from(i as u32)))
                    .collect(),
            ),
            diagnostic_infos: None,
        }
        .into(),
        ServiceRequest::Write(w) => ReadResponse {
            response_header: ResponseHeader::new(header, StatusCode::GOOD),
            results: Some(
                w.nodes_to_write
                    .iter()
                    .flatten()
                    .map(|n| n.value.clone())
                    .collect(),
            ),
            diagnostic_infos: None,
        }
        .into(),
        ServiceRequest::GetEndpoints(_) => GetEndpointsResponse {
            response_header: ResponseHeader::new(header, StatusCode::GOOD),
            endpoints: Some(vec![]),
        }
        .into(),
        _ => ServiceResponse::fault(header, StatusCode::BAD_SERVICE_UNSUPPORTED),
    }
}

/// Running echo server; failed `accept`s are recorded.
pub struct TestServer {
    pub addr: SocketAddr,
    pub accept_errors: Arc<Mutex<Vec<StatusCode>>>,
    pub channel_errors: Arc<Mutex<Vec<StatusCode>>>,
}

pub async fn start_server(config: ServerChannelConfig) -> TestServer {
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_errors = Arc::new(Mutex::new(Vec::new()));
    let channel_errors = Arc::new(Mutex::new(Vec::new()));
    let (ae, ce) = (accept_errors.clone(), channel_errors.clone());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let config = config.clone();
            let (ae, ce) = (ae.clone(), ce.clone());
            tokio::spawn(async move {
                let channel = match accept(stream, config).await {
                    Ok(c) => c,
                    Err(e) => {
                        ae.lock().unwrap().push(e.status_code());
                        return;
                    }
                };
                let (mut requests, responses) = channel.split();
                while let Some(item) = requests.recv().await {
                    let req = match item {
                        Ok(r) => r,
                        Err(e) => {
                            ce.lock().unwrap().push(e.status_code());
                            break;
                        }
                    };
                    let responses = responses.clone();
                    tokio::spawn(async move {
                        if req.request.request_handle() % 2 == 1 {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        let _ = responses.send(req.request_id, respond(&req.request)).await;
                    });
                }
            });
        }
    });
    TestServer {
        addr,
        accept_errors,
        channel_errors,
    }
}

pub fn read_request(handle: u32, nodes: usize) -> ServiceRequest {
    ReadRequest {
        request_header: RequestHeader::new(NodeId::NULL, handle, 20_000),
        nodes_to_read: Some(
            (0..nodes)
                .map(|i| ReadValueId::value_of(NodeId::numeric(1, i as u32)))
                .collect(),
        ),
        ..Default::default()
    }
    .into()
}

/// Sends `n` Read requests concurrently and checks every response.
pub async fn exchange_concurrently(channel: &ClientChannel, n: u32) {
    let mut tasks = Vec::new();
    for handle in 1..=n {
        let channel = channel.clone();
        tasks.push(tokio::spawn(async move {
            let nodes = (handle % 7) as usize;
            let resp = channel.send(read_request(handle, nodes)).await.unwrap();
            assert_eq!(resp.request_handle(), handle);
            let ServiceResponse::Read(r) = resp else {
                panic!("unexpected response {}", resp.type_name())
            };
            assert_eq!(r.results.map_or(0, |v| v.len()), nodes);
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
}
