//! The client facing an attacker on the network who changes the answers of GetEndpoints (they
//! are not authenticated) or takes the place of the server when the connection is lost.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use opcua_rs::client::{
    Client, ClientBuilder, ClientError, ClientResult, IdentityToken, ReconnectPolicy, Session,
};
use opcua_rs::crypto::{MessageSecurityMode, SecurityPolicy};
use opcua_rs::secure_channel::{ServerChannelConfig, accept};
use opcua_rs::server::{PkiOptions, Server, ServerHandle, UserStore, hash_password};
use opcua_rs::types::*;
use parking_lot::Mutex;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const NONE: (SecurityPolicy, MessageSecurityMode) = (SecurityPolicy::None, MessageSecurityMode::None);
const SIGN: (SecurityPolicy, MessageSecurityMode) =
    (SecurityPolicy::Basic256Sha256, MessageSecurityMode::Sign);
const ENCRYPT: (SecurityPolicy, MessageSecurityMode) = (
    SecurityPolicy::Basic256Sha256,
    MessageSecurityMode::SignAndEncrypt,
);

/// The None endpoint is always there: GetEndpoints needs it.
async fn server(dir: &Path, uri: &str, security: &[(SecurityPolicy, MessageSecurityMode)]) -> ServerHandle {
    let users = UserStore::from_hashes([("user1", hash_password("secret").unwrap())]);
    let b = Server::builder()
        .application_uri(uri)
        .endpoint_url("opc.tcp://127.0.0.1:0")
        .advertised_host("localhost")
        .security(NONE.0, NONE.1)
        .pki_dir(dir)
        .pki_options(PkiOptions {
            auto_accept_unknown: true,
            ..Default::default()
        })
        .allow_anonymous(true)
        .users(users);
    let b = security.iter().fold(b, |b, (p, m)| b.security(*p, *m));
    b.build().unwrap().start().await.unwrap()
}

type Tamper = fn(&mut Vec<EndpointDescription>);

struct Target {
    url: String,
    tamper: Tamper,
    /// Cancelled to cut the connections.
    alive: CancellationToken,
}

/// Between the client and the server. The client opens connections two by two: the first one of
/// each pair, for GetEndpoints, is answered here; the second one is relayed.
struct Attacker {
    url: String,
}

fn authority(url: &str) -> String {
    let rest = url.strip_prefix("opc.tcp://").unwrap();
    rest.split('/').next().unwrap().to_owned()
}

async fn answer(stream: TcpStream, url: String, tamper: Tamper) {
    let config = Arc::new(ServerChannelConfig {
        allowed: vec![NONE],
        ..Default::default()
    });
    let Ok(channel) = accept(stream, config).await else {
        return;
    };
    let (mut requests, responses) = channel.split();
    while let Some(Ok(r)) = requests.recv().await {
        let discovery = Client::builder().build().unwrap();
        let mut endpoints = discovery.get_endpoints(&url).await.unwrap_or_default();
        tamper(&mut endpoints);
        let response = GetEndpointsResponse {
            response_header: ResponseHeader::new(r.request.request_header(), StatusCode::GOOD),
            endpoints: Some(endpoints),
        };
        let _ = responses.send(r.request_id, response.into()).await;
    }
}

impl Attacker {
    async fn start(server: &ServerHandle, tamper: Tamper) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("opc.tcp://localhost:{}", listener.local_addr().unwrap().port());
        let target = Arc::new(Mutex::new(Target {
            url: server.endpoint_url(),
            tamper,
            alive: CancellationToken::new(),
        }));
        let shared = target;
        tokio::spawn(async move {
            let mut discovery = false;
            while let Ok((mut stream, _)) = listener.accept().await {
                discovery = !discovery;
                let (url, tamper, alive) = {
                    let t = shared.lock();
                    (t.url.clone(), t.tamper, t.alive.clone())
                };
                if discovery {
                    tokio::spawn(answer(stream, url, tamper));
                    continue;
                }
                tokio::spawn(async move {
                    let Ok(mut real) = TcpStream::connect(authority(&url)).await else {
                        return;
                    };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut stream, &mut real) => {}
                        () = alive.cancelled() => {}
                    }
                });
            }
        });
        Self { url }
    }
}

fn client(dir: &Path) -> ClientBuilder {
    Client::builder()
        .application_uri("urn:test:client")
        .pki_dir(dir)
        .trust_server_certificate_on_first_use(true)
        .request_timeout(Duration::from_secs(10))
        .keep_alive_interval(Duration::from_millis(100))
        .identity(IdentityToken::user_name("user1", "secret"))
        .reconnect(ReconnectPolicy {
            initial_delay: Duration::from_millis(20),
            max_delay: Duration::from_millis(50),
            max_attempts: Some(3),
        })
}

fn error(r: ClientResult<Session>) -> ClientError {
    match r {
        Ok(s) => panic!("connected with {:?}", s.security()),
        Err(e) => e,
    }
}

/// `security_auto` with a certificate never uses an endpoint without security, whatever the
/// security levels and the endpoints announced.
#[tokio::test(flavor = "multi_thread")]
async fn auto_is_never_downgraded_to_none() {
    let dir = tempfile::tempdir().unwrap();
    let s = server(&dir.path().join("server"), "urn:test:a", &[ENCRYPT]).await;
    let c = client(&dir.path().join("client"))
        .security_auto()
        .build()
        .unwrap();
    // the best endpoint is the one without security
    let a = Attacker::start(&s, |e| {
        for e in e {
            let none = e.security_policy_uri.as_str() == SecurityPolicy::None.uri();
            e.security_level = if none { 255 } else { 0 };
        }
    })
    .await;
    let session = c.connect(&a.url).await.unwrap();
    assert_eq!(session.security(), Some(ENCRYPT));
    session.close().await.unwrap();
    // it is the only one
    let a = Attacker::start(&s, |e| {
        e.retain(|e| e.security_policy_uri.as_str() == SecurityPolicy::None.uri());
    })
    .await;
    assert!(matches!(error(c.connect(&a.url).await), ClientError::Config(_)));
    s.shutdown().await;
}

/// The endpoint list of CreateSession, received on the secure channel, reveals that a better
/// endpoint was hidden.
#[tokio::test(flavor = "multi_thread")]
async fn auto_is_never_downgraded_to_sign() {
    let dir = tempfile::tempdir().unwrap();
    let s = server(&dir.path().join("server"), "urn:test:a", &[SIGN, ENCRYPT]).await;
    let c = client(&dir.path().join("client"))
        .security_auto()
        .build()
        .unwrap();
    let honest = Attacker::start(&s, |_| {}).await;
    let session = c.connect(&honest.url).await.unwrap();
    assert_eq!(session.security(), Some(ENCRYPT));
    session.close().await.unwrap();
    let hidden: Tamper =
        |e| e.retain(|e| e.security_mode != opcua_rs::types::MessageSecurityMode::SignAndEncrypt);
    let demoted: Tamper = |e| {
        for e in e {
            let encrypts = e.security_mode == opcua_rs::types::MessageSecurityMode::SignAndEncrypt;
            e.security_level = if encrypts { 0 } else { 200 };
        }
    };
    for tamper in [hidden, demoted] {
        let a = Attacker::start(&s, tamper).await;
        let e = error(c.connect(&a.url).await);
        assert_eq!(e.status_code(), StatusCode::BAD_SECURITY_CHECKS_FAILED);
    }
    // asking for Sign explicitly is not a downgrade
    let c = client(&dir.path().join("client"))
        .security(SIGN.0, SIGN.1)
        .build()
        .unwrap();
    let session = c.connect(&honest.url).await.unwrap();
    session.close().await.unwrap();
    s.shutdown().await;
}
