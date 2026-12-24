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
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use opcua_rs::client::{
    Client, ClientBuilder, ClientError, ClientResult, IdentityToken, MonitoredItemRequest, ReconnectPolicy,
    Session, SessionEvent,
};
use opcua_rs::crypto::{
    MessageSecurityMode, OwnCertificateParams, SecurityPolicy, create_self_signed_certificate,
};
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
    target: Arc<Mutex<Target>>,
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
        let shared = target.clone();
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
        Self { url, target }
    }

    /// Cuts the connections and leads the next ones to `server`.
    fn divert(&self, server: &ServerHandle) {
        let mut t = self.target.lock();
        t.url = server.endpoint_url();
        std::mem::take(&mut t.alive).cancel();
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

/// `true` when the session reconnects, `false` when it gives up.
async fn reconnects(rx: &mut tokio::sync::broadcast::Receiver<SessionEvent>) -> bool {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match rx.recv().await {
                Ok(SessionEvent::Reconnected { .. }) => return true,
                Ok(SessionEvent::Closed) | Err(_) => return false,
                _ => {}
            }
        }
    })
    .await
    .unwrap()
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

/// "First use" ends with the first connection: another certificate for the same server is refused
/// when the session reconnects, so the password is not sent to it.
#[tokio::test(flavor = "multi_thread")]
async fn first_use_does_not_apply_to_reconnections() {
    let dir = tempfile::tempdir().unwrap();
    let real = server(&dir.path().join("real"), "urn:test:a", &[ENCRYPT]).await;
    let fake = server(&dir.path().join("fake"), "urn:test:a", &[ENCRYPT]).await;
    let c = client(&dir.path().join("client"))
        .security(ENCRYPT.0, ENCRYPT.1)
        .build()
        .unwrap();
    let a = Attacker::start(&real, |_| {}).await;
    let session = c.connect(&a.url).await.unwrap();
    let mut events = session.state_events();
    // the same server: the session reconnects
    a.divert(&real);
    assert!(reconnects(&mut events).await);
    // another one
    a.divert(&fake);
    assert!(!reconnects(&mut events).await, "reconnected to another server");
    let pki = c.certificate_manager().unwrap();
    assert!(!pki.is_trusted(fake.certificate().as_ref().unwrap()));
    real.shutdown().await;
    fake.shutdown().await;
}

/// A session stays with the application it was opened with, even when the other one is trusted.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_stays_with_its_server() {
    let dir = tempfile::tempdir().unwrap();
    let a_server = server(&dir.path().join("a"), "urn:test:a", &[ENCRYPT]).await;
    let b_server = server(&dir.path().join("b"), "urn:test:b", &[ENCRYPT]).await;
    let c = client(&dir.path().join("client"))
        .security(ENCRYPT.0, ENCRYPT.1)
        .build()
        .unwrap();
    // both are known
    let direct = c.connect(&b_server.endpoint_url()).await.unwrap();
    direct.close().await.unwrap();
    let a = Attacker::start(&a_server, |_| {}).await;
    let session = c.connect(&a.url).await.unwrap();
    let mut events = session.state_events();
    a.divert(&b_server);
    assert!(!reconnects(&mut events).await, "reconnected to another server");
    a_server.shutdown().await;
    b_server.shutdown().await;
}

/// An application that checked the security of its session (to send a private key, for instance)
/// can rely on it after a reconnection.
#[tokio::test(flavor = "multi_thread")]
async fn reconnection_keeps_the_encryption() {
    let dir = tempfile::tempdir().unwrap();
    let pki = dir.path().join("server");
    let strong = server(&pki, "urn:test:a", &[SIGN, ENCRYPT]).await;
    let c = client(&dir.path().join("client"))
        .security_auto()
        .build()
        .unwrap();
    let a = Attacker::start(&strong, |_| {}).await;
    let session = c.connect(&a.url).await.unwrap();
    assert_eq!(session.security(), Some(ENCRYPT));
    let mut events = session.state_events();
    // the same server, configured differently
    let weak = server(&pki, "urn:test:a", &[SIGN]).await;
    a.divert(&weak);
    assert!(
        !reconnects(&mut events).await,
        "reconnected with {:?}",
        session.security()
    );
    strong.shutdown().await;
    weak.shutdown().await;
}

/// A certificate refused for another reason than its trust does not stay trusted.
#[tokio::test(flavor = "multi_thread")]
async fn first_use_of_a_refused_certificate() {
    let dir = tempfile::tempdir().unwrap();
    // made for no host name
    let params = OwnCertificateParams::new("urn:test:a", "a");
    let (certificate, key) = create_self_signed_certificate(&params).unwrap();
    let s = Server::builder()
        .application_uri("urn:test:a")
        .endpoint_url("opc.tcp://127.0.0.1:0")
        .security(NONE.0, NONE.1)
        .security(ENCRYPT.0, ENCRYPT.1)
        .pki_dir(dir.path().join("server"))
        .certificate(certificate, key)
        .allow_anonymous(true)
        .build()
        .unwrap();
    let s = s.start().await.unwrap();
    let c = client(&dir.path().join("client"))
        .security(ENCRYPT.0, ENCRYPT.1)
        .identity(IdentityToken::Anonymous)
        .build()
        .unwrap();
    let e = error(c.connect(&s.endpoint_url()).await);
    assert_eq!(e.status_code(), StatusCode::BAD_CERTIFICATE_HOST_NAME_INVALID);
    let pki = c.certificate_manager().unwrap();
    assert!(pki.trusted_certificates().is_empty());
    s.shutdown().await;
}

/// A server made of one function; `None` leaves the request without answer. Sessions work, without
/// security.
async fn scripted(
    handler: impl Fn(&ServiceRequest) -> Option<ServiceResponse> + Send + Sync + 'static,
) -> Session {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("opc.tcp://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let handler = Arc::new(handler);
    let endpoint = EndpointDescription {
        endpoint_url: url.as_str().into(),
        security_mode: opcua_rs::types::MessageSecurityMode::None,
        security_policy_uri: SecurityPolicy::None.uri().into(),
        user_identity_tokens: Some(vec![UserTokenPolicy::default()]),
        ..Default::default()
    };
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (handler, endpoint) = (handler.clone(), endpoint.clone());
            tokio::spawn(async move {
                let config = ServerChannelConfig {
                    allowed: vec![NONE],
                    ..Default::default()
                };
                let (mut requests, responses) = accept(stream, Arc::new(config)).await.unwrap().split();
                while let Some(Ok(r)) = requests.recv().await {
                    let mut response = match &r.request {
                        ServiceRequest::GetEndpoints(_) => GetEndpointsResponse {
                            endpoints: Some(vec![endpoint.clone()]),
                            ..Default::default()
                        }
                        .into(),
                        ServiceRequest::CreateSession(_) => CreateSessionResponse {
                            revised_session_timeout: 60_000.0,
                            ..Default::default()
                        }
                        .into(),
                        ServiceRequest::ActivateSession(_) => ActivateSessionResponse::default().into(),
                        other => match handler(other) {
                            Some(r) => r,
                            None => continue,
                        },
                    };
                    response.response_header_mut().request_handle = r.request.request_header().request_handle;
                    let _ = responses.send(r.request_id, response).await;
                }
            });
        }
    });
    Client::builder()
        .request_timeout(Duration::from_secs(5))
        .max_browse_references(1_000)
        .reconnect(ReconnectPolicy::disabled())
        .build()
        .unwrap()
        .connect(&url)
        .await
        .unwrap()
}

fn publish(subscription_id: u32, sequence_number: u32, data: Vec<ExtensionObject>) -> ServiceResponse {
    PublishResponse {
        subscription_id,
        notification_message: NotificationMessage {
            sequence_number,
            notification_data: Some(data),
            ..Default::default()
        },
        ..Default::default()
    }
    .into()
}

/// One message with many status changes does not make the client create as many subscriptions, and
/// a server closing every subscription at once does not make it loop.
#[tokio::test(flavor = "multi_thread")]
async fn subscriptions_are_not_recreated_in_a_loop() {
    let created = Arc::new(AtomicU32::new(0));
    let published = Arc::new(AtomicU32::new(0));
    let (c, p) = (created.clone(), published.clone());
    let session = scripted(move |r| match r {
        ServiceRequest::CreateSubscription(_) => Some(
            CreateSubscriptionResponse {
                subscription_id: c.fetch_add(1, Ordering::SeqCst) + 1,
                revised_publishing_interval: 1000.0,
                revised_lifetime_count: 1000,
                revised_max_keep_alive_count: 100,
                ..Default::default()
            }
            .into(),
        ),
        ServiceRequest::Publish(_) => {
            let id = c.load(Ordering::SeqCst);
            // one answer for each subscription
            if p.swap(id, Ordering::SeqCst) == id {
                return None;
            }
            let closed = StatusChangeNotification {
                status: StatusCode::BAD_TIMEOUT,
                ..Default::default()
            };
            Some(publish(id, 1, vec![ExtensionObject::from_value(closed); 200]))
        }
        _ => None,
    })
    .await;
    let subscription = session.create_subscription(Default::default()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    let n = created.load(Ordering::SeqCst);
    assert!((2..=5).contains(&n), "{n} subscriptions created");
    assert!(subscription.stats().recreated >= 1);
}

/// The values waiting in a stream are bounded in size too, not only in number.
#[tokio::test(flavor = "multi_thread")]
async fn waiting_values_are_bounded_in_size() {
    let sequence = AtomicU32::new(0);
    let value = DataValue::new(Variant::from(ByteString::from(vec![0u8; 1024 * 1024])));
    let session = scripted(move |r| match r {
        ServiceRequest::CreateSubscription(_) => Some(
            CreateSubscriptionResponse {
                subscription_id: 1,
                revised_publishing_interval: 1000.0,
                revised_lifetime_count: 1000,
                revised_max_keep_alive_count: 100,
                ..Default::default()
            }
            .into(),
        ),
        ServiceRequest::CreateMonitoredItems(_) => Some(
            CreateMonitoredItemsResponse {
                results: Some(vec![MonitoredItemCreateResult::default()]),
                ..Default::default()
            }
            .into(),
        ),
        ServiceRequest::Publish(_) => {
            let n = sequence.fetch_add(1, Ordering::SeqCst) + 1;
            let item = |client_handle| MonitoredItemNotification {
                client_handle,
                value: value.clone(),
            };
            let changes = DataChangeNotification {
                monitored_items: Some(vec![item(1); 4]),
                ..Default::default()
            };
            (n <= 30).then(|| publish(1, n, vec![ExtensionObject::from_value(changes)]))
        }
        _ => None,
    })
    .await;
    let subscription = session.create_subscription(Default::default()).await.unwrap();
    let mut items = subscription
        .monitor(vec![MonitoredItemRequest::value(VariableId::Server_ServerStatus)])
        .await
        .unwrap();
    // 120 MiB sent, never read
    tokio::time::timeout(Duration::from_secs(20), async {
        while subscription.stats().data_changes < 120 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let mut kept = 0;
    while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(200), items.recv()).await {
        kept += 1;
    }
    assert!((1..=64).contains(&kept), "{kept} MiB kept");
}

/// Browse follows the continuation points up to a number of references, and to a size.
#[tokio::test(flavor = "multi_thread")]
async fn browse_is_bounded_in_size() {
    let page = BrowseResult {
        continuation_point: ByteString::from(vec![1]),
        references: Some(vec![ReferenceDescription {
            browse_name: QualifiedName::new(0, "n".repeat(60_000)),
            ..Default::default()
        }]),
        ..Default::default()
    };
    let session = scripted(move |r| {
        let results = Some(vec![page.clone()]);
        match r {
            ServiceRequest::Browse(_) => Some(
                BrowseResponse {
                    results,
                    ..Default::default()
                }
                .into(),
            ),
            ServiceRequest::BrowseNext(_) => Some(
                BrowseNextResponse {
                    results,
                    ..Default::default()
                }
                .into(),
            ),
            _ => None,
        }
    })
    .await;
    let found = session
        .browse_children(&ObjectId::RootFolder.into())
        .await
        .unwrap();
    assert!((1..=20).contains(&found.len()), "{} references", found.len());
}

/// The data types of a server are kept in memory: they are bounded in size too.
#[tokio::test(flavor = "multi_thread")]
async fn data_types_are_bounded_in_size() {
    let requests = Arc::new(AtomicU32::new(0));
    let n = requests.clone();
    let session = scripted(move |r| {
        let n = n.fetch_add(1, Ordering::SeqCst);
        // encodings of BaseDataType, without end
        let encoding = |i: u32| ReferenceDescription {
            reference_type_id: ReferenceTypeId::HasEncoding.into(),
            browse_name: QualifiedName::new(0, "Default Binary"),
            node_id: NodeId::string(1, format!("{n}-{i}-{}", "e".repeat(60_000))).into(),
            ..Default::default()
        };
        let results = Some(vec![BrowseResult {
            continuation_point: ByteString::from(vec![1]),
            references: Some((0..100).map(encoding).collect()),
            ..Default::default()
        }]);
        match r {
            ServiceRequest::Browse(_) => Some(
                BrowseResponse {
                    results,
                    ..Default::default()
                }
                .into(),
            ),
            ServiceRequest::BrowseNext(_) => Some(
                BrowseNextResponse {
                    results,
                    ..Default::default()
                }
                .into(),
            ),
            _ => None,
        }
    })
    .await;
    let e = session.type_dictionary().await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_ENCODING_LIMITS_EXCEEDED);
    let n = requests.load(Ordering::SeqCst);
    assert!(n < 30, "{n} pages of 6 MB");
}

/// Issue 30: a subscription whose recreation failed stayed silent forever.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_recreation_is_tried_again() {
    let created = Arc::new(AtomicU32::new(0));
    let closed = Arc::new(AtomicU32::new(0));
    let deleted = Arc::new(AtomicU32::new(0));
    let (c, d) = (created.clone(), deleted.clone());
    let session = scripted(move |r| match r {
        // the second one, the first recreation, is refused
        ServiceRequest::CreateSubscription(_) => Some(match c.fetch_add(1, Ordering::SeqCst) + 1 {
            2 => ServiceResponse::fault(r.request_header(), StatusCode::BAD_TOO_MANY_SUBSCRIPTIONS),
            id => CreateSubscriptionResponse {
                subscription_id: id,
                revised_publishing_interval: 1000.0,
                revised_lifetime_count: 1000,
                revised_max_keep_alive_count: 100,
                ..Default::default()
            }
            .into(),
        }),
        ServiceRequest::Publish(_) if closed.fetch_add(1, Ordering::SeqCst) == 0 => {
            let status = StatusChangeNotification {
                status: StatusCode::BAD_TIMEOUT,
                ..Default::default()
            };
            Some(publish(1, 1, vec![ExtensionObject::from_value(status)]))
        }
        ServiceRequest::DeleteSubscriptions(r) => {
            let ids = r.subscription_ids.as_deref().unwrap_or_default();
            d.fetch_add(ids.iter().sum(), Ordering::SeqCst);
            None
        }
        _ => None,
    })
    .await;
    let subscription = session.create_subscription(Default::default()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while subscription.stats().recreated == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(subscription.id(), 3);
    assert_eq!(created.load(Ordering::SeqCst), 3);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        deleted.load(Ordering::SeqCst),
        1,
        "the one the server may still have"
    );
}
