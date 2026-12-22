//! Interoperability tests against a real node-opcua server (`tests/interop_node/`).
//!
//! Ignored by default. Start the sample server, then:
//!
//! ```text
//! OPCUA_TEST_SERVER_URL=opc.tcp://localhost:4842/UA/Server \
//!     cargo test -p opcua-rs-client --test interop_node -- --ignored --test-threads=1
//! ```
//!
//! The server restart test also needs `OPCUA_TEST_SERVER_RESTART_CMD` (a command starting
//! the sample server, e.g. `node /path/to/sample_server.mjs`; it is started with `PORT`
//! = `OPCUA_TEST_RESTART_PORT`, default 4843) and is skipped otherwise.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use opcua_rs_client::*;
use opcua_rs_types::{BrowseResultMask, ReferenceTypeId};
use tokio::io::AsyncBufReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};

fn server_url() -> Option<String> {
    let url = std::env::var("OPCUA_TEST_SERVER_URL").ok();
    if url.is_none() {
        eprintln!("OPCUA_TEST_SERVER_URL not set: skipping");
    }
    url
}

const MODES: [(SecurityPolicy, MessageSecurityMode); 3] = [
    (SecurityPolicy::None, MessageSecurityMode::None),
    (
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    ),
    (
        SecurityPolicy::Aes256Sha256RsaPss,
        MessageSecurityMode::SignAndEncrypt,
    ),
];

fn identities() -> Vec<(&'static str, IdentityToken)> {
    vec![
        ("anonymous", IdentityToken::Anonymous),
        ("user1", IdentityToken::user_name("user1", "password1")),
    ]
}

fn builder(pki: &tempfile::TempDir) -> ClientBuilder {
    Client::builder()
        .application_name("opcua-rs interop test")
        .application_uri("urn:localhost:opcua-rs:interop-test")
        .pki_dir(pki.path())
        .trust_server_certificate_on_first_use(true)
        .verify_server_host_name(false)
        .request_timeout(Duration::from_secs(10))
        .reconnect(ReconnectPolicy {
            initial_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(2),
            max_attempts: None,
        })
}

fn counter() -> NodeId {
    NodeId::string(1, "Counter")
}

async fn next_change(items: &mut MonitoredItems, secs: u64) -> DataChange {
    tokio::time::timeout(Duration::from_secs(secs), items.next())
        .await
        .expect("no data change in time")
        .expect("stream ended")
}

fn as_u32(change: &DataChange) -> u32 {
    match change.value.value {
        Some(Variant::UInt32(v)) => v,
        ref other => panic!("unexpected value {other:?}"),
    }
}

async fn wait_event(
    events: &mut broadcast::Receiver<SessionEvent>,
    secs: u64,
    pred: impl Fn(&SessionEvent) -> bool,
) -> SessionEvent {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        let ev = tokio::time::timeout_at(deadline, events.recv())
            .await
            .expect("event not received in time")
            .expect("event channel closed");
        eprintln!("event: {ev:?}");
        if pred(&ev) {
            return ev;
        }
    }
}

async fn exercise_services(session: &Session, label: &str) {
    // read
    let status = session.server_status().await.unwrap();
    assert_eq!(status.state, opcua_rs_types::ServerState::Running, "{label}");
    let namespaces = session.read_namespace_array().await.unwrap();
    assert_eq!(namespaces[0], "http://opcfoundation.org/UA/");
    let v = session.read_value(&counter()).await.unwrap();
    assert!(matches!(v.value, Some(Variant::UInt32(_))), "{label}: {v:?}");
    let attrs = session
        .read_attributes(
            &counter(),
            &[AttributeId::BrowseName, AttributeId::DataType, AttributeId::Value],
        )
        .await
        .unwrap();
    assert_eq!(attrs.len(), 3);
    assert!(matches!(&attrs[0].value, Some(Variant::QualifiedName(q)) if q.name.as_str() == "Counter"));

    // write
    let writable = NodeId::string(1, "Writable");
    let value = 1.5 + f64::from(rand_u8());
    assert_eq!(
        session.write_value(&writable, value).await.unwrap(),
        StatusCode::GOOD
    );
    assert_eq!(
        session.read_value(&writable).await.unwrap().value,
        Some(Variant::Double(value))
    );
    // write to a read-only node: operation result, not an error
    let ro = session
        .write_value(&NodeId::string(1, "Static"), 1.0f64)
        .await
        .unwrap();
    assert!(ro.is_bad(), "{label}: {ro}");

    // call
    let r = session
        .call(
            &NodeId::string(1, "MyDevice"),
            &NodeId::string(1, "Add"),
            vec![Variant::Double(2.5), Variant::Double(4.0)],
        )
        .await
        .unwrap();
    assert_eq!(r.status_code, StatusCode::GOOD);
    assert_eq!(r.output_arguments, Some(vec![Variant::Double(6.5)]));
    let bad = session
        .call(
            &NodeId::string(1, "MyDevice"),
            &NodeId::string(1, "Add"),
            vec![Variant::Double(1.0)],
        )
        .await
        .unwrap();
    assert!(bad.status_code.is_bad());

    // translate
    let state = session
        .translate_browse_path("/Objects/Server.ServerStatus.State")
        .await
        .unwrap();
    assert_eq!(state, VariableId::Server_ServerStatus_State);
    let add = session
        .translate_browse_path("/Objects/1:MyDevice.1:Add")
        .await
        .unwrap();
    assert_eq!(add, NodeId::string(1, "Add"));
    let missing = session
        .translate_browse_path("/Objects/1:NoSuchNode")
        .await
        .unwrap_err();
    assert!(missing.status_code().is_bad(), "{missing}");

    // browse with continuation points (the client asks for 7 references per node)
    let many = BrowseDescription {
        node_id: NodeId::string(1, "ManyNodes"),
        browse_direction: BrowseDirection::Forward,
        reference_type_id: ReferenceTypeId::Organizes.into(),
        include_subtypes: true,
        node_class_mask: 0,
        result_mask: BrowseResultMask::All.as_i32().unsigned_abs(),
    };
    let raw = session.browse_raw(std::slice::from_ref(&many), 7).await.unwrap();
    assert_eq!(raw[0].references.as_ref().map(Vec::len), Some(7));
    assert!(!raw[0].continuation_point.as_bytes().is_empty());
    let released = session
        .browse_next(std::slice::from_ref(&raw[0].continuation_point), true)
        .await
        .unwrap();
    assert!(released.len() <= 1);
    let all = session.browse(&many).await.unwrap();
    assert_eq!(all.len(), 50, "{label}");
    let mut names: Vec<String> = all
        .iter()
        .map(|r| r.browse_name.name.as_str().to_string())
        .collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), 50);
    let objects = session
        .browse_children(&ObjectId::ObjectsFolder.into())
        .await
        .unwrap();
    assert!(objects.iter().any(|r| r.browse_name.name.as_str() == "Server"));
    assert!(objects.iter().any(|r| r.browse_name.name.as_str() == "MyDevice"));

    // subscription receiving changes, two streams routed separately
    let sub = session
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(100),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut items = sub
        .monitor(vec![
            MonitoredItemRequest::value(counter())
                .sampling_interval(Duration::from_millis(50))
                .queue_size(10),
        ])
        .await
        .unwrap();
    assert_eq!(items.items[0].status, StatusCode::GOOD);
    let mut other = sub
        .monitor(vec![
            MonitoredItemRequest::value(NodeId::string(1, "Writable")),
            MonitoredItemRequest::value(NodeId::string(1, "NoSuchNode")),
        ])
        .await
        .unwrap();
    assert_eq!(other.items[0].status, StatusCode::GOOD);
    assert_eq!(other.items[1].status, StatusCode::BAD_NODE_ID_UNKNOWN);
    let first = next_change(&mut items, 5).await;
    let mut last = as_u32(&first);
    for _ in 0..5 {
        let c = next_change(&mut items, 5).await;
        assert_eq!(c.item, items.items[0].handle);
        let v = as_u32(&c);
        assert!(v > last, "{label}: {v} after {last}");
        last = v;
    }
    let initial = next_change(&mut other, 5).await;
    assert_eq!(initial.item, other.items[0].handle);
    assert_eq!(initial.value.value, Some(Variant::Double(value)));
    session.write_value(&writable, value + 1.0).await.unwrap();
    let changed = next_change(&mut other, 5).await;
    assert_eq!(changed.value.value, Some(Variant::Double(value + 1.0)));
    let removed = sub.unmonitor(&other.handles()).await.unwrap();
    assert_eq!(removed, vec![StatusCode::GOOD]);
    assert!(
        tokio::time::timeout(Duration::from_secs(2), other.next())
            .await
            .unwrap()
            .is_none()
    );
    let stats = sub.stats();
    assert!(stats.data_changes >= 6, "{stats:?}");
    sub.delete().await.unwrap();
    // buffered values are still delivered, then the stream ends
    tokio::time::timeout(Duration::from_secs(2), async {
        while items.next().await.is_some() {}
    })
    .await
    .unwrap();
}

fn rand_u8() -> u8 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u8::try_from(d.subsec_nanos() % 200).unwrap_or(7))
        .unwrap_or(7)
}

#[tokio::test]
#[ignore = "needs a node-opcua server (OPCUA_TEST_SERVER_URL)"]
async fn services_in_every_mode_and_identity() {
    let Some(url) = server_url() else { return };
    for (policy, mode) in MODES {
        for (name, identity) in identities() {
            let label = format!("{}/{mode:?}/{name}", policy.name());
            eprintln!("--- {label}");
            let pki = tempfile::tempdir().unwrap();
            let client = builder(&pki)
                .security(policy, mode)
                .identity(identity)
                .browse_max_references_per_node(7)
                .build()
                .unwrap();
            let session = client
                .connect(&url)
                .await
                .unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(session.security(), Some((policy, mode)));
            exercise_services(&session, &label).await;
            let mut events = session.state_events();
            session.close().await.unwrap();
            assert_eq!(events.recv().await.unwrap(), SessionEvent::Closed);
            assert!(matches!(
                session.read_value(&counter()).await,
                Err(ClientError::Closed)
            ));
        }
    }
}

#[tokio::test]
#[ignore = "needs a node-opcua server (OPCUA_TEST_SERVER_URL)"]
async fn discovery_and_security_auto() {
    let Some(url) = server_url() else { return };
    let pki = tempfile::tempdir().unwrap();
    let client = builder(&pki).security_auto().build().unwrap();
    let endpoints = client.get_endpoints(&url).await.unwrap();
    assert_eq!(endpoints.len(), 3);
    let session = client.connect(&url).await.unwrap();
    let (policy, mode) = session.security().unwrap();
    assert_eq!(mode, MessageSecurityMode::SignAndEncrypt);
    assert!(!policy.is_none());
    session.read_value(&counter()).await.unwrap();
    session.close().await.unwrap();

    // anonymous without PKI: None only
    let client = Client::builder().security_auto().build().unwrap();
    let session = client.connect(&url).await.unwrap();
    assert_eq!(
        session.security(),
        Some((SecurityPolicy::None, MessageSecurityMode::None))
    );
    session.close().await.unwrap();
}

#[tokio::test]
#[ignore = "needs a node-opcua server (OPCUA_TEST_SERVER_URL)"]
async fn untrusted_server_certificate() {
    let Some(url) = server_url() else { return };
    let pki = tempfile::tempdir().unwrap();
    let client = builder(&pki)
        .trust_server_certificate_on_first_use(false)
        .security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .build()
        .unwrap();
    let err = client.connect(&url).await.unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_CERTIFICATE_UNTRUSTED, "{err}");
    let pki_manager = client.certificate_manager().unwrap();
    let rejected = pki_manager.rejected_certificates().unwrap();
    assert_eq!(rejected.len(), 1);
    // the administrator trusts it: the connection succeeds
    pki_manager.trust(&rejected[0]).unwrap();
    let session = client.connect(&url).await.unwrap();
    session.close().await.unwrap();
    // a wrong password is refused by the server
    let client = builder(&pki)
        .security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .identity(IdentityToken::user_name("user1", "wrong"))
        .build()
        .unwrap();
    let err = client.connect(&url).await.unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_USER_ACCESS_DENIED, "{err}");
}

#[tokio::test]
#[ignore = "needs a node-opcua server (OPCUA_TEST_SERVER_URL)"]
async fn keep_alive_with_idle_subscription() {
    let Some(url) = server_url() else { return };
    let pki = tempfile::tempdir().unwrap();
    let client = builder(&pki).build().unwrap();
    let session = client.connect(&url).await.unwrap();
    let mut events = session.state_events();
    let sub = session
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(200),
            max_keep_alive_count: 3,
            lifetime_count: 30,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sub.revised_max_keep_alive_count(), 3);
    // a value that never changes: one initial notification, then keep-alives only
    let mut items = sub
        .monitor(vec![MonitoredItemRequest::value(NodeId::string(1, "Static"))])
        .await
        .unwrap();
    let initial = next_change(&mut items, 5).await;
    assert_eq!(initial.value.value, Some(Variant::Double(42.0)));
    tokio::time::sleep(Duration::from_secs(4)).await;
    let stats = sub.stats();
    eprintln!("{stats:?}");
    // keep-alive every 600 ms
    assert!(stats.keep_alives >= 4, "{stats:?}");
    assert_eq!(stats.notification_messages, 1, "{stats:?}");
    assert!(sub.since_last_message() < Duration::from_secs(1));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), items.next())
            .await
            .is_err()
    );
    // no status change, no connection event
    assert!(events.try_recv().is_err());
    // an empty subscription keeps alive too
    let empty = session
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(100),
            max_keep_alive_count: 2,
            ..Default::default()
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(empty.stats().keep_alives >= 4, "{:?}", empty.stats());
    session.close().await.unwrap();
}

/// A TCP proxy whose connections can be cut and which can refuse connections for a while.
struct Proxy {
    addr: SocketAddr,
    cut: broadcast::Sender<()>,
    blocked: watch::Sender<bool>,
}

impl Proxy {
    async fn start(upstream: String) -> Arc<Proxy> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (cut, _) = broadcast::channel(4);
        let (blocked, _) = watch::channel(false);
        let proxy = Arc::new(Proxy { addr, cut, blocked });
        let p = proxy.clone();
        tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                if *p.blocked.borrow() {
                    drop(inbound);
                    continue;
                }
                let mut cut = p.cut.subscribe();
                let upstream = upstream.clone();
                tokio::spawn(async move {
                    let Ok(mut outbound) = TcpStream::connect(upstream).await else {
                        return;
                    };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                        _ = cut.recv() => {}
                    }
                });
            }
        });
        proxy
    }

    fn url(&self, path: &str) -> String {
        format!("opc.tcp://{}{path}", self.addr)
    }

    /// Drops every connection; refuses new ones for `block`.
    async fn cut(&self, block: Duration) {
        self.blocked.send_replace(true);
        let _ = self.cut.send(());
        tokio::time::sleep(block).await;
        self.blocked.send_replace(false);
    }
}

fn host_port_path(url: &str) -> (String, String) {
    let rest = url.strip_prefix("opc.tcp://").unwrap();
    let (host_port, path) = rest.split_once('/').map_or((rest, ""), |(h, p)| (h, p));
    (host_port.replace("localhost", "127.0.0.1"), format!("/{path}"))
}

#[tokio::test]
#[ignore = "needs a node-opcua server (OPCUA_TEST_SERVER_URL)"]
async fn reconnect_after_network_cut_reactivates_session() {
    let Some(url) = server_url() else { return };
    let (upstream, path) = host_port_path(&url);
    for (policy, mode) in [MODES[0], MODES[1]] {
        let label = format!("{}/{mode:?}", policy.name());
        let proxy = Proxy::start(upstream.clone()).await;
        let pki = tempfile::tempdir().unwrap();
        let client = builder(&pki)
            .security(policy, mode)
            .identity(IdentityToken::user_name("user1", "password1"))
            .build()
            .unwrap();
        let session = client.connect(&proxy.url(&path)).await.unwrap();
        let session_id = session.session_id();
        let mut events = session.state_events();
        let sub = session
            .create_subscription(SubscriptionOptions {
                publishing_interval: Duration::from_millis(100),
                ..Default::default()
            })
            .await
            .unwrap();
        let sub_id = sub.id();
        let mut items = sub
            .monitor(vec![
                MonitoredItemRequest::value(counter())
                    .sampling_interval(Duration::from_millis(100))
                    .queue_size(100),
            ])
            .await
            .unwrap();
        let before = as_u32(&next_change(&mut items, 5).await);

        // a request in flight when the connection breaks fails with a clear error, or
        // succeeds after the reconnection
        let s2 = session.clone();
        let in_flight = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            s2.read_value(&NodeId::string(1, "Counter")).await
        });
        proxy.cut(Duration::from_millis(1500)).await;
        match in_flight.await.unwrap() {
            Ok(v) => eprintln!("{label}: read during the cut: {:?}", v.value),
            Err(e) => {
                eprintln!("{label}: read during the cut failed: {e}");
                assert!(
                    e.is_connection_error() || e.status_code() == StatusCode::BAD_NOT_CONNECTED,
                    "{e}"
                );
            }
        }
        wait_event(&mut events, 10, |e| *e == SessionEvent::ConnectionLost).await;
        let ev = wait_event(&mut events, 20, |e| matches!(e, SessionEvent::Reconnected { .. })).await;
        assert_eq!(
            ev,
            SessionEvent::Reconnected {
                session_recreated: false,
                subscriptions_transferred: false
            },
            "{label}"
        );
        assert_eq!(session.session_id(), session_id, "{label}: same session");
        assert_eq!(sub.id(), sub_id, "{label}: same subscription");
        // the stream resumes; values queued on the server during the cut are delivered
        let mut seen = Vec::new();
        for _ in 0..20 {
            seen.push(as_u32(&next_change(&mut items, 10).await));
        }
        assert!(
            seen.iter().all(|v| *v > before),
            "{label}: {before} then {seen:?}"
        );
        assert!(seen.windows(2).all(|w| w[0] < w[1]), "{label}: {seen:?}");
        session.read_value(&counter()).await.unwrap();
        eprintln!("{label}: {:?}", sub.stats());
        session.close().await.unwrap();
    }
}

#[tokio::test]
#[ignore = "needs a node-opcua server (OPCUA_TEST_SERVER_URL)"]
async fn reconnect_after_session_expiry_transfers_subscriptions() {
    let Some(url) = server_url() else { return };
    let (upstream, path) = host_port_path(&url);
    let proxy = Proxy::start(upstream).await;
    let pki = tempfile::tempdir().unwrap();
    // node-opcua refuses to transfer anonymous subscriptions over an unsecured channel
    let client = builder(&pki)
        .security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .identity(IdentityToken::user_name("user1", "password1"))
        .session_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let session = client.connect(&proxy.url(&path)).await.unwrap();
    eprintln!("revised session timeout {:?}", session.session_timeout());
    let session_id = session.session_id();
    let mut events = session.state_events();
    let sub = session
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(100),
            lifetime_count: 1000,
            max_keep_alive_count: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    let sub_id = sub.id();
    let mut items = sub
        .monitor(vec![
            MonitoredItemRequest::value(counter()).sampling_interval(Duration::from_millis(100)),
        ])
        .await
        .unwrap();
    next_change(&mut items, 5).await;
    // longer than the session timeout: the session expires on the server
    proxy
        .cut(session.session_timeout() + Duration::from_secs(3))
        .await;
    let ev = wait_event(&mut events, 30, |e| matches!(e, SessionEvent::Reconnected { .. })).await;
    eprintln!("{ev:?} {:?}", sub.stats());
    assert_eq!(
        ev,
        SessionEvent::Reconnected {
            session_recreated: true,
            subscriptions_transferred: true
        }
    );
    assert_ne!(session.session_id(), session_id);
    assert_eq!(sub.id(), sub_id, "transferred: same subscription id");
    // sendInitialValues: the current value comes first, then the changes
    let a = as_u32(&next_change(&mut items, 10).await);
    let b = as_u32(&next_change(&mut items, 10).await);
    assert!(b > a);
    let stats = sub.stats();
    assert_eq!((stats.transferred, stats.recreated), (1, 0), "{stats:?}");
    session.close().await.unwrap();
}

struct ServerProcess {
    child: tokio::process::Child,
}

async fn start_server(cmd: &str, port: u16, pki: &std::path::Path) -> ServerProcess {
    let mut child = tokio::process::Command::new("sh")
        .arg("-c")
        .arg(format!("exec {cmd}"))
        .env("PORT", port.to_string())
        .env("PKI_DIR", pki)
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut lines = tokio::io::BufReader::new(stdout).lines();
    tokio::time::timeout(Duration::from_secs(60), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.starts_with("READY") {
                return;
            }
        }
        panic!("server exited");
    })
    .await
    .expect("server did not start");
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    ServerProcess { child }
}

#[tokio::test]
#[ignore = "needs node-opcua (OPCUA_TEST_SERVER_RESTART_CMD)"]
async fn reconnect_after_server_restart_recreates_session() {
    let Ok(cmd) = std::env::var("OPCUA_TEST_SERVER_RESTART_CMD") else {
        eprintln!("OPCUA_TEST_SERVER_RESTART_CMD not set: skipping");
        return;
    };
    let port: u16 = std::env::var("OPCUA_TEST_RESTART_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(4843);
    let url = format!("opc.tcp://127.0.0.1:{port}/UA/Server");
    // the server PKI survives the restart (same server certificate)
    let server_pki_dir = tempfile::tempdir().unwrap();
    let server_pki = server_pki_dir.path().join("pki-server");
    for (policy, mode) in [MODES[0], MODES[2]] {
        let label = format!("{}/{mode:?}", policy.name());
        let mut server = start_server(&cmd, port, &server_pki).await;
        let pki = tempfile::tempdir().unwrap();
        let client = builder(&pki)
            .security(policy, mode)
            .identity(IdentityToken::user_name("user1", "password1"))
            .build()
            .unwrap();
        let session = client.connect(&url).await.unwrap();
        let session_id = session.session_id();
        let mut events = session.state_events();
        let sub = session
            .create_subscription(SubscriptionOptions {
                publishing_interval: Duration::from_millis(100),
                ..Default::default()
            })
            .await
            .unwrap();
        let mut items = sub
            .monitor(vec![
                MonitoredItemRequest::value(counter()).sampling_interval(Duration::from_millis(100)),
            ])
            .await
            .unwrap();
        for _ in 0..3 {
            next_change(&mut items, 5).await;
        }
        server.child.kill().await.unwrap();
        wait_event(&mut events, 10, |e| *e == SessionEvent::ConnectionLost).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        // requests during the outage fail (after waiting for the reconnection)
        let err = session.read_value(&counter()).await.unwrap_err();
        eprintln!("{label}: read while the server is down: {err}");
        let _server = start_server(&cmd, port, &server_pki).await;
        let ev = wait_event(&mut events, 60, |e| matches!(e, SessionEvent::Reconnected { .. })).await;
        assert!(
            matches!(
                ev,
                SessionEvent::Reconnected {
                    session_recreated: true,
                    ..
                }
            ),
            "{label}: {ev:?}"
        );
        assert_ne!(session.session_id(), session_id);
        // the same stream resumes with the values of the new server (counter restarted)
        let a = as_u32(&next_change(&mut items, 15).await);
        let b = as_u32(&next_change(&mut items, 5).await);
        assert!(b > a, "{label}: {a} {b}");
        let stats = sub.stats();
        assert_eq!(stats.recreated, 1, "{label}: {stats:?}");
        session.read_value(&counter()).await.unwrap();
        session.close().await.unwrap();
    }
}

#[tokio::test]
#[ignore = "needs a node-opcua server (OPCUA_TEST_SERVER_URL)"]
async fn many_subscriptions_and_publish_request_limit() {
    let Some(url) = server_url() else { return };
    // with MAX_PUBLISH_REQUESTS=n on the server, set OPCUA_TEST_SERVER_MAX_PUBLISH=n
    let server_max: Option<usize> = std::env::var("OPCUA_TEST_SERVER_MAX_PUBLISH")
        .ok()
        .and_then(|v| v.parse().ok());
    let pki = tempfile::tempdir().unwrap();
    let client = builder(&pki).max_publish_requests(10).build().unwrap();
    let session = client.connect(&url).await.unwrap();
    let mut subs = Vec::new();
    for i in 0..6u64 {
        let sub = session
            .create_subscription(SubscriptionOptions {
                publishing_interval: Duration::from_millis(100 + 20 * i),
                ..Default::default()
            })
            .await
            .unwrap();
        let items = sub
            .monitor(vec![
                MonitoredItemRequest::value(counter()).sampling_interval(Duration::from_millis(50)),
            ])
            .await
            .unwrap();
        subs.push((sub, items));
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    for (sub, items) in &mut subs {
        for _ in 0..3 {
            let c = next_change(items, 5).await;
            assert_eq!(c.item, items.items[0].handle);
        }
        assert!(sub.stats().data_changes >= 3);
    }
    let stats = session.publish_engine_stats();
    eprintln!("{stats:?}");
    assert!(stats.outstanding >= 2 && stats.outstanding <= 7, "{stats:?}");
    if let Some(max) = server_max {
        assert!(stats.too_many_publish_requests >= 1, "{stats:?}");
        assert_eq!(stats.server_limit, Some(max), "{stats:?}");
    } else {
        assert_eq!(stats.target, 7, "{stats:?}");
    }
    session.close().await.unwrap();
}

#[tokio::test]
#[ignore = "needs a node-opcua server (OPCUA_TEST_SERVER_URL)"]
async fn x509_user_identity() {
    let Some(url) = server_url() else { return };
    let mut params =
        opcua_rs_crypto::OwnCertificateParams::new("urn:localhost:opcua-rs:test-user", "test user");
    params.dns_names = vec!["localhost".into()];
    let (cert, key) = opcua_rs_crypto::create_self_signed_certificate(&params).unwrap();
    let identity = IdentityToken::X509 {
        cert: Arc::new(cert),
        key: Arc::new(key),
    };
    for (policy, mode) in MODES {
        let label = format!("{}/{mode:?}", policy.name());
        let pki = tempfile::tempdir().unwrap();
        let client = builder(&pki)
            .security(policy, mode)
            .identity(identity.clone())
            .build()
            .unwrap();
        let session = client
            .connect(&url)
            .await
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        session.read_value(&counter()).await.unwrap();
        session.close().await.unwrap();
    }
}
