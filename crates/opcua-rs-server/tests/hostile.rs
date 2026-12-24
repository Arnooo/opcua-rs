//! Valid requests made to exhaust or block the server (0.2 security audit, findings S-xx of
//! `docs/SECURITY-REVIEW.md`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{MessageSecurityMode, SecurityPolicy, *};
use opcua_rs_server::ServerLimits;
use opcua_rs_types::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The largest value of the standard nodeset (type dictionary, 340 kB), readable by everybody.
fn large_value() -> NodeId {
    NodeId::numeric(0, 8252)
}

/// A TCP proxy to the server which stops passing the responses once `stopped` is set: the client
/// behind it does not read its socket any more.
async fn stalling_proxy(server: std::net::SocketAddr) -> (u16, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stopped = Arc::new(AtomicBool::new(false));
    let stop = stopped.clone();
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) = TcpStream::connect(server).await.unwrap().into_split();
        tokio::spawn(async move { tokio::io::copy(&mut from_client, &mut to_server).await });
        let mut buf = vec![0u8; 16 * 1024];
        while !stop.load(Ordering::Relaxed) {
            let n = from_server.read(&mut buf).await.unwrap_or(0);
            if n == 0 || to_client.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
        futures::future::pending::<()>().await;
    });
    (port, stopped)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_does_not_read_does_not_stop_the_housekeeping() {
    let s = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            min_session_timeout: Duration::from_millis(100),
            ..Default::default()
        })
    })
    .await;
    let (port, stopped) = stalling_proxy(s.addr()).await;
    let url = format!("opc.tcp://localhost:{port}/test");
    let mut c = Client::connect_url(&url, None, SecurityPolicy::None, MessageSecurityMode::None)
        .await
        .unwrap();
    c.create_session_with(600_000.0).await.unwrap();
    c.activate_anonymous().await.unwrap();
    let c = Arc::new(c);
    c.create_subscription(3_600_000.0, 10, 3).await;
    // Publish requests that will expire
    for _ in 0..3 {
        let c = c.clone();
        let mut r = c.publish_request(vec![]);
        r.request_header.timeout_hint = 2_000;
        tokio::spawn(async move { c.channel.send(r.into()).await });
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    stopped.store(true, Ordering::Relaxed);
    // fill the socket buffers, then the queue of the writer
    let read = |n: usize, id: NodeId| ReadRequest {
        request_header: c.header(),
        nodes_to_read: Some(vec![ReadValueId::value_of(id); n]),
        ..Default::default()
    };
    for i in 0..500 {
        let r = if i < 5 {
            read(20, large_value())
        } else {
            read(1, s.nodes.double.clone())
        };
        let c = c.clone();
        tokio::spawn(async move { c.channel.send(r.into()).await });
    }
    tokio::time::sleep(Duration::from_millis(3_000)).await;

    // the sessions of the other clients still expire
    let mut other = Client::connect(&s, SecurityPolicy::None, MessageSecurityMode::None).await;
    other.create_session_with(300.0).await.unwrap();
    other.activate_anonymous().await.unwrap();
    assert_eq!(s.handle.metrics().sessions, 2);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(s.handle.metrics().sessions, 1, "the housekeeping is blocked");
    // and the server stops
    tokio::time::timeout(Duration::from_secs(20), s.handle.shutdown())
        .await
        .expect("the shutdown is blocked");
}

/// CreateSubscription and CreateMonitoredItems overlapping the end of the session or of the
/// subscription: whatever the order, nothing stays counted in the limits of the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlapping_creations_and_deletions_release_the_limits() {
    let s = start().await;
    let items = |c: &Client, subscription_id| CreateMonitoredItemsRequest {
        request_header: c.header(),
        subscription_id,
        timestamps_to_return: TimestampsToReturn::Both,
        items_to_create: Some(vec![
            MonitoredItemCreateRequest {
                item_to_monitor: ReadValueId::value_of(s.nodes.double.clone()),
                monitoring_mode: MonitoringMode::Reporting,
                requested_parameters: MonitoringParameters::default(),
            };
            200
        ]),
    };
    for i in 0..150u64 {
        let mut c = Client::connect(&s, SecurityPolicy::None, MessageSecurityMode::None).await;
        c.create_session().await;
        c.activate_anonymous().await.unwrap();
        let sub = c.create_subscription(1000.0, 100, 10).await.subscription_id;
        let delete = DeleteSubscriptionsRequest {
            request_header: c.header(),
            subscription_ids: Some(vec![sub]),
        };
        let pause = |us| tokio::time::sleep(Duration::from_micros(us));
        let _ = tokio::join!(c.channel.send(items(&c, sub).into()), async {
            pause(i % 50 * 20).await;
            c.channel.send(delete.into()).await
        });
        let create = CreateSubscriptionRequest {
            request_header: c.header(),
            requested_publishing_interval: 100.0,
            ..Default::default()
        };
        let close = CloseSessionRequest {
            request_header: c.header(),
            delete_subscriptions: true,
        };
        let _ = tokio::join!(
            c.channel.send(create.clone().into()),
            c.channel.send(close.into()),
            c.channel.send(create.into())
        );
    }
    // the tasks end at their next publishing cycle
    tokio::time::sleep(Duration::from_secs(1)).await;
    let m = s.handle.metrics();
    assert_eq!((m.sessions, m.subscriptions, m.monitored_items), (0, 0, 0));
}

async fn transfer(c: &Client, ids: Vec<u32>) -> Vec<StatusCode> {
    let r = TransferSubscriptionsRequest {
        request_header: c.header(),
        subscription_ids: Some(ids),
        send_initial_values: false,
    };
    match c.send(r).await {
        ServiceResponse::TransferSubscriptions(r) => {
            r.results.unwrap().into_iter().map(|r| r.status_code).collect()
        }
        other => panic!("{}", other.service_result()),
    }
}

#[tokio::test]
async fn transferred_subscriptions_count_in_the_limit_of_the_session() {
    let s = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_subscriptions_per_session: 2,
            ..Default::default()
        })
    })
    .await;
    let a = Client::anonymous(&s).await;
    let b = Client::anonymous(&s).await;
    let mut ids = Vec::new();
    for c in [&a, &a, &b] {
        ids.push(c.create_subscription(1000.0, 100, 10).await.subscription_id);
    }
    let (good, too_many) = (StatusCode::GOOD, StatusCode::BAD_TOO_MANY_SUBSCRIPTIONS);
    assert_eq!(transfer(&b, ids[..2].to_vec()).await, [good, too_many]);
    // its own subscriptions are not concerned
    assert_eq!(transfer(&b, ids[2..].to_vec()).await, [good]);
}

const RSA: SecurityPolicy = SecurityPolicy::Basic256Sha256;

async fn start_with_sign() -> TestServer {
    start_with(|b| b.allow_anonymous(true).security(RSA, MessageSecurityMode::Sign)).await
}

/// The session of `c` moved to a new channel.
async fn move_session(s: &TestServer, c: &Client, mode: MessageSecurityMode) -> Client {
    let mut moved = Client::connect(s, RSA, mode).await;
    moved.token = c.token.clone();
    moved.server_nonce = c.server_nonce.clone();
    moved.activate_anonymous().await.unwrap();
    moved
}

/// The Publish requests received on the previous channel are not answered with the values read for
/// the new one, which may protect more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_requests_do_not_follow_the_session_to_another_channel() {
    let s = start_with_sign().await;
    s.handle
        .address_space()
        .write()
        .set_access_restrictions(&s.nodes.double, Some(AccessRestrictionType::ENCRYPTION_REQUIRED))
        .unwrap();
    let mut signed = Client::connect(&s, RSA, MessageSecurityMode::Sign).await;
    signed.create_session().await;
    signed.activate_anonymous().await.unwrap();
    let sub = signed.create_subscription(50.0, 1000, 1000).await.subscription_id;
    // takes the first keep-alive
    signed.publish(vec![]).await.unwrap();
    let signed = Arc::new(signed);
    let pending = {
        let c = signed.clone();
        tokio::spawn(async move { c.publish(vec![]).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    let encrypted = move_session(&s, &signed, MessageSecurityMode::SignAndEncrypt).await;
    let item = encrypted
        .monitor(sub, &s.nodes.double, 1, 50.0, 1, ExtensionObject::null())
        .await;
    assert!(item.status_code.is_good());
    let values = encrypted.collect(1, 1, Duration::from_secs(5)).await;
    let on_the_old_channel = pending.await.unwrap();
    assert_eq!(
        on_the_old_channel.map(|r| data_changes(&r.notification_message, 1).len()),
        Err(StatusCode::BAD_SECURE_CHANNEL_ID_INVALID)
    );
    assert_eq!(values.len(), 1);
}

/// Browse results obtained on a better protected channel.
#[tokio::test]
async fn browse_continuation_points_do_not_survive_a_downgrade() {
    let s = start_with_sign().await;
    let mut c = Client::connect(&s, RSA, MessageSecurityMode::SignAndEncrypt).await;
    c.create_session().await;
    c.activate_anonymous().await.unwrap();
    let browse = BrowseRequest {
        request_header: c.header(),
        requested_max_references_per_node: 5,
        nodes_to_browse: Some(vec![BrowseDescription {
            node_id: s.nodes.folder.clone(),
            ..Default::default()
        }]),
        ..Default::default()
    };
    let ServiceResponse::Browse(r) = c.send(browse).await else {
        panic!("no BrowseResponse")
    };
    let point = r.results.unwrap()[0].continuation_point.clone();
    assert!(!point.is_null());
    let signed = move_session(&s, &c, MessageSecurityMode::Sign).await;
    let next = BrowseNextRequest {
        request_header: signed.header(),
        release_continuation_points: false,
        continuation_points: Some(vec![point]),
    };
    let ServiceResponse::BrowseNext(r) = signed.send(next).await else {
        panic!("no BrowseNextResponse")
    };
    assert_eq!(
        r.results.unwrap()[0].status_code,
        StatusCode::BAD_CONTINUATION_POINT_INVALID
    );
}

fn bound_double(s: &TestServer, name: &str, get: impl Fn() -> f64 + Send + Sync + 'static) -> NodeId {
    let mut space = s.handle.address_space().write();
    let mut ns = space.namespace(s.nodes.ns);
    ns.add_variable(opcua_rs_address_space::VariableOptions {
        browse_name: name.into(),
        organized_by: Some(ObjectId::ObjectsFolder.into()),
        data_type: DataTypeId::Double.into(),
        value: opcua_rs_address_space::VariableValue::Bound {
            get: Arc::new(move || DataValue::new(get())),
            set: None,
        },
        ..Default::default()
    })
    .unwrap()
}

/// SetMonitoringMode reads the value of the items it enables: a value read for the previous user is
/// not given to the next one, even when both requests overlap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enabling_an_item_during_a_change_of_user() {
    let s = start().await;
    let (reading, activated) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let armed = Arc::new(AtomicBool::new(false));
    let secret = {
        let (reading, activated, armed) = (reading.clone(), activated.clone(), armed.clone());
        bound_double(&s, "Secret", move || {
            if armed.swap(false, Ordering::SeqCst) {
                reading.store(true, Ordering::SeqCst);
                for _ in 0..100 {
                    if activated.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            42.0
        })
    };
    s.handle
        .address_space()
        .write()
        .set_role_permissions(
            &secret,
            Some(vec![RolePermissionType {
                role_id: opcua_rs_address_space::WellKnownRole::SecurityAdmin.node_id(),
                permissions: PermissionType::BROWSE | PermissionType::READ,
            }]),
        )
        .unwrap();
    let mut c = Client::user(&s, "admin", ADMIN_PASSWORD).await;
    let sub = c.create_subscription(3_600_000.0, 1000, 10).await.subscription_id;
    let item = c
        .monitor(sub, &secret, 1, 3_600_000.0, 10, ExtensionObject::null())
        .await;
    let mode = |c: &Client, monitoring_mode| SetMonitoringModeRequest {
        request_header: c.header(),
        subscription_id: sub,
        monitoring_mode,
        monitored_item_ids: Some(vec![item.monitored_item_id]),
    };
    c.send(mode(&c, MonitoringMode::Disabled)).await;
    armed.store(true, Ordering::SeqCst);
    let enable = mode(&c, MonitoringMode::Reporting);
    let channel = c.channel.clone();
    let enabling = tokio::spawn(async move { channel.send(enable.into()).await });
    while !reading.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let done = activated.clone();
    let activation = async {
        c.activate_user("user1", PASSWORD).await.unwrap();
    };
    // the activation waits for the lock of the address space at its end
    let release = async {
        tokio::time::sleep(Duration::from_millis(1000)).await;
        done.store(true, Ordering::SeqCst);
    };
    tokio::join!(activation, release);
    enabling.await.unwrap().unwrap();
    c.send(ModifySubscriptionRequest {
        request_header: c.header(),
        subscription_id: sub,
        requested_publishing_interval: 50.0,
        requested_lifetime_count: 1000,
        requested_max_keep_alive_count: 5,
        ..Default::default()
    })
    .await;
    let values = c.collect(1, 2, Duration::from_secs(1)).await;
    assert!(!values.is_empty());
    assert!(values.iter().all(|v| v.value.is_none()), "{values:?}");
}

#[tokio::test]
async fn triggering_links_are_bounded() {
    let s = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_monitored_items_per_subscription: 3,
            ..Default::default()
        })
    })
    .await;
    let c = Client::anonymous(&s).await;
    let sub = c.create_subscription(1000.0, 1000, 10).await.subscription_id;
    let mut ids = Vec::new();
    for i in 0..3 {
        let item = c.monitor(sub, &s.nodes.double, i, 1000.0, 1, ExtensionObject::null());
        ids.push(item.await.monitored_item_id);
    }
    let link = |from: u32, to: Vec<u32>| {
        c.send(SetTriggeringRequest {
            request_header: c.header(),
            subscription_id: sub,
            triggering_item_id: from,
            links_to_add: Some(to),
            links_to_remove: None,
        })
    };
    let r = link(ids[0], vec![ids[1]; 2_000]).await;
    assert_eq!(r.service_result(), StatusCode::BAD_TOO_MANY_OPERATIONS);
    // and in the whole subscription
    let mut results = Vec::new();
    for (from, to) in [(0, [1, 2]), (1, [0, 2])] {
        match link(ids[from], to.map(|i| ids[i]).to_vec()).await {
            ServiceResponse::SetTriggering(r) => results.extend(r.add_results.unwrap()),
            other => panic!("{}", other.service_result()),
        }
    }
    let good = StatusCode::GOOD;
    assert_eq!(
        results,
        [good, good, good, StatusCode::BAD_TOO_MANY_MONITORED_ITEMS]
    );
}

/// The audit events cannot be used to flood the auditors, nor to fill the memory.
#[tokio::test]
async fn audit_events_are_bounded() {
    let s = start_with(|b| b.allow_anonymous(true).audit_events(true)).await;
    let mut c = Client::connect(&s, SecurityPolicy::None, MessageSecurityMode::None).await;
    let events = s.handle.address_space().read().subscribe_events(100_000);
    // without session: no event for each operation
    let call = |c: &Client, n: usize| CallRequest {
        request_header: c.header(),
        methods_to_call: Some(vec![CallMethodRequest::default(); n]),
    };
    let write = |c: &Client, n: usize, v: Variant| WriteRequest {
        request_header: c.header(),
        nodes_to_write: Some(vec![
            WriteValue {
                node_id: s.nodes.text.clone(),
                attribute_id: 13,
                index_range: UaString::null(),
                value: DataValue::new(v),
            };
            n
        ]),
    };
    c.send(call(&c, 3000)).await;
    c.send(write(&c, 3000, "x".into())).await;
    assert_eq!(events.drain(10_000).len(), 0);
    // too many operations: refused as a whole
    c.create_session().await;
    c.activate_anonymous().await.unwrap();
    events.drain(10_000);
    c.send(call(&c, 3000)).await;
    assert_eq!(events.drain(10_000).len(), 0);
    // large values and identifiers
    let mut w = write(&c, 1, "y".repeat(65_535).into());
    w.request_header.audit_entry_id = "z".repeat(60_000).into();
    assert!(c.send(w).await.service_result().is_good());
    let mut create = CreateSessionRequest {
        client_certificate: vec![0; 1_000_000].into(),
        ..Default::default()
    };
    create.request_header.audit_entry_id = "z".repeat(60_000).into();
    c.send(create).await;
    let events = events.drain(10);
    assert_eq!(events.len(), 2);
    for e in events {
        let opcua_rs_address_space::EventDelivery::Event(e) = e else {
            panic!("not an event")
        };
        let size: usize = e.fields().map(|(_, v)| v.byte_len()).sum();
        assert!(size < 50_000, "{size}");
    }
}

async fn activated(s: &TestServer) -> Client {
    Client::anonymous(s).await
}

/// A small request must not make a response of several GB: the largest standard value read
/// 10 000 times, or the type definitions browsed 1000 times.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn responses_are_bounded() {
    let s = start().await;
    let c = activated(&s).await;
    let too_large = StatusCode::BAD_RESPONSE_TOO_LARGE;
    let nodes = vec![ReadValueId::value_of(large_value()); 250];
    assert_eq!(c.read(nodes).await.err(), Some(too_large));
    // 10 nodes with a continuation point, then nodes of about 600 references
    let browse = |more: usize| {
        let node = |id: VariableTypeId| BrowseDescription {
            node_id: id.into(),
            browse_direction: BrowseDirection::Both,
            result_mask: 63,
            ..Default::default()
        };
        let mut nodes = vec![node(VariableTypeId::PropertyType); 10];
        nodes.extend(vec![node(VariableTypeId::BaseDataVariableType); more]);
        BrowseRequest {
            request_header: c.header(),
            nodes_to_browse: Some(nodes),
            ..Default::default()
        }
    };
    assert_eq!(c.send(browse(990)).await.service_result(), too_large);
    // the continuation points of the refused response are released
    let r = c.send(browse(0)).await;
    let ServiceResponse::Browse(r) = r else {
        panic!("{}", r.service_result())
    };
    assert!(
        r.results
            .unwrap()
            .iter()
            .all(|r| r.status_code.is_good() && !r.continuation_point.is_null())
    );
    assert!(
        c.read(vec![ReadValueId::value_of(large_value()); 20])
            .await
            .is_ok()
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(s.handle.request_memory().unwrap().0, 0);
}

/// Outputs of many calls in one request.
#[tokio::test]
async fn call_outputs_are_bounded() {
    let s = start().await;
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let method = {
        let mut space = s.handle.address_space().write();
        let calls = calls.clone();
        space
            .namespace(s.nodes.ns)
            .add_method(opcua_rs_address_space::MethodOptions {
                browse_name: "Large".into(),
                component_of: s.nodes.device.clone(),
                handler: Arc::new(move |_, _| {
                    calls.fetch_add(1, Ordering::Relaxed);
                    Ok(vec![vec![0u8; 10 << 20].into()])
                }),
                ..Default::default()
            })
            .unwrap()
    };
    let c = activated(&s).await;
    let r = CallRequest {
        request_header: c.header(),
        methods_to_call: Some(vec![
            CallMethodRequest {
                object_id: s.nodes.device.clone(),
                method_id: method,
                input_arguments: None,
            };
            30
        ]),
    };
    assert_eq!(
        c.send(r).await.service_result(),
        StatusCode::BAD_RESPONSE_TOO_LARGE
    );
    assert!(calls.load(Ordering::Relaxed) < 10);
}

/// Paths going up and down through the type definitions visit thousands of nodes each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn translating_paths_is_bounded() {
    let s = start().await;
    let c = activated(&s).await;
    let element = |is_inverse, name: &str| RelativePathElement {
        reference_type_id: NodeId::NULL,
        is_inverse,
        include_subtypes: true,
        target_name: name.into(),
    };
    let elements: Vec<_> = (0..32)
        .flat_map(|_| [element(true, "InputArguments"), element(false, "PropertyType")])
        .collect();
    let r = TranslateBrowsePathsToNodeIdsRequest {
        request_header: c.header(),
        browse_paths: Some(vec![
            BrowsePath {
                starting_node: VariableTypeId::PropertyType.into(),
                relative_path: RelativePath {
                    elements: Some(elements),
                },
            };
            100
        ]),
    };
    let ServiceResponse::TranslateBrowsePathsToNodeIds(r) = c.send(r).await else {
        panic!("no response")
    };
    let results = r.results.unwrap();
    assert_eq!(results[0].status_code, StatusCode::GOOD);
    assert_eq!(results[99].status_code, StatusCode::BAD_TOO_MANY_MATCHES);
}

/// Queues of 1000 values in 100 000 items, or a large value in each of them: what the server keeps
/// for the sessions has a limit, and is released with them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_of_the_sessions_is_bounded() {
    let limit = 20 << 20;
    let s = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_session_memory: limit,
            ..Default::default()
        })
    })
    .await;
    let c = activated(&s).await;
    let sub = c.create_subscription(50.0, 1000, 10).await.subscription_id;
    let create = CreateMonitoredItemsRequest {
        request_header: c.header(),
        subscription_id: sub,
        timestamps_to_return: TimestampsToReturn::Both,
        items_to_create: Some(vec![
            MonitoredItemCreateRequest {
                item_to_monitor: ReadValueId::value_of(large_value()),
                monitoring_mode: MonitoringMode::Reporting,
                requested_parameters: MonitoringParameters {
                    client_handle: 7,
                    queue_size: 1000,
                    ..Default::default()
                },
            };
            100
        ]),
    };
    let ServiceResponse::CreateMonitoredItems(r) = c.send(create).await else {
        panic!("no response")
    };
    let results = r.results.unwrap();
    let created = results.iter().filter(|r| r.status_code.is_good()).count();
    assert!(created > 0 && created < 100, "{created}");
    assert!(
        results
            .iter()
            .all(|r| r.status_code.is_good() || r.status_code == StatusCode::BAD_OUT_OF_MEMORY)
    );
    let (used, max) = s.handle.session_memory();
    assert!(used > limit / 2 && used <= max, "{used}");
    // the other clients still get their (small) values
    let other = activated(&s).await;
    let sub = other.create_subscription(50.0, 1000, 10).await.subscription_id;
    let item = other.monitor(sub, &s.nodes.double, 1, 50.0, 10, ExtensionObject::null());
    assert!(item.await.status_code.is_good());
    let values = other.collect(1, 1, Duration::from_secs(5)).await;
    assert!(double(&values[0]).abs() < f64::EPSILON);
    let values = c.collect(7, created, Duration::from_secs(5)).await;
    assert_eq!(values.len(), created);
    for c in [&c, &other] {
        let close = CloseSessionRequest {
            request_header: c.header(),
            delete_subscriptions: true,
        };
        c.send(close).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(s.handle.session_memory().0, 0);
}

/// Costly event filters are evaluated by small steps: the other clients are served meanwhile, here
/// with a single thread.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn event_filters_do_not_monopolize_a_thread() {
    let s = start().await;
    let c = activated(&s).await;
    let sub = c.create_subscription(1000.0, 1000, 10).await.subscription_id;
    let message = SimpleAttributeOperand {
        type_definition_id: ObjectTypeId::BaseEventType.into(),
        browse_path: Some(vec!["Message".into()]),
        attribute_id: 13,
        index_range: UaString::null(),
    };
    let pattern = format!("{}b", "%a".repeat(200));
    let filter = EventFilter {
        select_clauses: Some(vec![message.clone()]),
        where_clause: ContentFilter {
            elements: Some(vec![ContentFilterElement {
                filter_operator: FilterOperator::Like,
                filter_operands: Some(vec![
                    ExtensionObject::from_value(message),
                    ExtensionObject::from_value(LiteralOperand {
                        value: pattern.into(),
                    }),
                ]),
            }]),
        },
    };
    let mut to_monitor = ReadValueId::value_of(ObjectId::Server.node_id());
    to_monitor.attribute_id = AttributeId::EventNotifier.as_u32();
    let create = CreateMonitoredItemsRequest {
        request_header: c.header(),
        subscription_id: sub,
        timestamps_to_return: TimestampsToReturn::Both,
        items_to_create: Some(vec![
            MonitoredItemCreateRequest {
                item_to_monitor: to_monitor,
                monitoring_mode: MonitoringMode::Reporting,
                requested_parameters: MonitoringParameters {
                    filter: ExtensionObject::from_value(filter),
                    ..Default::default()
                },
            };
            300
        ]),
    };
    assert!(c.send(create).await.service_result().is_good());
    let other = activated(&s).await;
    let start = std::time::Instant::now();
    {
        let space = s.handle.address_space().read();
        for _ in 0..64 {
            let fields = opcua_rs_address_space::EventFields::new().message("a".repeat(2000).as_str());
            space
                .raise_event(
                    &ObjectId::Server.into(),
                    &ObjectTypeId::BaseEventType.into(),
                    fields,
                )
                .unwrap();
        }
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(other.read_value(&s.nodes.double).await.status().is_good());
    let elapsed = start.elapsed();
    println!("read after {elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}
