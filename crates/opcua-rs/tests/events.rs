//! Events and alarms end to end: opcua-rs client and server, including reconnections.

#![cfg(all(feature = "server", feature = "client"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use opcua_rs::address_space::{ConditionOptions, EventFields, LimitAlarmKind, LimitAlarmOptions};
use opcua_rs::client::events::{field, of_type};
use opcua_rs::client::{EventData, EventFilterBuilder, EventItems};
use opcua_rs::prelude::*;
use opcua_rs::types::{ByteString, ObjectTypeId};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

struct Plant {
    handle: ServerHandle,
    level: NodeId,
    alarm: NodeId,
}

async fn start(port: u16) -> Plant {
    let server = Server::builder()
        .application_uri("urn:test:events")
        .endpoint_url(format!("opc.tcp://127.0.0.1:{port}"))
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .allow_anonymous(true)
        .build()
        .unwrap();
    let (level, alarm) = {
        let mut space = server.address_space().write();
        let ns = space.register_namespace("urn:plant");
        let mut n = space.namespace(ns);
        let tank = n
            .add_object(ObjectOptions {
                browse_name: "Tank".into(),
                organized_by: Some(ObjectId::ObjectsFolder.into()),
                ..Default::default()
            })
            .unwrap();
        let level = n
            .add_variable(VariableOptions {
                browse_name: "Level".into(),
                component_of: Some(tank.clone()),
                data_type: DataTypeId::Double.into(),
                access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
                value: VariableValue::Static(DataValue::new_now(50.0)),
                ..Default::default()
            })
            .unwrap();
        space.add_event_source(&tank, &level).unwrap();
        let alarm = space
            .instantiate_non_exclusive_limit_alarm(
                LimitAlarmKind::Limit,
                LimitAlarmOptions {
                    condition: ConditionOptions {
                        browse_name: QualifiedName::new(ns, "LevelAlarm"),
                        condition_source: level.clone(),
                        component_of: Some(tank),
                        confirmable: true,
                        shelvable: true,
                        suppressible: true,
                        ..Default::default()
                    },
                    input_node: level.clone(),
                    high_limit: Some(80.0),
                    low_limit: Some(20.0),
                    ..Default::default()
                },
            )
            .unwrap();
        (level, alarm)
    };
    Plant {
        handle: server.start().await.unwrap(),
        level,
        alarm,
    }
}

impl Plant {
    fn set(&self, v: f64) {
        self.handle
            .address_space()
            .write()
            .set_value(&self.level, DataValue::new(v));
    }

    fn raise(&self, message: &str, severity: u16) {
        self.handle
            .address_space()
            .read()
            .raise_event(
                &ObjectId::Server.into(),
                &ObjectTypeId::BaseEventType.into(),
                EventFields::new().message(message).severity(severity),
            )
            .unwrap();
    }
}

async fn connect(addr: SocketAddr) -> (Session, Subscription) {
    let session = Client::builder()
        .reconnect(ReconnectPolicy {
            initial_delay: Duration::from_millis(50),
            max_delay: Duration::from_millis(200),
            max_attempts: None,
        })
        .build()
        .unwrap()
        .connect(&format!("opc.tcp://{addr}"))
        .await
        .unwrap();
    let sub = session
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(50),
            ..Default::default()
        })
        .await
        .unwrap();
    (session, sub)
}

async fn next(items: &mut EventItems) -> EventData {
    tokio::time::timeout(Duration::from_secs(20), items.recv())
        .await
        .expect("no event")
        .expect("stream ended")
        .event
}

fn code(r: Result<(), ClientError>) -> StatusCode {
    r.map_or_else(|e| e.status_code(), |()| StatusCode::GOOD)
}

#[tokio::test]
async fn filters() {
    let p = start(0).await;
    let (session, sub) = connect(p.handle.local_addr()).await;
    let filter = EventFilterBuilder::basic()
        .select("NoSuchField")
        .filter(field("Severity").between(100u16, 200u16) | field("Message").like("urgent%"))
        .filter(!of_type(ObjectTypeId::AuditEventType));
    let mut items = sub
        .monitor_events(vec![MonitoredItemRequest::events(filter)])
        .await
        .unwrap();
    assert_eq!(items.items[0].status, StatusCode::GOOD);
    let clauses = items.filter_results[0]
        .as_ref()
        .unwrap()
        .select_clause_results
        .clone()
        .unwrap();
    assert_eq!(clauses[8], StatusCode::BAD_NODE_ID_UNKNOWN);
    p.raise("minor", 1);
    p.raise("medium", 150);
    p.raise("urgent 1", 900);
    let e = next(&mut items).await;
    assert_eq!((e.message().text.as_str(), e.severity()), ("medium", 150));
    assert_eq!(e.event_type(), ObjectTypeId::BaseEventType);
    assert_eq!(e.source_name(), "Server");
    assert_eq!(e.event_id().len(), 16);
    assert!(e.time().is_some());
    assert_eq!(e.get("NoSuchField"), Some(&Variant::Empty));
    assert_eq!(next(&mut items).await.message().text, "urgent 1");
    assert_eq!(sub.stats().events, 2);

    // the two kinds of items are not mixed
    let event = MonitoredItemRequest::events(EventFilterBuilder::basic());
    assert!(matches!(
        sub.monitor(vec![event]).await,
        Err(ClientError::Config(_))
    ));
    let value = MonitoredItemRequest::value(p.level.clone());
    assert!(matches!(
        sub.monitor_events(vec![value]).await,
        Err(ClientError::Config(_))
    ));
    sub.unmonitor(&items.handles()).await.unwrap();
    assert!(items.recv().await.is_none());
    session.close().await.unwrap();
    p.handle.shutdown().await;
}

#[tokio::test]
async fn alarm_lifecycle() {
    let p = start(0).await;
    let (session, sub) = connect(p.handle.local_addr()).await;
    let filter = EventFilterBuilder::conditions().select("HighState.Id");
    let mut items = sub
        .monitor_events(vec![MonitoredItemRequest::events(filter)])
        .await
        .unwrap();
    session.write_value(&p.level, 90.0).await.unwrap();
    let e = next(&mut items).await;
    let id = e.condition_id().unwrap();
    assert_eq!(id, p.alarm);
    assert_eq!(e.boolean("HighState.Id"), Some(true));
    assert_eq!(e.boolean("AckedState.Id"), Some(false));

    let unknown = ByteString::from(vec![0u8; 16]);
    assert_eq!(
        code(session.acknowledge(&id, &unknown, "?").await),
        StatusCode::BAD_EVENT_ID_UNKNOWN
    );
    session
        .add_comment(&id, &e.event_id(), "looking")
        .await
        .unwrap();
    assert_eq!(next(&mut items).await.boolean("AckedState.Id"), Some(false));
    session.acknowledge(&id, &e.event_id(), "seen").await.unwrap();
    assert_eq!(next(&mut items).await.boolean("ConfirmedState.Id"), Some(false));
    assert_eq!(
        code(session.acknowledge(&id, &e.event_id(), "again").await),
        StatusCode::BAD_CONDITION_BRANCH_ALREADY_ACKED
    );
    session.confirm(&id, &e.event_id(), "fixed").await.unwrap();
    assert_eq!(next(&mut items).await.boolean("ConfirmedState.Id"), Some(true));

    session.timed_shelve(&id, Duration::from_secs(60)).await.unwrap();
    assert_eq!(next(&mut items).await.boolean("SuppressedOrShelved"), Some(true));
    session.unshelve(&id).await.unwrap();
    assert_eq!(next(&mut items).await.boolean("SuppressedOrShelved"), Some(false));
    session.one_shot_shelve(&id).await.unwrap();
    next(&mut items).await;
    session.suppress(&id, true).await.unwrap();
    next(&mut items).await;
    session.disable_condition(&id).await.unwrap();
    assert_eq!(next(&mut items).await.boolean("Retain"), Some(false));
    assert_eq!(
        code(session.unshelve(&id).await),
        StatusCode::BAD_CONDITION_DISABLED
    );
    session.enable_condition(&id).await.unwrap();
    assert_eq!(next(&mut items).await.boolean("Retain"), Some(true));

    sub.condition_refresh().await.unwrap();
    assert!(next(&mut items).await.is_refresh_start());
    assert_eq!(next(&mut items).await.condition_id(), Some(id));
    assert!(next(&mut items).await.is_refresh_end());
    let handle = items.items[0].handle;
    sub.condition_refresh_item(handle).await.unwrap();
    assert!(next(&mut items).await.is_refresh_start());
    session.close().await.unwrap();
    p.handle.shutdown().await;
}

/// TCP proxy whose connections can be cut.
async fn proxy(target: SocketAddr) -> (SocketAddr, watch::Sender<u32>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (cut, rx) = watch::channel(0);
    tokio::spawn(async move {
        while let Ok((mut a, _)) = listener.accept().await {
            let mut rx = rx.clone();
            rx.borrow_and_update();
            tokio::spawn(async move {
                let Ok(mut b) = TcpStream::connect(target).await else {
                    return;
                };
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
                    _ = rx.changed() => {}
                }
            });
        }
    });
    (addr, cut)
}

async fn reconnected(rx: &mut tokio::sync::broadcast::Receiver<SessionEvent>) -> bool {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let SessionEvent::Reconnected {
                session_recreated, ..
            } = rx.recv().await.unwrap()
            {
                return session_recreated;
            }
        }
    })
    .await
    .expect("not reconnected")
}

#[tokio::test]
async fn stream_survives_a_network_cut() {
    let p = start(0).await;
    let (addr, cut) = proxy(p.handle.local_addr()).await;
    let (session, sub) = connect(addr).await;
    let mut items = sub
        .monitor_events(vec![MonitoredItemRequest::events(EventFilterBuilder::basic())])
        .await
        .unwrap();
    p.raise("before", 1);
    assert_eq!(next(&mut items).await.message().text, "before");
    let mut events = session.state_events();
    cut.send_modify(|n| *n += 1);
    // raised while the client is away: kept by the subscription
    p.raise("during", 1);
    assert!(!reconnected(&mut events).await);
    p.raise("after", 1);
    assert_eq!(next(&mut items).await.message().text, "during");
    assert_eq!(next(&mut items).await.message().text, "after");
    session.close().await.unwrap();
    p.handle.shutdown().await;
}

#[tokio::test]
async fn stream_survives_a_server_restart() {
    let p = start(0).await;
    let addr = p.handle.local_addr();
    let (session, sub) = connect(addr).await;
    let filter = EventFilterBuilder::conditions();
    let mut items = sub
        .monitor_events(vec![MonitoredItemRequest::events(filter)])
        .await
        .unwrap();
    let mut events = session.state_events();
    p.handle.shutdown().await;
    let p = start(addr.port()).await;
    assert!(reconnected(&mut events).await);
    p.set(5.0);
    // the refresh gives the state whether or not the event was raised before the item existed
    sub.condition_refresh().await.unwrap();
    let mut e = next(&mut items).await;
    while !e.is_refresh_start() {
        e = next(&mut items).await;
    }
    assert_eq!(next(&mut items).await.boolean("ActiveState.Id"), Some(true));
    session.close().await.unwrap();
    p.handle.shutdown().await;
}

/// A consumer that does not read loses the oldest events, without blocking anything.
#[tokio::test]
async fn slow_consumer() {
    let p = start(0).await;
    let session = Client::builder()
        .data_change_queue_size(5)
        .build()
        .unwrap()
        .connect(&format!("opc.tcp://{}", p.handle.local_addr()))
        .await
        .unwrap();
    let sub = session
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(50),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut items = sub
        .monitor_events(vec![MonitoredItemRequest::events(EventFilterBuilder::basic())])
        .await
        .unwrap();
    let p = Arc::new(p);
    for i in 0..50 {
        p.raise(&format!("e{i}"), 1);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while items.dropped() < 45 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(items.dropped(), 45);
    let first = items.recv().await.unwrap();
    assert_eq!((first.event.message().text.as_str(), first.overflow), ("e45", true));
    session.close().await.unwrap();
    p.handle.shutdown().await;
}
