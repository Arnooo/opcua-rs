//! History of events end to end: recording, paging, filters, permissions, deletion.

#![cfg(all(feature = "server", feature = "client"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use opcua_rs::address_space::{EventFields, WellKnownRole};
use opcua_rs::client::events::field;
use opcua_rs::client::{EventData, EventFilterBuilder, HistoryRange};
use opcua_rs::prelude::*;
use opcua_rs::server::history::{HistoryLimits, MemoryEventHistory, MemoryEventHistoryOptions};
use opcua_rs::types::{
    ByteString, EventFilter, HistoryReadValueId, ObjectTypeId, PermissionType, RolePermissionType,
    TimestampsToReturn, VariableId,
};

const SERVER: ObjectId = ObjectId::Server;
const DAY: i64 = 24 * 3600 * 10_000_000;

struct Fixture {
    handle: ServerHandle,
    history: Arc<MemoryEventHistory>,
    /// Two notifiers, B being restricted to operators.
    a: NodeId,
    b: NodeId,
    /// Time of the first event.
    t0: DateTime,
}

async fn start(options: MemoryEventHistoryOptions) -> Fixture {
    let server = Server::builder()
        .application_uri("urn:test:event-history")
        .endpoint_url("opc.tcp://127.0.0.1:0")
        .advertised_host("localhost")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .allow_anonymous(true)
        .allow_plaintext_password(true)
        .users(
            UserStore::new()
                .with_user_hash("joe", hash_password("p").unwrap(), false)
                .with_user_hash("admin", hash_password("p").unwrap(), true),
        )
        .build()
        .unwrap();
    let (a, b, history) = {
        let mut space = server.address_space().write();
        let ns = space.register_namespace("urn:plant");
        let mut add = |name: &str| {
            space
                .namespace(ns)
                .add_object(ObjectOptions {
                    browse_name: name.into(),
                    organized_by: Some(ObjectId::ObjectsFolder.into()),
                    ..Default::default()
                })
                .unwrap()
        };
        let (a, b) = (add("A"), add("B"));
        space
            .set_role_permissions(
                &b,
                Some(vec![RolePermissionType {
                    role_id: WellKnownRole::SecurityAdmin.into(),
                    permissions: PermissionType(0xffff_ffff),
                }]),
            )
            .unwrap();
        let history = server
            .history()
            .install_events(&mut space, &[SERVER.into(), a.clone()], options)
            .unwrap();
        (a, b, history)
    };
    Fixture {
        handle: server.start().await.unwrap(),
        history,
        a,
        b,
        t0: DateTime::from_ticks(DateTime::now().ticks() - DAY),
    }
}

impl Fixture {
    fn time(&self, i: i64) -> DateTime {
        DateTime::from_ticks(self.t0.ticks() + i * 10_000_000)
    }

    /// Event `i` one second after the previous one.
    fn raise(&self, source: &NodeId, i: i64) -> ByteString {
        let fields = EventFields::new()
            .message(format!("event {i}").as_str())
            .severity(u16::try_from(i % 1000 + 1).unwrap())
            .time(self.time(i));
        let space = self.handle.address_space().read();
        let e = space.raise_event(source, &ObjectTypeId::BaseEventType.into(), fields);
        e.unwrap().event_id().clone()
    }

    async fn connect(&self, user: Option<&str>) -> Session {
        let mut b = Client::builder();
        if let Some(u) = user {
            b = b
                .identity(IdentityToken::user_name(u, "p"))
                .allow_insecure_password();
        }
        b.build()
            .unwrap()
            .connect(&self.handle.endpoint_url())
            .await
            .unwrap()
    }
}

fn basic() -> EventFilter {
    EventFilterBuilder::basic().build()
}

fn numbers(events: &[EventData]) -> Vec<i64> {
    events
        .iter()
        .map(|e| {
            let m = e.message();
            m.text.as_str().strip_prefix("event ").unwrap().parse().unwrap()
        })
        .collect()
}

#[tokio::test]
async fn ranges_order_and_paging() {
    let f = start(MemoryEventHistoryOptions::default()).await;
    f.handle.history().set_limits(HistoryLimits {
        max_return_events: 7,
        ..Default::default()
    });
    // not in the order of their time
    for i in (0..30).rev() {
        f.raise(&f.a, i);
    }
    let s = f.connect(None).await;
    let node = SERVER.into();
    let read = |r: HistoryRange, limit: usize| {
        let (s, node) = (s.clone(), &node);
        async move { s.history_read_events(node, &r, &basic(), limit).await.unwrap() }
    };
    // the end is excluded; five pages
    let all = read(HistoryRange::between(f.time(0), f.time(30)), 1000).await;
    assert_eq!(numbers(&all.values), (0..30).collect::<Vec<_>>());
    assert!(!all.truncated);
    let part = read(HistoryRange::between(f.time(5), f.time(8)), 1000).await;
    assert_eq!(numbers(&part.values), [5, 6, 7]);
    // latest first
    let back = read(HistoryRange::between(f.time(20), f.time(2)), 1000).await;
    assert_eq!(numbers(&back.values), (3..=20).rev().collect::<Vec<_>>());
    let instant = read(HistoryRange::between(f.time(4), f.time(4)), 1000).await;
    assert_eq!(numbers(&instant.values), [4]);
    // a number of events from one side
    let first = read(HistoryRange::first_from(f.time(3), 9), 1000).await;
    assert_eq!(numbers(&first.values), (3..12).collect::<Vec<_>>());
    let last = read(HistoryRange::last_before(f.time(25), 9), 1000).await;
    assert_eq!(numbers(&last.values), (17..=25).rev().collect::<Vec<_>>());
    // page size of the client
    let paged = read(HistoryRange::between(f.time(0), f.time(30)).page_size(3), 1000).await;
    assert_eq!(paged.values.len(), 30);
    let cut = read(HistoryRange::between(f.time(0), f.time(30)), 10).await;
    assert_eq!((cut.values.len(), cut.truncated), (10, true));
    let none = read(HistoryRange::between(f.time(100), f.time(200)), 10).await;
    assert!(none.values.is_empty());

    // filter
    let filter = EventFilterBuilder::basic()
        .filter(field("Severity").ge(20u16))
        .build();
    let r = HistoryRange::between(f.time(0), f.time(30));
    let high = s.history_read_events(&node, &r, &filter, 1000).await.unwrap();
    assert_eq!(numbers(&high.values), (19..30).collect::<Vec<_>>());
    assert_eq!(high.values[0].severity(), 20);
    let bad = EventFilterBuilder::new().select("NoSuchField").build();
    let e = s.history_read_events(&node, &r, &bad, 10).await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_EVENT_FILTER_INVALID);
    // one parameter only
    let mut r = HistoryRange::between(f.time(0), f.time(1));
    r.end = None;
    let e = s.history_read_events(&node, &r, &basic(), 10).await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_HISTORY_OPERATION_INVALID);
    s.close().await.unwrap();
    f.handle.shutdown().await;
}

#[tokio::test]
async fn only_receivable_events_are_returned() {
    let f = start(MemoryEventHistoryOptions::default()).await;
    for i in 0..10 {
        f.raise(if i % 2 == 0 { &f.a } else { &f.b }, i);
    }
    let node: NodeId = SERVER.into();
    let r = HistoryRange::between(f.time(0), f.time(100));
    for (user, expected) in [
        (None, vec![0, 2, 4, 6, 8]),
        (Some("joe"), vec![0, 2, 4, 6, 8]),
        (Some("admin"), (0..10).collect()),
    ] {
        let s = f.connect(user).await;
        let v = s.history_read_events(&node, &r, &basic(), 100).await.unwrap();
        assert_eq!(numbers(&v.values), expected, "{user:?}");
        // a notifier only has its events
        let v = s.history_read_events(&f.a, &r, &basic(), 100).await.unwrap();
        assert_eq!(numbers(&v.values), [0, 2, 4, 6, 8]);
        // not recorded for itself
        assert!(s.history_read_events(&f.b, &r, &basic(), 100).await.is_err());
        s.close().await.unwrap();
    }
    // the permission to read the history of the notifier
    let entry = |role: WellKnownRole| RolePermissionType {
        role_id: role.into(),
        permissions: PermissionType(0xffff_ffff & !PermissionType::READ_HISTORY.0),
    };
    f.handle
        .address_space()
        .write()
        .set_role_permissions(&f.a, Some(vec![entry(WellKnownRole::Anonymous)]))
        .unwrap();
    let s = f.connect(None).await;
    let e = s.history_read_events(&f.a, &r, &basic(), 100).await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_USER_ACCESS_DENIED);
    s.close().await.unwrap();
    f.handle.shutdown().await;
}

#[tokio::test]
async fn bounds_and_capabilities() {
    let f = start(MemoryEventHistoryOptions {
        max_events: 5,
        ..Default::default()
    })
    .await;
    for i in 0..20 {
        f.raise(&f.a, i);
    }
    assert_eq!(f.history.len(), 5);
    assert_eq!(f.history.lost_events(), 0);
    let s = f.connect(None).await;
    let r = HistoryRange::between(f.time(0), f.time(100));
    let v = s
        .history_read_events(&SERVER.into(), &r, &basic(), 100)
        .await
        .unwrap();
    assert_eq!(numbers(&v.values), (15..20).collect::<Vec<_>>());
    let read = |id: VariableId| {
        let s = s.clone();
        async move { s.read_value(&id.into()).await.unwrap().value.unwrap() }
    };
    let events = read(VariableId::HistoryServerCapabilities_AccessHistoryEventsCapability).await;
    assert_eq!(events, Variant::Boolean(true));
    let delete = read(VariableId::HistoryServerCapabilities_DeleteEventCapability).await;
    assert_eq!(delete, Variant::Boolean(false));
    let id = v.values[0].event_id();
    let e = s.history_delete_events(&SERVER.into(), &[id]).await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED);
    s.close().await.unwrap();
    f.handle.shutdown().await;

    // by size and by age
    let small = start(MemoryEventHistoryOptions {
        max_bytes: 5_000,
        ..Default::default()
    })
    .await;
    for i in 0..100 {
        small.raise(&small.a, i);
    }
    let n = small.history.len();
    assert!((1..20).contains(&n), "{n}");
    small.handle.shutdown().await;
    let recent = start(MemoryEventHistoryOptions {
        max_age: Some(std::time::Duration::from_secs(3600)),
        ..Default::default()
    })
    .await;
    recent.raise(&recent.a, 0);
    recent.raise(&recent.a, 24 * 3600 - 60);
    assert_eq!(recent.history.len(), 1);
    recent.handle.shutdown().await;
}

#[tokio::test]
async fn deletion_and_foreign_continuation_points() {
    let f = start(MemoryEventHistoryOptions {
        deletable: true,
        ..Default::default()
    })
    .await;
    let ids: Vec<ByteString> = (0..6).map(|i| f.raise(&f.a, i)).collect();
    let hidden = f.raise(&f.b, 6);
    let s = f.connect(None).await;
    let unknown = ByteString::from(vec![1, 2, 3]);
    let results = s
        .history_delete_events(&f.a, &[ids[1].clone(), unknown, hidden])
        .await
        .unwrap();
    // the last one is not an event of A
    let missing = StatusCode::BAD_NO_ENTRY_EXISTS;
    assert_eq!(results, [StatusCode::GOOD, missing, missing]);
    let r = HistoryRange::between(f.time(0), f.time(100));
    let v = s.history_read_events(&f.a, &r, &basic(), 100).await.unwrap();
    assert_eq!(numbers(&v.values), [0, 2, 3, 4, 5]);
    assert_eq!(f.history.len(), 6);

    // a continuation point is for its session, once
    let details = opcua_rs::types::ExtensionObject::from_value(opcua_rs::types::ReadEventDetails {
        num_values_per_node: 2,
        start_time: f.time(0),
        end_time: f.time(100),
        filter: basic(),
    });
    let node = HistoryReadValueId {
        node_id: f.a.clone(),
        ..Default::default()
    };
    let read = |s: Session, n: HistoryReadValueId| {
        let d = details.clone();
        async move {
            let ttr = TimestampsToReturn::Source;
            s.history_read(d, ttr, false, vec![n]).await.unwrap().remove(0)
        }
    };
    let first = read(s.clone(), node.clone()).await;
    assert!(first.status_code.is_good() && !first.continuation_point.as_bytes().is_empty());
    let next = HistoryReadValueId {
        continuation_point: first.continuation_point,
        ..node.clone()
    };
    let other = f.connect(None).await;
    let invalid = StatusCode::BAD_CONTINUATION_POINT_INVALID;
    assert_eq!(read(other.clone(), next.clone()).await.status_code, invalid);
    assert!(read(s.clone(), next.clone()).await.status_code.is_good());
    assert_eq!(read(s.clone(), next).await.status_code, invalid);
    other.close().await.unwrap();
    s.close().await.unwrap();
    f.handle.shutdown().await;
}
