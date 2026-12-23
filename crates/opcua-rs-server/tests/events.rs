//! Event monitored items, alarms, ConditionRefresh, audit events over real channels.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::time::Duration;

use common::{MessageSecurityMode, *};
use opcua_rs_address_space::{
    ConditionOptions, EventFields, LimitAlarmKind, LimitAlarmOptions, parse_field_path,
};
use opcua_rs_address_space::{IdentityCriteria, WellKnownRole};
use opcua_rs_server::ServerLimits;
use opcua_rs_types::*;

const SECOND: Duration = Duration::from_secs(1);
const SERVER: NodeId = ObjectId::Server.node_id();
const BASE: NodeId = ObjectTypeId::BaseEventType.node_id();

fn clause(path: &str) -> SimpleAttributeOperand {
    if path == "ConditionId" {
        return SimpleAttributeOperand {
            type_definition_id: ObjectTypeId::ConditionType.into(),
            attribute_id: AttributeId::NodeId.as_u32(),
            ..Default::default()
        };
    }
    SimpleAttributeOperand {
        type_definition_id: BASE,
        browse_path: Some(parse_field_path(path)),
        attribute_id: AttributeId::Value.as_u32(),
        index_range: UaString::null(),
    }
}

fn filter(fields: &[&str], elements: Vec<ContentFilterElement>) -> ExtensionObject {
    ExtensionObject::from_value(EventFilter {
        select_clauses: Some(fields.iter().map(|f| clause(f)).collect()),
        where_clause: ContentFilter {
            elements: (!elements.is_empty()).then_some(elements),
        },
    })
}

fn severity_at_least(min: u16) -> Vec<ContentFilterElement> {
    vec![ContentFilterElement {
        filter_operator: FilterOperator::GreaterThanOrEqual,
        filter_operands: Some(vec![
            ExtensionObject::from_value(clause("Severity")),
            ExtensionObject::from_value(LiteralOperand { value: min.into() }),
        ]),
    }]
}

struct Item {
    node: NodeId,
    handle: u32,
    queue: u32,
    discard_oldest: bool,
    filter: ExtensionObject,
}

impl Item {
    fn new(node: &NodeId, handle: u32, filter: ExtensionObject) -> Self {
        Self {
            node: node.clone(),
            handle,
            queue: 0,
            discard_oldest: true,
            filter,
        }
    }
}

async fn monitor(c: &Client, subscription_id: u32, i: Item) -> MonitoredItemCreateResult {
    let r = c
        .send(CreateMonitoredItemsRequest {
            request_header: c.header(),
            subscription_id,
            timestamps_to_return: TimestampsToReturn::Both,
            items_to_create: Some(vec![MonitoredItemCreateRequest {
                item_to_monitor: ReadValueId::new(i.node, AttributeId::EventNotifier),
                monitoring_mode: MonitoringMode::Reporting,
                requested_parameters: MonitoringParameters {
                    client_handle: i.handle,
                    sampling_interval: 0.0,
                    filter: i.filter,
                    queue_size: i.queue,
                    discard_oldest: i.discard_oldest,
                },
            }]),
        })
        .await;
    match r {
        ServiceResponse::CreateMonitoredItems(r) => r.results.unwrap().remove(0),
        other => panic!("{}", other.service_result()),
    }
}

/// (client handle, fields) of the events received until `n` or a few empty messages.
async fn events(c: &Client, n: usize) -> Vec<(u32, Vec<Variant>)> {
    let mut out = Vec::new();
    let mut acks = Vec::new();
    let deadline = tokio::time::Instant::now() + if n == 0 { SECOND / 2 } else { 8 * SECOND };
    while (n == 0 || out.len() < n) && tokio::time::Instant::now() < deadline {
        let r = c.publish(std::mem::take(&mut acks)).await.unwrap();
        for eo in r.notification_message.notification_data.unwrap_or_default() {
            acks = vec![SubscriptionAcknowledgement {
                subscription_id: r.subscription_id,
                sequence_number: r.notification_message.sequence_number,
            }];
            if let Ok(l) = eo.decode_inner::<EventNotificationList>(&DecodingOptions::default()) {
                for e in l.events.unwrap() {
                    out.push((e.client_handle, e.event_fields.unwrap()));
                }
            }
        }
    }
    out
}

async fn call(c: &Client, object: &NodeId, method: impl Into<NodeId>, args: Vec<Variant>) -> StatusCode {
    let r = c
        .send(CallRequest {
            request_header: c.header(),
            methods_to_call: Some(vec![CallMethodRequest {
                object_id: object.clone(),
                method_id: method.into(),
                input_arguments: Some(args),
            }]),
        })
        .await;
    match r {
        ServiceResponse::Call(r) => r.results.unwrap().remove(0).status_code,
        other => other.service_result(),
    }
}

fn raise(s: &TestServer, source: &NodeId, message: &str, severity: u16) {
    s.handle
        .address_space()
        .read()
        .raise_event(
            source,
            &BASE,
            EventFields::new().message(message).severity(severity),
        )
        .unwrap();
}

fn messages(events: &[(u32, Vec<Variant>)]) -> Vec<String> {
    events
        .iter()
        .map(|(_, f)| match &f[0] {
            Variant::LocalizedText(t) => t.text.as_str().to_owned(),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[tokio::test]
async fn events_are_filtered_and_routed() {
    let server = start().await;
    let device = server.nodes.device.clone();
    server
        .handle
        .address_space()
        .write()
        .add_event_source(&device, &server.nodes.double)
        .unwrap();
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(50.0, 1000, 5).await.subscription_id;
    raise(&server, &SERVER, "before", 900);
    let fields = ["Message", "Severity", "SourceNode", "ConditionId"];
    let all = monitor(&c, s, Item::new(&SERVER, 1, filter(&fields, vec![]))).await;
    assert_eq!(all.status_code, StatusCode::GOOD);
    assert_eq!(all.revised_queue_size, 1000);
    let result: EventFilterResult = all
        .filter_result
        .decode_inner(&DecodingOptions::default())
        .unwrap();
    assert_eq!(result.select_clause_results, Some(vec![StatusCode::GOOD; 4]));
    let severe = Item::new(&device, 2, filter(&fields, severity_at_least(500)));
    assert!(monitor(&c, s, severe).await.status_code.is_good());

    raise(&server, &server.nodes.double, "low", 100);
    raise(&server, &server.nodes.double, "high", 800);
    raise(&server, &SERVER, "server", 800);
    let mut got = events(&c, 4).await;
    got.sort_by_key(|(h, _)| *h);
    assert_eq!(messages(&got), ["low", "high", "server", "high"]);
    assert_eq!(got.iter().map(|(h, _)| *h).collect::<Vec<_>>(), [1, 1, 1, 2]);
    assert_eq!(
        got[1].1[1..],
        [
            Variant::UInt16(800),
            Variant::from(server.nodes.double.clone()),
            Variant::Empty
        ]
    );
    server.handle.shutdown().await;
}

#[tokio::test]
async fn invalid_event_items() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(50.0, 1000, 5).await.subscription_id;
    let ok = || filter(&["Message"], vec![]);
    let cases = [
        (
            &SERVER,
            ExtensionObject::null(),
            StatusCode::BAD_FILTER_NOT_ALLOWED,
        ),
        (&SERVER, deadband(0, 0.0), StatusCode::BAD_FILTER_NOT_ALLOWED),
        (
            &SERVER,
            filter(&["Nope"], vec![]),
            StatusCode::BAD_EVENT_FILTER_INVALID,
        ),
        // a variable has no EventNotifier; the device does not notify events
        (&server.nodes.double, ok(), StatusCode::BAD_ATTRIBUTE_ID_INVALID),
        (&server.nodes.device, ok(), StatusCode::BAD_NOT_SUPPORTED),
    ];
    for (node, f, expected) in cases {
        let r = monitor(&c, s, Item::new(node, 1, f)).await;
        assert_eq!(r.status_code, expected, "{node}");
    }
    // the result explains what is wrong
    let bad_where = vec![ContentFilterElement {
        filter_operator: FilterOperator::Not,
        filter_operands: None,
    }];
    let r = monitor(&c, s, Item::new(&SERVER, 1, filter(&["Message"], bad_where))).await;
    assert_eq!(r.status_code, StatusCode::BAD_EVENT_FILTER_INVALID);
    let result: EventFilterResult = r.filter_result.decode_inner(&DecodingOptions::default()).unwrap();
    assert_eq!(
        result.where_clause_result.element_results.unwrap()[0].status_code,
        StatusCode::BAD_FILTER_OPERAND_COUNT_MISMATCH
    );
    server.handle.shutdown().await;
}

#[tokio::test]
async fn queue_overflow_event() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(200.0, 1000, 5).await.subscription_id;
    // consume the initial keep-alive
    c.publish(vec![]).await.unwrap();
    for (handle, discard_oldest) in [(1, true), (2, false)] {
        let item = Item {
            queue: 3,
            discard_oldest,
            ..Item::new(
                &SERVER,
                handle,
                filter(&["Message", "EventType"], severity_at_least(5)),
            )
        };
        assert_eq!(monitor(&c, s, item).await.revised_queue_size, 3);
    }
    for i in 0..10 {
        raise(&server, &SERVER, &format!("m{i}"), 10);
    }
    let got = events(&c, 8).await;
    let of = |h: u32| -> Vec<_> { got.iter().filter(|(x, _)| *x == h).cloned().collect() };
    let overflow = Variant::from(ObjectTypeId::EventQueueOverflowEventType.node_id());
    let (first, second) = (of(1), of(2));
    assert_eq!(first[0].1[1], overflow);
    assert_eq!(messages(&first[1..]), ["m7", "m8", "m9"]);
    assert_eq!(second[3].1[1], overflow);
    assert_eq!(messages(&second[..3]), ["m0", "m1", "m9"]);
    server.handle.shutdown().await;
}

#[tokio::test]
async fn modify_mode_and_delete() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(50.0, 1000, 5).await.subscription_id;
    let item = monitor(&c, s, Item::new(&SERVER, 1, filter(&["Message"], vec![]))).await;
    let modify = |f: ExtensionObject| {
        let c = &c;
        async move {
            let r = c
                .send(ModifyMonitoredItemsRequest {
                    request_header: c.header(),
                    subscription_id: s,
                    timestamps_to_return: TimestampsToReturn::Both,
                    items_to_modify: Some(vec![MonitoredItemModifyRequest {
                        monitored_item_id: item.monitored_item_id,
                        requested_parameters: MonitoringParameters {
                            client_handle: 7,
                            filter: f,
                            queue_size: 20,
                            ..Default::default()
                        },
                    }]),
                })
                .await;
            let ServiceResponse::ModifyMonitoredItems(r) = r else {
                panic!("{r:?}")
            };
            r.results.unwrap().remove(0)
        }
    };
    let r = modify(filter(&["Nope"], vec![])).await;
    assert_eq!(r.status_code, StatusCode::BAD_EVENT_FILTER_INVALID);
    assert!(!r.filter_result.is_null());
    let r = modify(filter(&["Message", "Severity"], severity_at_least(500))).await;
    assert_eq!((r.status_code, r.revised_queue_size), (StatusCode::GOOD, 20));
    raise(&server, &SERVER, "low", 1);
    raise(&server, &SERVER, "high", 600);
    let got = events(&c, 1).await;
    assert_eq!(messages(&got), ["high"]);
    assert_eq!((got[0].0, got[0].1.len()), (7, 2));

    let set_mode = |mode| {
        let c = &c;
        async move {
            c.send(SetMonitoringModeRequest {
                request_header: c.header(),
                subscription_id: s,
                monitoring_mode: mode,
                monitored_item_ids: Some(vec![item.monitored_item_id]),
            })
            .await
        }
    };
    set_mode(MonitoringMode::Disabled).await;
    raise(&server, &SERVER, "disabled", 600);
    tokio::time::sleep(SECOND / 5).await;
    set_mode(MonitoringMode::Reporting).await;
    raise(&server, &SERVER, "enabled", 600);
    assert_eq!(messages(&events(&c, 1).await), ["enabled"]);
    c.send(DeleteMonitoredItemsRequest {
        request_header: c.header(),
        subscription_id: s,
        monitored_item_ids: Some(vec![item.monitored_item_id]),
    })
    .await;
    raise(&server, &SERVER, "deleted", 600);
    assert!(events(&c, 0).await.is_empty());
    server.handle.shutdown().await;
}

#[tokio::test]
async fn receive_events_permission() {
    let server = start().await;
    let device = server.nodes.device.clone();
    {
        let mut space = server.handle.address_space().write();
        // the device can only be observed by authenticated users
        space
            .set_role_permissions(
                &device,
                Some(vec![RolePermissionType {
                    role_id: ObjectId::WellKnownRole_AuthenticatedUser.into(),
                    permissions: PermissionType::BROWSE | PermissionType::RECEIVE_EVENTS,
                }]),
            )
            .unwrap();
        space.add_event_source(&SERVER, &device).unwrap();
        space.add_notifier(&SERVER, &device).unwrap();
    }
    let mut clients = Vec::new();
    for c in [
        Client::anonymous(&server).await,
        Client::user(&server, "user1", PASSWORD).await,
    ] {
        let s = c.create_subscription(50.0, 1000, 5).await.subscription_id;
        let r = monitor(&c, s, Item::new(&SERVER, 1, filter(&["Message"], vec![]))).await;
        assert!(r.status_code.is_good());
        let own = monitor(&c, s, Item::new(&device, 2, filter(&["Message"], vec![]))).await;
        clients.push((c, own.status_code));
    }
    assert_eq!(clients[0].1, StatusCode::BAD_USER_ACCESS_DENIED);
    assert_eq!(clients[1].1, StatusCode::GOOD);
    raise(&server, &device, "secret", 100);
    raise(&server, &SERVER, "public", 100);
    assert_eq!(messages(&events(&clients[0].0, 1).await), ["public"]);
    assert_eq!(events(&clients[1].0, 3).await.len(), 3);
    server.handle.shutdown().await;
}

const ALARM_FIELDS: [&str; 8] = [
    "Message",
    "EventType",
    "EventId",
    "ConditionId",
    "ActiveState.Id",
    "AckedState.Id",
    "ConfirmedState.Id",
    "Retain",
];

fn add_alarm(server: &TestServer) -> NodeId {
    let mut space = server.handle.address_space().write();
    space
        .instantiate_exclusive_limit_alarm(
            LimitAlarmKind::Level,
            LimitAlarmOptions {
                condition: ConditionOptions {
                    browse_name: QualifiedName::new(server.nodes.ns, "Alarm"),
                    condition_source: server.nodes.double.clone(),
                    component_of: Some(server.nodes.device.clone()),
                    confirmable: true,
                    shelvable: true,
                    ..Default::default()
                },
                input_node: server.nodes.double.clone(),
                high_limit: Some(80.0),
                ..Default::default()
            },
        )
        .unwrap()
}

#[tokio::test]
async fn alarm_driven_by_a_client_write() {
    let server = start().await;
    let alarm = add_alarm(&server);
    let c = Client::user(&server, "user1", PASSWORD).await;
    let s = c.create_subscription(50.0, 1000, 5).await.subscription_id;
    monitor(&c, s, Item::new(&SERVER, 1, filter(&ALARM_FIELDS, vec![]))).await;
    let yes = Variant::Boolean(true);
    let no = Variant::Boolean(false);

    assert!(c.write_value(&server.nodes.double, 90.0).await.is_good());
    let e = events(&c, 1).await.remove(0).1;
    assert_eq!(e[3], Variant::from(alarm.clone()));
    assert_eq!(e[4..], [yes.clone(), no.clone(), yes.clone(), yes.clone()]);

    let ack = MethodId::AcknowledgeableConditionType_Acknowledge;
    let confirm = MethodId::AcknowledgeableConditionType_Confirm;
    let args = |id: &Variant| vec![id.clone(), Variant::from(LocalizedText::text("ok"))];
    let unknown = Variant::ByteString(ByteString::from(vec![1, 2, 3]));
    assert_eq!(
        call(&c, &alarm, ack, args(&unknown)).await,
        StatusCode::BAD_EVENT_ID_UNKNOWN
    );
    assert_eq!(call(&c, &alarm, ack, args(&e[2])).await, StatusCode::GOOD);
    assert_eq!(
        call(&c, &alarm, ack, args(&e[2])).await,
        StatusCode::BAD_CONDITION_BRANCH_ALREADY_ACKED
    );
    let acked = events(&c, 1).await.remove(0).1;
    assert_eq!(acked[4..], [yes.clone(), yes.clone(), no.clone(), yes.clone()]);
    assert_eq!(call(&c, &alarm, confirm, args(&acked[2])).await, StatusCode::GOOD);
    assert!(c.write_value(&server.nodes.double, 10.0).await.is_good());
    let got = events(&c, 2).await;
    assert_eq!(got[1].1[4..], [no.clone(), yes.clone(), yes.clone(), no]);
    server.handle.shutdown().await;
}

#[tokio::test]
async fn timed_shelving_expires_on_the_server() {
    let server = start().await;
    let alarm = add_alarm(&server);
    let shelving = {
        let space = server.handle.address_space().read();
        space.find_child(&alarm, &"ShelvingState".into()).unwrap().clone()
    };
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(50.0, 1000, 5).await.subscription_id;
    let f = filter(&["Message", "ShelvingState.CurrentState"], vec![]);
    monitor(&c, s, Item::new(&SERVER, 1, f)).await;
    let timed = MethodId::ShelvedStateMachineType_TimedShelve;
    let status = call(&c, &shelving, timed, vec![Variant::Double(300.0)]).await;
    assert_eq!(status, StatusCode::GOOD);
    let states: Vec<String> = events(&c, 2)
        .await
        .into_iter()
        .map(|(_, f)| match &f[1] {
            Variant::LocalizedText(t) => t.text.as_str().to_owned(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(states, ["Timed Shelved", "Unshelved"]);
    server.handle.shutdown().await;
}

#[tokio::test]
async fn condition_refresh_is_private() {
    let server = start().await;
    add_alarm(&server);
    server.set_value(&server.nodes.double, 90.0);
    let c = Client::anonymous(&server).await;
    let other = Client::anonymous(&server).await;
    let condition_type: NodeId = ObjectTypeId::ConditionType.into();
    let refresh = MethodId::ConditionType_ConditionRefresh;
    let refresh2 = MethodId::ConditionType_ConditionRefresh2;
    let s = c.create_subscription(50.0, 1000, 5).await.subscription_id;
    let s2 = other.create_subscription(50.0, 1000, 5).await.subscription_id;
    let id = |i: u32| Variant::UInt32(i);
    // no event item yet
    assert_eq!(
        call(&c, &condition_type, refresh, vec![id(s)]).await,
        StatusCode::GOOD
    );
    let a = monitor(&c, s, Item::new(&SERVER, 1, filter(&ALARM_FIELDS, vec![]))).await;
    // the where clause applies to the conditions, not to RefreshStart / RefreshEnd
    let b = Item::new(&SERVER, 2, filter(&ALARM_FIELDS, severity_at_least(1000)));
    monitor(&c, s, b).await;
    monitor(&other, s2, Item::new(&SERVER, 1, filter(&ALARM_FIELDS, vec![]))).await;

    for (method, args, expected) in [
        (refresh, vec![id(s2)], StatusCode::BAD_SUBSCRIPTION_ID_INVALID),
        (refresh, vec![], StatusCode::BAD_ARGUMENTS_MISSING),
        (refresh, vec![Variant::Int32(1)], StatusCode::BAD_INVALID_ARGUMENT),
        (
            refresh2,
            vec![id(s), id(999)],
            StatusCode::BAD_MONITORED_ITEM_ID_INVALID,
        ),
    ] {
        assert_eq!(call(&c, &condition_type, method, args).await, expected);
    }
    assert_eq!(
        call(&c, &condition_type, refresh, vec![id(s)]).await,
        StatusCode::GOOD
    );
    let types = |got: &[(u32, Vec<Variant>)], h: u32| -> Vec<Variant> {
        got.iter()
            .filter(|(x, _)| *x == h)
            .map(|(_, f)| f[1].clone())
            .collect()
    };
    let ty = |t: ObjectTypeId| Variant::from(t.node_id());
    let (start, end) = (
        ty(ObjectTypeId::RefreshStartEventType),
        ty(ObjectTypeId::RefreshEndEventType),
    );
    let full = [
        start.clone(),
        ty(ObjectTypeId::ExclusiveLevelAlarmType),
        end.clone(),
    ];
    let got = events(&c, 5).await;
    assert_eq!(types(&got, 1), full);
    assert_eq!(types(&got, 2), [start, end]);
    let args = vec![id(s), id(a.monitored_item_id)];
    assert_eq!(call(&c, &condition_type, refresh2, args).await, StatusCode::GOOD);
    let got = events(&c, 3).await;
    assert_eq!(types(&got, 1), full);
    assert!(types(&got, 2).is_empty());
    assert!(events(&other, 0).await.is_empty());
    server.handle.shutdown().await;
}

#[tokio::test]
async fn audit_events() {
    let server = start_with(|b| b.allow_anonymous(true).audit_events(true)).await;
    let admin = secure_admin(&server).await;
    let user = Client::anonymous(&server).await;
    // audit events reveal names and values: not over an unencrypted channel
    let clear = Client::user(&server, "admin", ADMIN_PASSWORD).await;
    assert_eq!(
        admin.read_value(&VariableId::Server_Auditing.into()).await.value,
        Some(Variant::Boolean(true))
    );
    let fields = [
        "Message",
        "EventType",
        "Status",
        "SourceNode",
        "OldValue",
        "NewValue",
        "MethodId",
    ];
    for c in [&admin, &user, &clear] {
        let s = c.create_subscription(50.0, 1000, 5).await.subscription_id;
        let r = monitor(c, s, Item::new(&SERVER, 1, filter(&fields, vec![]))).await;
        assert!(r.status_code.is_good());
    }
    let double = server.nodes.double.clone();
    assert!(user.write_value(&double, 5.0).await.is_good());
    assert!(user.write_value(&server.nodes.read_only, 5i32).await.is_bad());
    let status = call(&user, &server.nodes.device, server.nodes.add.clone(), vec![]).await;
    assert_eq!(status, StatusCode::BAD_ARGUMENTS_MISSING);
    let third = Client::anonymous(&server).await;
    third
        .send(CloseSessionRequest {
            request_header: third.header(),
            delete_subscriptions: true,
        })
        .await;
    let got = events(&admin, 6).await;
    let ty = |t: ObjectTypeId| Variant::from(t.node_id());
    let types: Vec<Variant> = got.iter().map(|(_, f)| f[1].clone()).collect();
    assert_eq!(
        types,
        [
            ty(ObjectTypeId::AuditWriteUpdateEventType),
            ty(ObjectTypeId::AuditWriteUpdateEventType),
            ty(ObjectTypeId::AuditUpdateMethodEventType),
            ty(ObjectTypeId::AuditCreateSessionEventType),
            ty(ObjectTypeId::AuditActivateSessionEventType),
            ty(ObjectTypeId::AuditSessionEventType),
        ]
    );
    assert_eq!(
        got[0].1[2..6],
        [
            Variant::Boolean(true),
            Variant::from(double),
            Variant::Double(0.0),
            Variant::Double(5.0)
        ]
    );
    assert_eq!(got[1].1[2], Variant::Boolean(false));
    assert_eq!(got[2].1[6], Variant::from(server.nodes.add.clone()));
    assert!(events(&user, 0).await.is_empty(), "not an administrator");
    assert!(events(&clear, 0).await.is_empty(), "not encrypted");
    server.handle.shutdown().await;
}

#[tokio::test]
async fn event_item_limit() {
    let server = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_event_items_per_subscription: 2,
            ..Default::default()
        })
    })
    .await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(50.0, 1000, 5).await.subscription_id;
    let mut status = Vec::new();
    for h in 0..3 {
        let item = Item::new(&SERVER, h, filter(&["Message"], vec![]));
        status.push(monitor(&c, s, item).await.status_code);
    }
    assert_eq!(
        status,
        [
            StatusCode::GOOD,
            StatusCode::GOOD,
            StatusCode::BAD_TOO_MANY_MONITORED_ITEMS
        ]
    );
    server.handle.shutdown().await;
}

async fn secure_admin(server: &TestServer) -> Client {
    let mut c = Client::connect(
        server,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;
    c.create_session().await;
    c.activate_user("admin", ADMIN_PASSWORD).await.unwrap();
    c
}

fn restrict(server: &TestServer, node: &NodeId, role: WellKnownRole) {
    let permissions = PermissionType::BROWSE | PermissionType::RECEIVE_EVENTS;
    let entry = RolePermissionType {
        role_id: role.node_id(),
        permissions,
    };
    let mut space = server.handle.address_space().write();
    space.set_role_permissions(node, Some(vec![entry])).unwrap();
}

/// Long enough for the subscription task to queue the events, no Publish request sent.
async fn settle() {
    tokio::time::sleep(SECOND / 5).await;
}

/// The events received for a user are not given to the next user of the session: neither those
/// in the queue, nor the messages kept for Republish.
#[tokio::test]
async fn events_of_the_previous_user_are_dropped() {
    let server = start().await;
    let mut c = Client::user(&server, "admin", ADMIN_PASSWORD).await;
    let s = c.create_subscription(50.0, 1000, 5).await.subscription_id;
    monitor(&c, s, Item::new(&SERVER, 1, filter(&["Message"], vec![]))).await;
    raise(&server, &SERVER, "sent", 1);
    let sequence_number = loop {
        let m = c.publish(vec![]).await.unwrap().notification_message;
        if m.notification_data.is_some_and(|d| !d.is_empty()) {
            break m.sequence_number;
        }
    };
    raise(&server, &SERVER, "queued", 1);
    settle().await;
    c.activate_user("user1", PASSWORD).await.unwrap();
    raise(&server, &SERVER, "new", 1);
    assert_eq!(messages(&events(&c, 1).await), ["new"]);
    let r = c
        .send(RepublishRequest {
            request_header: c.header(),
            subscription_id: s,
            retransmit_sequence_number: sequence_number,
        })
        .await;
    assert_eq!(r.service_result(), StatusCode::BAD_MESSAGE_NOT_AVAILABLE);
    server.handle.shutdown().await;
}

/// Revoking a role drops the queued events it gave access to, and stops the item monitoring a
/// node the user may no longer observe.
#[tokio::test]
async fn revoked_role_stops_the_events() {
    let user1 = || IdentityCriteria::UserName("user1".into());
    let server = start_with(|b| b.role_mapping(WellKnownRole::Operator, user1())).await;
    let device = server.nodes.device.clone();
    server
        .handle
        .address_space()
        .write()
        .add_notifier(&SERVER, &device)
        .unwrap();
    restrict(&server, &device, WellKnownRole::Operator);
    let c = Client::user(&server, "user1", PASSWORD).await;
    let s = c.create_subscription(50.0, 1000, 5).await.subscription_id;
    for (node, handle) in [(&SERVER, 1), (&device, 2)] {
        let r = monitor(&c, s, Item::new(node, handle, filter(&["Message"], vec![]))).await;
        assert_eq!(r.status_code, StatusCode::GOOD);
    }
    raise(&server, &device, "secret", 1);
    raise(&server, &SERVER, "public", 1);
    settle().await;
    server
        .handle
        .address_space()
        .write()
        .remove_role_identity(&WellKnownRole::Operator.node_id(), &user1().to_rule())
        .unwrap();
    tokio::time::sleep(SECOND).await;
    raise(&server, &device, "secret 2", 1);
    raise(&server, &SERVER, "public 2", 1);
    let got = events(&c, 2).await;
    assert_eq!(messages(&got), ["public", "public 2"]);
    assert!(got.iter().all(|(h, _)| *h == 1));
    server.handle.shutdown().await;
}

/// AccessRestrictions apply to events: nothing about an encryption-only node in clear.
#[tokio::test]
async fn restricted_sources_need_an_encrypted_channel() {
    let server = start().await;
    let device = server.nodes.device.clone();
    {
        let mut space = server.handle.address_space().write();
        space.add_notifier(&SERVER, &device).unwrap();
        space
            .set_access_restrictions(&device, Some(AccessRestrictionType::ENCRYPTION_REQUIRED))
            .unwrap();
    }
    let clear = Client::user(&server, "admin", ADMIN_PASSWORD).await;
    let secure = secure_admin(&server).await;
    let mut own = Vec::new();
    for c in [&clear, &secure] {
        let s = c.create_subscription(50.0, 1000, 5).await.subscription_id;
        monitor(c, s, Item::new(&SERVER, 1, filter(&["Message"], vec![]))).await;
        let r = monitor(c, s, Item::new(&device, 2, filter(&["Message"], vec![]))).await;
        own.push(r.status_code);
    }
    assert_eq!(
        own,
        [StatusCode::BAD_SECURITY_MODE_INSUFFICIENT, StatusCode::GOOD]
    );
    raise(&server, &device, "secret", 1);
    raise(&server, &SERVER, "public", 1);
    assert_eq!(messages(&events(&clear, 1).await), ["public"]);
    assert_eq!(events(&secure, 3).await.len(), 3);
    server.handle.shutdown().await;
}

#[tokio::test]
async fn model_change_event() {
    let server = start_with(|b| b.node_management(true)).await;
    let c = Client::user(&server, "admin", ADMIN_PASSWORD).await;
    let s = c.create_subscription(50.0, 1000, 5).await.subscription_id;
    let f = filter(&["EventType", "Changes"], vec![]);
    monitor(&c, s, Item::new(&SERVER, 1, f)).await;
    let attributes = ObjectAttributes {
        display_name: "Added".into(),
        specified_attributes: 1 << 6,
        ..Default::default()
    };
    let r = c
        .send(AddNodesRequest {
            request_header: c.header(),
            nodes_to_add: Some(vec![AddNodesItem {
                parent_node_id: ObjectId::ObjectsFolder.into(),
                reference_type_id: ReferenceTypeId::Organizes.into(),
                requested_new_node_id: ExpandedNodeId::new(NodeId::string(server.nodes.ns, "Added")),
                browse_name: QualifiedName::new(server.nodes.ns, "Added"),
                node_class: NodeClass::Object,
                node_attributes: ExtensionObject::from_value(attributes),
                type_definition: ObjectTypeId::BaseObjectType.into(),
            }]),
        })
        .await;
    let ServiceResponse::AddNodes(r) = r else {
        panic!("{r:?}")
    };
    assert_eq!(r.results.unwrap()[0].status_code, StatusCode::GOOD);
    let e = events(&c, 1).await.remove(0).1;
    assert_eq!(
        e[0],
        Variant::from(ObjectTypeId::GeneralModelChangeEventType.node_id())
    );
    let changes = e[1].as_array().unwrap();
    let Some(Variant::ExtensionObject(first)) = changes.values.get(0) else {
        panic!("{:?}", e[1])
    };
    let first: ModelChangeStructureDataType = first.decode_inner(&DecodingOptions::default()).unwrap();
    assert_eq!(first.affected, NodeId::string(server.nodes.ns, "Added"));
    server.handle.shutdown().await;
}
