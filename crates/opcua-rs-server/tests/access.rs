//! Negative tests of the access control: roles, AccessRestrictions, session isolation,
//! diagnostics, channel binding, memory budget.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{MessageSecurityMode, *};
use opcua_rs_address_space::ChannelProtection;
use opcua_rs_secure_channel::ChannelError;
use opcua_rs_server::*;
use opcua_rs_types::additional_header::{EcdhKey, ecdh_policy_uri_header, read_ecdh_key};
use opcua_rs_types::*;
use std::time::Duration;

const DENIED: StatusCode = StatusCode::BAD_USER_ACCESS_DENIED;

fn read_write() -> PermissionType {
    PermissionType::BROWSE | PermissionType::READ | PermissionType::WRITE | PermissionType::CALL
}

fn grant(server: &TestServer, node: &NodeId, roles: &[WellKnownRole]) {
    let p = roles
        .iter()
        .map(|r| RolePermissionType {
            role_id: r.node_id(),
            permissions: read_write(),
        })
        .collect();
    server
        .handle
        .address_space()
        .write()
        .set_role_permissions(node, Some(p))
        .unwrap();
}

async fn secure_user(server: &TestServer, user: &str, password: &str) -> Client {
    let mut c = Client::connect(
        server,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;
    c.create_session().await;
    c.activate_user(user, password).await.unwrap();
    c
}

async fn call(
    c: &Client,
    object: impl Into<NodeId>,
    method: impl Into<NodeId>,
    args: Vec<Variant>,
) -> StatusCode {
    let r = c
        .send(CallRequest {
            request_header: c.header(),
            methods_to_call: Some(vec![CallMethodRequest {
                object_id: object.into(),
                method_id: method.into(),
                input_arguments: Some(args),
            }]),
        })
        .await;
    match r {
        ServiceResponse::Call(r) => r.results.unwrap()[0].status_code,
        other => other.service_result(),
    }
}

fn rule(user: &str) -> Variant {
    ExtensionObject::from_value(IdentityCriteria::UserName(user.into()).to_rule()).into()
}

#[tokio::test]
async fn roles_come_from_the_configuration_and_the_user_store() {
    let mut store = users();
    assert!(store.set_user_roles("user1", [WellKnownRole::Observer]));
    assert!(!store.set_user_roles("nobody", [WellKnownRole::Observer]));
    let s = start_with(|b| {
        b.allow_anonymous(true).users(store).role_mapping(
            WellKnownRole::Operator,
            IdentityCriteria::UserName("user1".into()),
        )
    })
    .await;
    grant(&s, &s.nodes.double, &[WellKnownRole::Operator]);
    grant(&s, &s.nodes.text, &[WellKnownRole::Observer]);
    let anonymous = Client::anonymous(&s).await;
    let user = Client::user(&s, "user1", PASSWORD).await;
    for node in [&s.nodes.double, &s.nodes.text] {
        assert_eq!(anonymous.read_value(node).await.status(), DENIED);
        assert!(user.read_value(node).await.status().is_good());
    }
    assert_eq!(anonymous.write_value(&s.nodes.double, 1.0).await, DENIED);
    assert_eq!(user.write_value(&s.nodes.double, 1.0).await, StatusCode::GOOD);
}

/// A role mapped to an application is granted for the certificate of a secured channel only,
/// not for the URI claimed in CreateSession over None.
#[tokio::test]
async fn application_role_needs_an_authenticated_application() {
    let s = start_with(|b| {
        b.allow_anonymous(true).role_mapping(
            WellKnownRole::Operator,
            IdentityCriteria::Application("urn:localhost:test-client".into()),
        )
    })
    .await;
    grant(&s, &s.nodes.double, &[WellKnownRole::Operator]);
    let claimed = Client::anonymous(&s).await;
    assert_eq!(claimed.read_value(&s.nodes.double).await.status(), DENIED);
    let mut proven = Client::connect(
        &s,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;
    proven.create_session().await;
    proven.activate_anonymous().await.unwrap();
    assert!(proven.read_value(&s.nodes.double).await.status().is_good());
}

/// RoleSet methods: disabled by default, SecurityAdmin only, and applied to open sessions.
#[tokio::test]
async fn roles_are_granted_and_revoked_at_run_time() {
    let operator = WellKnownRole::Operator.node_id();
    let add = MethodId::RoleType_AddIdentity.node_id();
    let remove = MethodId::RoleType_RemoveIdentity.node_id();
    {
        let s = start().await;
        let admin = Client::user(&s, "admin", ADMIN_PASSWORD).await;
        assert!(
            call(&admin, operator.clone(), add.clone(), vec![rule("user1")])
                .await
                .is_bad()
        );
    }
    let s = start_with(|b| b.allow_anonymous(true).role_management(true)).await;
    grant(&s, &s.nodes.double, &[WellKnownRole::Operator]);
    let user = Client::user(&s, "user1", PASSWORD).await;
    let admin = Client::user(&s, "admin", ADMIN_PASSWORD).await;
    // no self service
    for role in [WellKnownRole::Operator, WellKnownRole::SecurityAdmin] {
        assert_eq!(
            call(&user, role.node_id(), add.clone(), vec![rule("user1")]).await,
            DENIED
        );
    }
    assert_eq!(user.read_value(&s.nodes.double).await.status(), DENIED);

    // the monitored item is accepted but reports the denial
    let sub = user.create_subscription(50.0, 1000, 10).await.subscription_id;
    let item = user
        .monitor(sub, &s.nodes.double, 1, 50.0, 10, ExtensionObject::null())
        .await;
    assert!(item.status_code.is_good());
    let v = user.collect(1, 1, Duration::from_secs(5)).await;
    assert_eq!((v[0].status(), &v[0].value), (DENIED, &None));

    assert_eq!(
        call(&admin, operator.clone(), add, vec![rule("user1")]).await,
        StatusCode::GOOD
    );
    let v = user.collect(1, 1, Duration::from_secs(5)).await;
    assert!(double(&v[0]).abs() < f64::EPSILON);
    assert!(user.read_value(&s.nodes.double).await.status().is_good());

    assert_eq!(
        call(&admin, operator, remove, vec![rule("user1")]).await,
        StatusCode::GOOD
    );
    let v = user.collect(1, 1, Duration::from_secs(5)).await;
    assert_eq!(v[0].status(), DENIED);
    // changes made after the revocation are not delivered
    s.set_value(&s.nodes.double, 42.0);
    assert_eq!(user.read_value(&s.nodes.double).await.status(), DENIED);
    let v = user.collect(1, 1, Duration::from_millis(700)).await;
    assert!(v.iter().all(|v| v.value.is_none()), "{v:?}");
}

/// Values queued for a user are not delivered to the next user of the session.
#[tokio::test]
async fn another_user_of_the_session_gets_nothing_from_the_previous_one() {
    let s = start_with(|b| b.allow_anonymous(true)).await;
    grant(&s, &s.nodes.double, &[WellKnownRole::SecurityAdmin]);
    s.set_value(&s.nodes.double, 7.0);
    let mut c = Client::user(&s, "admin", ADMIN_PASSWORD).await;
    let sub = c.create_subscription(50.0, 1000, 10).await.subscription_id;
    c.monitor(sub, &s.nodes.double, 1, 50.0, 10, ExtensionObject::null())
        .await;
    // one delivered message, kept for Republish
    let r = c.publish(vec![]).await.unwrap();
    let seq = r.notification_message.sequence_number;
    assert!(!data_changes(&r.notification_message, 1).is_empty());
    // and values still in the queue
    s.set_value(&s.nodes.double, 8.0);
    tokio::time::sleep(Duration::from_millis(200)).await;
    c.activate_user("user1", PASSWORD).await.unwrap();
    let republished = c
        .send(RepublishRequest {
            request_header: c.header(),
            subscription_id: sub,
            retransmit_sequence_number: seq,
        })
        .await;
    assert_eq!(
        republished.service_result(),
        StatusCode::BAD_MESSAGE_NOT_AVAILABLE
    );
    let v = c.collect(1, 1, Duration::from_secs(5)).await;
    assert!(
        !v.is_empty() && v.iter().all(|v| v.value.is_none() && v.status() == DENIED),
        "{v:?}"
    );
}

#[tokio::test]
async fn access_restrictions_apply_to_the_channel() {
    let s = start().await;
    s.handle
        .address_space()
        .write()
        .set_access_restrictions(&s.nodes.double, Some(AccessRestrictionType::ENCRYPTION_REQUIRED))
        .unwrap();
    let insufficient = StatusCode::BAD_SECURITY_MODE_INSUFFICIENT;
    // even for administrators
    let c = Client::user(&s, "admin", ADMIN_PASSWORD).await;
    assert_eq!(c.read_value(&s.nodes.double).await.status(), insufficient);
    assert_eq!(c.write_value(&s.nodes.double, 1.0).await, insufficient);
    let sub = c.create_subscription(50.0, 1000, 10).await.subscription_id;
    let item = c
        .monitor(sub, &s.nodes.double, 1, 50.0, 1, ExtensionObject::null())
        .await;
    assert_eq!(item.status_code, insufficient);
    let c = secure_user(&s, "user1", PASSWORD).await;
    assert!(c.read_value(&s.nodes.double).await.status().is_good());
}

#[tokio::test]
async fn translate_browse_paths_hides_unreadable_nodes() {
    let s = start().await;
    grant(&s, &s.nodes.device, &[WellKnownRole::SecurityAdmin]);
    let translate = |c: &Client| TranslateBrowsePathsToNodeIdsRequest {
        request_header: c.header(),
        browse_paths: Some(vec![BrowsePath {
            starting_node: ObjectId::ObjectsFolder.into(),
            relative_path: RelativePath {
                elements: Some(vec![RelativePathElement {
                    reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
                    is_inverse: false,
                    include_subtypes: true,
                    target_name: QualifiedName::new(s.nodes.ns, "Device"),
                }]),
            },
        }]),
    };
    let status = |r: ServiceResponse| match r {
        ServiceResponse::TranslateBrowsePathsToNodeIds(r) => r.results.unwrap()[0].status_code,
        other => other.service_result(),
    };
    let c = Client::anonymous(&s).await;
    let r = c.send(translate(&c)).await;
    assert_eq!(status(r), StatusCode::BAD_NO_MATCH);
    let c = Client::user(&s, "admin", ADMIN_PASSWORD).await;
    let r = c.send(translate(&c)).await;
    assert_eq!(status(r), StatusCode::GOOD);
}

// ------------------------------------------------------------------ cross-session access

/// Anonymous sessions share an identity: the client application must match to take over a
/// subscription.
#[tokio::test]
async fn anonymous_subscription_is_not_transferred_to_another_application() {
    let s = start().await;
    let victim = Client::anonymous(&s).await;
    let sub = victim.create_subscription(100.0, 1000, 10).await.subscription_id;
    let mut thief = Client::connect(
        &s,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;
    thief.create_session().await;
    thief.activate_anonymous().await.unwrap();
    let transfer = |c: &Client| TransferSubscriptionsRequest {
        request_header: c.header(),
        subscription_ids: Some(vec![sub]),
        send_initial_values: true,
    };
    let status = |r: ServiceResponse| match r {
        ServiceResponse::TransferSubscriptions(r) => r.results.unwrap()[0].status_code,
        other => other.service_result(),
    };
    let r = thief.send(transfer(&thief)).await;
    assert_eq!(status(r), DENIED);
    // the same application may (reconnection)
    let same = Client::anonymous(&s).await;
    let r = same.send(transfer(&same)).await;
    assert_eq!(status(r), StatusCode::GOOD);
}

// ------------------------------------------------------------------ diagnostics

fn arrays() -> [NodeId; 2] {
    [
        VariableId::Server_ServerDiagnostics_SessionsDiagnosticsSummary_SessionDiagnosticsArray.node_id(),
        VariableId::Server_ServerDiagnostics_SubscriptionDiagnosticsArray.node_id(),
    ]
}

fn security_array() -> NodeId {
    VariableId::Server_ServerDiagnostics_SessionsDiagnosticsSummary_SessionSecurityDiagnosticsArray.node_id()
}

fn structures<T: UaStructure>(dv: &DataValue) -> Vec<T> {
    let Some(Variant::Array(a)) = &dv.value else {
        panic!("not an array: {dv:?}")
    };
    let ArrayValues::ExtensionObject(list) = &a.values else {
        panic!("not structures: {dv:?}")
    };
    list.iter()
        .map(|eo| eo.decode_inner::<T>(&DecodingOptions::default()).unwrap())
        .collect()
}

#[tokio::test]
async fn diagnostics_values_and_access() {
    let s = start().await;
    let user = Client::user(&s, "user1", PASSWORD).await;
    let sub = user.create_subscription(100.0, 1000, 10).await.subscription_id;
    user.monitor(sub, &s.nodes.double, 1, 100.0, 1, ExtensionObject::null())
        .await;
    user.publish(vec![]).await.unwrap();
    let anonymous = Client::anonymous(&s).await;
    for c in [&user, &anonymous] {
        for id in arrays().iter().chain([&security_array()]) {
            assert!(c.read_value(id).await.value.is_none(), "{id}");
        }
    }
    let admin = secure_user(&s, "admin", ADMIN_PASSWORD).await;
    let [sessions, subscriptions] = arrays();
    let list = structures::<SessionDiagnosticsDataType>(&admin.read_value(&sessions).await);
    assert_eq!(list.len(), 3);
    let d = &list[0];
    assert_eq!(d.session_name.as_str(), "test session");
    assert_eq!(
        d.client_description.application_uri.as_str(),
        "urn:localhost:test-client"
    );
    assert_eq!(d.current_subscriptions_count, 1);
    assert_eq!(d.current_monitored_items_count, 1);
    assert_eq!(d.create_subscription_count.total_count, 1);
    assert_eq!(d.publish_count.total_count, 1);
    assert_eq!(d.read_count.total_count, 3);
    assert_eq!(d.total_request_count.total_count, 6);

    let list = structures::<SubscriptionDiagnosticsDataType>(&admin.read_value(&subscriptions).await);
    assert_eq!(list.len(), 1);
    assert_eq!(
        (list[0].subscription_id, &list[0].session_id),
        (sub, &d.session_id)
    );
    assert_eq!(list[0].monitored_item_count, 1);
    assert_eq!(list[0].data_change_notifications_count, 1);

    let list = structures::<SessionSecurityDiagnosticsDataType>(&admin.read_value(&security_array()).await);
    let mine = list.last().unwrap();
    assert_eq!(mine.client_user_id_of_session.as_str(), "admin");
    assert_eq!(mine.authentication_mechanism.as_str(), "UserName");
    assert_eq!(
        mine.security_mode,
        opcua_rs_types::MessageSecurityMode::SignAndEncrypt
    );
    assert_eq!(mine.client_certificate.as_bytes(), client_identity().0.as_der());

    // security diagnostics: not over an unencrypted channel, not for ConfigureAdmin
    let clear = Client::user(&s, "admin", ADMIN_PASSWORD).await;
    assert_eq!(
        clear.read_value(&security_array()).await.status(),
        StatusCode::BAD_SECURITY_MODE_INSUFFICIENT
    );
    let space = s.handle.address_space().read();
    let engineer = opcua_rs_address_space::AccessContext::anonymous()
        .with_roles(vec![WellKnownRole::ConfigureAdmin.node_id()])
        .with_channel(ChannelProtection {
            signed: true,
            encrypted: true,
        });
    assert_eq!(space.check_value_readable(&security_array(), &engineer), DENIED);
    assert!(space.check_value_readable(&sessions, &engineer).is_good());
}

#[tokio::test]
async fn no_session_object_by_default() {
    let s = start().await;
    let mut c = Client::connect(&s, SecurityPolicy::None, MessageSecurityMode::None).await;
    let id = c.create_session().await.session_id;
    c.activate_anonymous().await.unwrap();
    assert!(!s.handle.address_space().read().contains(&id));
}

#[tokio::test]
async fn session_objects_follow_the_sessions() {
    let s = start_with(|b| b.allow_anonymous(true).session_diagnostics_objects(true)).await;
    let admin = secure_user(&s, "admin", ADMIN_PASSWORD).await;
    let mut c = Client::connect(&s, SecurityPolicy::None, MessageSecurityMode::None).await;
    let id = c.create_session().await.session_id;
    assert!(!s.handle.address_space().read().contains(&id));
    c.activate_anonymous().await.unwrap();
    let children = {
        let space = s.handle.address_space().read();
        assert!(space.contains(&id));
        let d = space
            .find_child(&id, &QualifiedName::new(0, "SessionDiagnostics"))
            .unwrap()
            .clone();
        let name = space
            .find_child(&d, &QualifiedName::new(0, "SessionName"))
            .unwrap()
            .clone();
        let sec = space
            .find_child(&id, &QualifiedName::new(0, "SessionSecurityDiagnostics"))
            .unwrap()
            .clone();
        [d, name, sec]
    };
    // hidden from the session itself and from others
    let anonymous = Client::anonymous(&s).await;
    for c in [&c, &anonymous] {
        for node in &children {
            let v = c.read_value(node).await;
            assert!(v.status().is_bad() && v.value.is_none(), "{v:?}");
        }
        let r = c
            .send(BrowseRequest {
                request_header: c.header(),
                nodes_to_browse: Some(vec![BrowseDescription {
                    node_id: ObjectId::Server_ServerDiagnostics_SessionsDiagnosticsSummary.into(),
                    result_mask: 63,
                    ..Default::default()
                }]),
                ..Default::default()
            })
            .await;
        let ServiceResponse::Browse(r) = r else { panic!() };
        let refs = r.results.unwrap().remove(0).references.unwrap();
        assert!(refs.iter().all(|r| r.node_id.node_id.namespace == 0), "{refs:?}");
    }
    let v = admin.read_value(&children[1]).await;
    assert_eq!(v.value, Some(Variant::String("test session".into())));
    assert!(admin.read_value(&children[2]).await.status().is_good());
    drop(anonymous);

    // disabled: static nodes not readable, session objects removed; the flag is for admins
    let flag = VariableId::Server_ServerDiagnostics_EnabledFlag.node_id();
    assert_eq!(c.write_value(&flag, false).await, DENIED);
    assert_eq!(admin.write_value(&flag, false).await, StatusCode::GOOD);
    assert!(!s.handle.address_space().read().contains(&id));
    assert_eq!(
        admin.read_value(&arrays()[0]).await.status(),
        StatusCode::BAD_NOT_READABLE
    );
    assert_eq!(admin.write_value(&flag, true).await, StatusCode::GOOD);
    assert!(s.handle.address_space().read().contains(&id));

    c.send(CloseSessionRequest {
        request_header: c.header(),
        delete_subscriptions: true,
    })
    .await;
    assert!(!s.handle.address_space().read().contains(&id));
    s.handle.shutdown().await;
    // nothing left behind by any session
    let space = s.handle.address_space().read();
    let summary = ObjectId::Server_ServerDiagnostics_SessionsDiagnosticsSummary.node_id();
    assert!(
        space
            .find_node(&summary)
            .unwrap()
            .references
            .iter()
            .all(|r| r.target.namespace == 0)
    );
}

// ------------------------------------------------------------------ channels

#[tokio::test]
async fn channels_without_session_are_closed() {
    let s = start_with(|b| {
        b.allow_anonymous(true)
            .channel_timeouts(Some(Duration::from_millis(600)), None)
    })
    .await;
    let idle = Client::connect(&s, SecurityPolicy::None, MessageSecurityMode::None).await;
    // created but not activated: does not count
    let mut created = Client::connect(&s, SecurityPolicy::None, MessageSecurityMode::None).await;
    created.create_session().await;
    let active = Client::anonymous(&s).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!idle.channel.is_connected());
    assert!(!created.channel.is_connected());
    assert!(active.read_value(&s.nodes.double).await.status().is_good());
    // the delay starts again when the session is closed
    active
        .send(CloseSessionRequest {
            request_header: active.header(),
            delete_subscriptions: true,
        })
        .await;
    assert!(active.channel.is_connected());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!active.channel.is_connected());
}

#[tokio::test]
async fn request_memory_is_shared_by_the_channels_and_released() {
    let s = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_total_request_memory: 2 * 1024 * 1024,
            ..Default::default()
        })
    })
    .await;
    let c = Client::anonymous(&s).await;
    let write = |n: usize| WriteRequest {
        request_header: c.header(),
        nodes_to_write: Some(vec![
            WriteValue {
                node_id: s.nodes.text.clone(),
                attribute_id: AttributeId::Value.as_u32(),
                index_range: UaString::null(),
                value: DataValue::new("x".repeat(50_000)),
            };
            n
        ]),
    };
    assert!(c.send(write(10)).await.service_result().is_good());
    // larger than the whole budget: refused, the server goes on
    let r = c.channel.send(write(60).into()).await;
    match r {
        Ok(r) => assert_eq!(r.service_result(), StatusCode::BAD_OUT_OF_MEMORY),
        // refused while the chunks were still arriving
        Err(ChannelError::Status(..) | ChannelError::Closed | ChannelError::Io(_)) => {}
        Err(e) => panic!("{e}"),
    }
    let other = Client::anonymous(&s).await;
    assert!(other.read_value(&s.nodes.double).await.status().is_good());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (used, limit) = s.handle.request_memory().unwrap();
    assert_eq!((used, limit), (0, 2 * 1024 * 1024));
}

// ------------------------------------------------------------------ ECDHKey header

/// Ephemeral keys are given for the policy of the channel only.
#[tokio::test]
async fn no_ephemeral_key_for_another_policy() {
    let s = start().await;
    let c = Client::connect(&s, SecurityPolicy::None, MessageSecurityMode::None).await;
    let ask = |uri: &str| CreateSessionRequest {
        request_header: RequestHeader {
            additional_header: ecdh_policy_uri_header(uri),
            ..c.header()
        },
        requested_session_timeout: 10_000.0,
        ..Default::default()
    };
    let key = |r: ServiceResponse| {
        let ServiceResponse::CreateSession(r) = r else {
            panic!("{}", r.service_result())
        };
        read_ecdh_key(&r.response_header.additional_header, &DecodingOptions::default())
    };
    let r = c.send(ask(SecurityPolicy::EccNistP256.uri())).await;
    assert_eq!(
        key(r),
        Some(EcdhKey::Refused(StatusCode::BAD_SECURITY_POLICY_REJECTED))
    );
    for other in ["", "urn:unknown", SecurityPolicy::Basic256Sha256.uri()] {
        let r = c.send(ask(other)).await;
        assert_eq!(key(r), None);
    }
}
