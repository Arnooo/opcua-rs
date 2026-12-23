//! Access control of the history services: roles, AccessRestrictions, change of user.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{MessageSecurityMode, *};
use opcua_rs_address_space::WellKnownRole;
use opcua_rs_server::history::{HistoryLimits, HistoryOptions};
use opcua_rs_types::*;

const DENIED: StatusCode = StatusCode::BAD_USER_ACCESS_DENIED;

fn t(s: i64) -> DateTime {
    DateTime::from_unix_millis(1_704_067_200_000 + s * 1000)
}

/// `double` with a writable history of 50 values and annotations.
async fn history_server() -> TestServer {
    let s = start().await;
    {
        let h = s.handle.history();
        h.set_limits(HistoryLimits {
            max_return_values: 5,
            ..Default::default()
        });
        let mut space = s.handle.address_space().write();
        let options = HistoryOptions::default().writable(true).annotations(true);
        h.install(&mut space, &s.nodes.double, options).unwrap();
        for i in 0..50 {
            let v = DataValue::new(i as f64).with_source_timestamp(t(i));
            space.set_value(&s.nodes.double, v);
        }
    }
    s
}

fn annotations(s: &TestServer) -> NodeId {
    s.handle
        .address_space()
        .read()
        .find_child(&s.nodes.double, &QualifiedName::new(0, "Annotations"))
        .cloned()
        .unwrap()
}

fn grant(s: &TestServer, node: &NodeId, role: WellKnownRole, permissions: PermissionType) {
    s.handle
        .address_space()
        .write()
        .set_role_permissions(
            node,
            Some(vec![RolePermissionType {
                role_id: role.node_id(),
                permissions,
            }]),
        )
        .unwrap();
}

async fn read(c: &Client, node: &NodeId, point: ByteString) -> HistoryReadResult {
    let r = c
        .send(HistoryReadRequest {
            request_header: c.header(),
            history_read_details: ExtensionObject::from_value(ReadRawModifiedDetails {
                start_time: t(0),
                end_time: t(100),
                ..Default::default()
            }),
            timestamps_to_return: TimestampsToReturn::Both,
            release_continuation_points: false,
            nodes_to_read: Some(vec![HistoryReadValueId {
                node_id: node.clone(),
                continuation_point: point,
                ..Default::default()
            }]),
        })
        .await;
    let ServiceResponse::HistoryRead(r) = r else {
        panic!("{:?}", r.service_result())
    };
    r.results.unwrap().remove(0)
}

async fn delete(c: &Client, node: &NodeId) -> StatusCode {
    let r = c
        .send(HistoryUpdateRequest {
            request_header: c.header(),
            history_update_details: Some(vec![ExtensionObject::from_value(DeleteAtTimeDetails {
                node_id: node.clone(),
                req_times: Some(vec![t(0)]),
            })]),
        })
        .await;
    let ServiceResponse::HistoryUpdate(r) = r else {
        panic!("{:?}", r.service_result())
    };
    r.results.unwrap()[0].status_code
}

/// B-03 for the history: the continuation points of the previous user are dropped.
#[tokio::test]
async fn continuation_points_do_not_survive_a_change_of_user() {
    let s = history_server().await;
    let mut c = Client::user(&s, "admin", ADMIN_PASSWORD).await;
    let point = read(&c, &s.nodes.double, ByteString::null())
        .await
        .continuation_point;
    assert!(!point.is_null());
    c.activate_user("user1", PASSWORD).await.unwrap();
    let r = read(&c, &s.nodes.double, point).await;
    assert_eq!(r.status_code, StatusCode::BAD_CONTINUATION_POINT_INVALID);
    // the new user reads with its own rights, and the same user keeps its points
    let point = read(&c, &s.nodes.double, ByteString::null())
        .await
        .continuation_point;
    c.activate_user("user1", PASSWORD).await.unwrap();
    let r = read(&c, &s.nodes.double, point).await;
    assert_eq!(r.status_code, StatusCode::GOOD);
}

/// Rights are checked again on each page, with the roles of the session.
#[tokio::test]
async fn roles_and_revocation() {
    let s = history_server().await;
    let node = &s.nodes.double;
    let read_history = PermissionType::READ_HISTORY;
    grant(&s, node, WellKnownRole::AuthenticatedUser, read_history);
    let c = Client::user(&s, "user1", PASSWORD).await;
    let r = read(&c, node, ByteString::null()).await;
    assert_eq!(r.status_code, StatusCode::GOOD);
    assert_eq!(delete(&c, node).await, DENIED);
    let all = read_history | PermissionType::DELETE_HISTORY;
    grant(&s, node, WellKnownRole::AuthenticatedUser, all);
    assert_eq!(delete(&c, node).await, StatusCode::GOOD);
    grant(&s, node, WellKnownRole::SecurityAdmin, all);
    let r = read(&c, node, r.continuation_point).await;
    assert_eq!(r.status_code, DENIED);
    assert!(r.history_data.is_null());
    // the annotations follow the rights of the variable
    let a = annotations(&s);
    assert_eq!(read(&c, &a, ByteString::null()).await.status_code, DENIED);
    assert_eq!(delete(&c, &a).await, DENIED);
}

#[tokio::test]
async fn access_restrictions() {
    let s = history_server().await;
    s.handle
        .address_space()
        .write()
        .set_access_restrictions(&s.nodes.double, Some(AccessRestrictionType::ENCRYPTION_REQUIRED))
        .unwrap();
    let insufficient = StatusCode::BAD_SECURITY_MODE_INSUFFICIENT;
    // even for administrators
    let c = Client::user(&s, "admin", ADMIN_PASSWORD).await;
    for node in [&s.nodes.double, &annotations(&s)] {
        let r = read(&c, node, ByteString::null()).await;
        assert_eq!(r.status_code, insufficient);
        assert_eq!(delete(&c, node).await, insufficient);
    }
    let mut c = Client::connect(
        &s,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;
    c.create_session().await;
    c.activate_user("user1", PASSWORD).await.unwrap();
    let r = read(&c, &s.nodes.double, ByteString::null()).await;
    assert_eq!(r.status_code, StatusCode::GOOD);
    assert_eq!(delete(&c, &s.nodes.double).await, StatusCode::GOOD);
}
