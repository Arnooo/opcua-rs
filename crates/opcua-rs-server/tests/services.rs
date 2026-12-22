//! Attribute, view and method services, request limits, unsupported services.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use common::{MessageSecurityMode, SecurityPolicy};
use opcua_rs_server::ServerLimits;
use opcua_rs_types::*;

#[tokio::test]
async fn read_server_status_and_namespaces() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let values = c
        .read(vec![
            ReadValueId::value_of(VariableId::Server_ServerStatus_CurrentTime),
            ReadValueId::value_of(VariableId::Server_NamespaceArray),
            ReadValueId::value_of(VariableId::Server_ServerStatus),
            ReadValueId::value_of(VariableId::Server_ServerCapabilities_MaxSessions),
            ReadValueId::new(server.nodes.double.clone(), AttributeId::BrowseName),
            ReadValueId {
                attribute_id: 999,
                ..ReadValueId::value_of(server.nodes.double.clone())
            },
            ReadValueId::value_of(NodeId::numeric(9, 9)),
        ])
        .await
        .unwrap();
    let Some(Variant::DateTime(t)) = values[0].value else {
        panic!("{:?}", values[0])
    };
    let delta = (t.to_unix_millis() - DateTime::now().to_unix_millis()).abs();
    assert!(delta < 2000, "CurrentTime off by {delta} ms");
    let ns: Vec<String> = match &values[1].value {
        Some(v) => v.as_array().unwrap().values.clone().try_into_strings(),
        None => panic!(),
    };
    assert_eq!(ns[0], "http://opcfoundation.org/UA/");
    assert_eq!(ns[1], "urn:test:server");
    assert_eq!(ns[server.nodes.ns as usize], NS);
    let Some(Variant::ExtensionObject(eo)) = &values[2].value else {
        panic!()
    };
    let status: ServerStatusDataType = eo.decode_inner(&DecodingOptions::default()).unwrap();
    assert_eq!(status.state, ServerState::Running);
    assert_eq!(values[3].value, Some(Variant::UInt32(100)));
    assert_eq!(
        values[4].value,
        Some(Variant::from(QualifiedName::new(server.nodes.ns, "Double")))
    );
    assert_eq!(values[5].status(), StatusCode::BAD_ATTRIBUTE_ID_INVALID);
    assert_eq!(values[6].status(), StatusCode::BAD_NODE_ID_UNKNOWN);
    // CurrentTime ticks
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let v2 = c
        .read_value(&VariableId::Server_ServerStatus_CurrentTime.node_id())
        .await;
    assert_ne!(v2.value, values[0].value);
}

trait Strings {
    fn try_into_strings(self) -> Vec<String>;
}
impl Strings for ArrayValues {
    fn try_into_strings(self) -> Vec<String> {
        match self {
            ArrayValues::String(v) => v.into_iter().map(|s| s.as_str().to_owned()).collect(),
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn read_index_range_and_timestamps() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let r = c
        .send(ReadRequest {
            request_header: c.header(),
            max_age: 0.0,
            timestamps_to_return: TimestampsToReturn::Neither,
            nodes_to_read: Some(vec![
                ReadValueId {
                    index_range: "1:2".into(),
                    ..ReadValueId::value_of(server.nodes.text.clone())
                },
                ReadValueId::value_of(server.nodes.double.clone()),
                ReadValueId {
                    index_range: "x".into(),
                    ..ReadValueId::value_of(server.nodes.text.clone())
                },
            ]),
        })
        .await;
    let ServiceResponse::Read(r) = r else {
        panic!("{r:?}")
    };
    let results = r.results.unwrap();
    assert_eq!(results[0].value, Some(Variant::from("el")));
    assert!(results[1].source_timestamp.is_none() && results[1].server_timestamp.is_none());
    assert_eq!(results[2].status(), StatusCode::BAD_INDEX_RANGE_INVALID);

    let bad_age = c
        .send(ReadRequest {
            request_header: c.header(),
            max_age: -1.0,
            timestamps_to_return: TimestampsToReturn::Both,
            nodes_to_read: Some(vec![ReadValueId::value_of(server.nodes.double.clone())]),
        })
        .await;
    assert_eq!(bad_age.service_result(), StatusCode::BAD_MAX_AGE_INVALID);
}

#[tokio::test]
async fn request_limits() {
    let server = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_nodes_per_read: 3,
            max_nodes_per_write: 2,
            max_nodes_per_browse: 2,
            max_nodes_per_method_call: 1,
            ..Default::default()
        })
    })
    .await;
    let c = Client::anonymous(&server).await;
    let n = |k| vec![ReadValueId::value_of(server.nodes.double.clone()); k];
    assert_eq!(c.read(n(3)).await.unwrap().len(), 3);
    assert_eq!(
        c.read(n(4)).await.unwrap_err(),
        StatusCode::BAD_TOO_MANY_OPERATIONS
    );
    assert_eq!(c.read(vec![]).await.unwrap_err(), StatusCode::BAD_NOTHING_TO_DO);
    let w = c
        .send(WriteRequest {
            request_header: c.header(),
            nodes_to_write: Some(vec![WriteValue::default(); 3]),
        })
        .await;
    assert_eq!(w.service_result(), StatusCode::BAD_TOO_MANY_OPERATIONS);
    let b = c
        .send(BrowseRequest {
            request_header: c.header(),
            nodes_to_browse: Some(vec![BrowseDescription::default(); 3]),
            ..Default::default()
        })
        .await;
    assert_eq!(b.service_result(), StatusCode::BAD_TOO_MANY_OPERATIONS);
    let call = c
        .send(CallRequest {
            request_header: c.header(),
            methods_to_call: Some(vec![CallMethodRequest::default(); 2]),
        })
        .await;
    assert_eq!(call.service_result(), StatusCode::BAD_TOO_MANY_OPERATIONS);
    let t = c
        .send(TranslateBrowsePathsToNodeIdsRequest {
            request_header: c.header(),
            browse_paths: None,
        })
        .await;
    assert_eq!(t.service_result(), StatusCode::BAD_NOTHING_TO_DO);
}

#[tokio::test]
async fn write_values() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let n = &server.nodes;
    assert_eq!(c.write_value(&n.double, 42.5f64).await, StatusCode::GOOD);
    assert_eq!(c.read_value(&n.double).await.value, Some(Variant::Double(42.5)));
    assert_eq!(
        c.write_value(&n.double, 1i32).await,
        StatusCode::BAD_TYPE_MISMATCH
    );
    assert_eq!(
        c.write_value(&n.read_only, 1i32).await,
        StatusCode::BAD_NOT_WRITABLE
    );
    assert_eq!(c.write_value(&n.bound, 1u32).await, StatusCode::BAD_NOT_WRITABLE);
    assert_eq!(
        c.write_value(&NodeId::numeric(9, 9), 1i32).await,
        StatusCode::BAD_NODE_ID_UNKNOWN
    );
    // batch with mixed results
    let r = c
        .send(WriteRequest {
            request_header: c.header(),
            nodes_to_write: Some(vec![
                WriteValue {
                    node_id: n.text.clone(),
                    attribute_id: AttributeId::Value.as_u32(),
                    value: DataValue::new("changed"),
                    ..Default::default()
                },
                WriteValue {
                    node_id: n.text.clone(),
                    attribute_id: AttributeId::DisplayName.as_u32(),
                    value: DataValue::new(LocalizedText::text("x")),
                    ..Default::default()
                },
            ]),
        })
        .await;
    let ServiceResponse::Write(r) = r else { panic!() };
    assert_eq!(
        r.results.unwrap(),
        vec![StatusCode::GOOD, StatusCode::BAD_NOT_WRITABLE]
    );
}

async fn browse_children(c: &Client, node: &NodeId, max: u32) -> BrowseResult {
    let r = c
        .send(BrowseRequest {
            request_header: c.header(),
            view: ViewDescription::default(),
            requested_max_references_per_node: max,
            nodes_to_browse: Some(vec![BrowseDescription {
                node_id: node.clone(),
                browse_direction: BrowseDirection::Forward,
                reference_type_id: ReferenceTypeId::Organizes.into(),
                include_subtypes: true,
                node_class_mask: 0,
                result_mask: 63,
            }]),
        })
        .await;
    let ServiceResponse::Browse(r) = r else {
        panic!("{r:?}")
    };
    r.results.unwrap().remove(0)
}

async fn browse_next(c: &Client, cps: Vec<ByteString>, release: bool) -> Vec<BrowseResult> {
    let r = c
        .send(BrowseNextRequest {
            request_header: c.header(),
            release_continuation_points: release,
            continuation_points: Some(cps),
        })
        .await;
    let ServiceResponse::BrowseNext(r) = r else {
        panic!("{r:?}")
    };
    r.results.unwrap()
}

#[tokio::test]
async fn browse_with_continuation_points() {
    let server = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_browse_continuation_points: 2,
            ..Default::default()
        })
    })
    .await;
    let c = Client::anonymous(&server).await;
    let folder = &server.nodes.folder;
    let all = browse_children(&c, folder, 0).await;
    assert_eq!(all.references.as_ref().unwrap().len(), 25);
    assert!(all.continuation_point.is_null());

    let first = browse_children(&c, folder, 10).await;
    let refs = first.references.unwrap();
    assert_eq!(refs.len(), 10);
    assert_eq!(refs[0].browse_name.name.as_str(), "Child00");
    assert_eq!(refs[0].node_class, NodeClass::Object);
    assert!(!first.continuation_point.is_null());
    let second = browse_next(&c, vec![first.continuation_point.clone()], false)
        .await
        .remove(0);
    assert_eq!(second.references.as_ref().unwrap().len(), 10);
    assert_eq!(second.references.unwrap()[0].browse_name.name.as_str(), "Child10");
    let third = browse_next(&c, vec![second.continuation_point.clone()], false)
        .await
        .remove(0);
    assert_eq!(third.references.as_ref().unwrap().len(), 5);
    assert!(third.continuation_point.is_null());
    // the continuation point is gone
    let gone = browse_next(&c, vec![second.continuation_point], false)
        .await
        .remove(0);
    assert_eq!(gone.status_code, StatusCode::BAD_CONTINUATION_POINT_INVALID);

    // limit of 2 continuation points per session, release frees one
    let a = browse_children(&c, folder, 5).await;
    let b = browse_children(&c, folder, 5).await;
    let x = browse_children(&c, folder, 5).await;
    assert!(a.status_code.is_good() && b.status_code.is_good());
    assert_eq!(x.status_code, StatusCode::BAD_NO_CONTINUATION_POINTS);
    let released = browse_next(&c, vec![a.continuation_point], true).await.remove(0);
    assert!(released.status_code.is_good() && released.references.is_none());
    assert!(browse_children(&c, folder, 5).await.status_code.is_good());

    // unknown node, unknown view
    let unknown = browse_children(&c, &NodeId::numeric(9, 9), 0).await;
    assert_eq!(unknown.status_code, StatusCode::BAD_NODE_ID_UNKNOWN);
    let r = c
        .send(BrowseRequest {
            request_header: c.header(),
            view: ViewDescription {
                view_id: NodeId::numeric(9, 9),
                ..Default::default()
            },
            requested_max_references_per_node: 0,
            nodes_to_browse: Some(vec![BrowseDescription {
                node_id: ObjectId::ObjectsFolder.into(),
                ..Default::default()
            }]),
        })
        .await;
    assert_eq!(r.service_result(), StatusCode::BAD_VIEW_ID_UNKNOWN);
}

#[tokio::test]
async fn translate_browse_paths() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let path = |names: Vec<QualifiedName>| BrowsePath {
        starting_node: ObjectId::ObjectsFolder.into(),
        relative_path: RelativePath {
            elements: Some(
                names
                    .into_iter()
                    .map(|n| RelativePathElement {
                        reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
                        is_inverse: false,
                        include_subtypes: true,
                        target_name: n,
                    })
                    .collect(),
            ),
        },
    };
    let ns = server.nodes.ns;
    let r = c
        .send(TranslateBrowsePathsToNodeIdsRequest {
            request_header: c.header(),
            browse_paths: Some(vec![
                path(vec![
                    QualifiedName::new(ns, "Device"),
                    QualifiedName::new(ns, "Double"),
                ]),
                path(vec![
                    QualifiedName::new(0, "Server"),
                    QualifiedName::new(0, "ServerStatus"),
                ]),
                path(vec![QualifiedName::new(ns, "Nothing")]),
            ]),
        })
        .await;
    let ServiceResponse::TranslateBrowsePathsToNodeIds(r) = r else {
        panic!("{r:?}")
    };
    let results = r.results.unwrap();
    assert!(results[0].status_code.is_good());
    assert_eq!(
        results[0].targets.as_ref().unwrap()[0].target_id.node_id,
        server.nodes.double
    );
    assert_eq!(
        results[1].targets.as_ref().unwrap()[0].target_id.node_id,
        VariableId::Server_ServerStatus.node_id()
    );
    assert_eq!(results[2].status_code, StatusCode::BAD_NO_MATCH);
}

#[tokio::test]
async fn register_nodes_passthrough() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let r = c
        .send(RegisterNodesRequest {
            request_header: c.header(),
            nodes_to_register: Some(vec![server.nodes.double.clone()]),
        })
        .await;
    let ServiceResponse::RegisterNodes(r) = r else {
        panic!()
    };
    assert_eq!(r.registered_node_ids.unwrap(), vec![server.nodes.double.clone()]);
    let r = c
        .send(UnregisterNodesRequest {
            request_header: c.header(),
            nodes_to_unregister: Some(vec![server.nodes.double.clone()]),
        })
        .await;
    assert!(r.service_result().is_good());
}

async fn call(c: &Client, object: &NodeId, method: &NodeId, args: Vec<Variant>) -> CallMethodResult {
    let r = c
        .send(CallRequest {
            request_header: c.header(),
            methods_to_call: Some(vec![CallMethodRequest {
                object_id: object.clone(),
                method_id: method.clone(),
                input_arguments: Some(args),
            }]),
        })
        .await;
    let ServiceResponse::Call(r) = r else {
        panic!("{r:?}")
    };
    r.results.unwrap().remove(0)
}

#[tokio::test]
async fn call_method_with_argument_validation() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let (dev, add) = (&server.nodes.device, &server.nodes.add);
    let ok = call(&c, dev, add, vec![Variant::Double(2.0), Variant::Double(3.5)]).await;
    assert_eq!(ok.status_code, StatusCode::GOOD);
    assert_eq!(ok.output_arguments.unwrap(), vec![Variant::Double(5.5)]);
    let missing = call(&c, dev, add, vec![Variant::Double(2.0)]).await;
    assert_eq!(missing.status_code, StatusCode::BAD_ARGUMENTS_MISSING);
    let many = call(&c, dev, add, vec![Variant::Double(2.0); 3]).await;
    assert_eq!(many.status_code, StatusCode::BAD_TOO_MANY_ARGUMENTS);
    let wrong = call(&c, dev, add, vec![Variant::Double(2.0), Variant::from("x")]).await;
    assert_eq!(wrong.status_code, StatusCode::BAD_INVALID_ARGUMENT);
    assert_eq!(
        wrong.input_argument_results.unwrap(),
        vec![StatusCode::GOOD, StatusCode::BAD_TYPE_MISMATCH]
    );
    let bad_method = call(&c, dev, &server.nodes.double, vec![]).await;
    assert_eq!(bad_method.status_code, StatusCode::BAD_METHOD_INVALID);
    let bad_object = call(&c, &NodeId::numeric(9, 9), add, vec![]).await;
    assert_eq!(bad_object.status_code, StatusCode::BAD_NODE_ID_UNKNOWN);
    let wrong_object = call(&c, &ObjectId::Server.into(), add, vec![]).await;
    assert_eq!(wrong_object.status_code, StatusCode::BAD_METHOD_INVALID);
}

#[tokio::test]
async fn get_monitored_items_method() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(1000.0, 100, 10).await;
    let m = c
        .monitor(
            s.subscription_id,
            &server.nodes.double,
            77,
            100.0,
            1,
            ExtensionObject::null(),
        )
        .await;
    let r = call(
        &c,
        &ObjectId::Server.into(),
        &MethodId::Server_GetMonitoredItems.into(),
        vec![Variant::UInt32(s.subscription_id)],
    )
    .await;
    assert_eq!(r.status_code, StatusCode::GOOD);
    assert_eq!(
        r.output_arguments.unwrap(),
        vec![
            Variant::from(vec![m.monitored_item_id]),
            Variant::from(vec![77u32])
        ]
    );
    let r = call(
        &c,
        &ObjectId::Server.into(),
        &MethodId::Server_GetMonitoredItems.into(),
        vec![Variant::UInt32(9999)],
    )
    .await;
    assert_eq!(r.status_code, StatusCode::BAD_SUBSCRIPTION_ID_INVALID);
}

#[tokio::test]
async fn unsupported_service() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let r = c
        .send(AddNodesRequest {
            request_header: c.header(),
            nodes_to_add: None,
        })
        .await;
    assert!(r.is_service_fault());
    assert_eq!(r.service_result(), StatusCode::BAD_SERVICE_UNSUPPORTED);
    let r = c
        .send(HistoryReadRequest {
            request_header: c.header(),
            ..Default::default()
        })
        .await;
    assert_eq!(r.service_result(), StatusCode::BAD_SERVICE_UNSUPPORTED);
    // the channel and the session are still usable
    assert!(c.read_value(&server.nodes.double).await.status().is_good());
    let _ = (SecurityPolicy::None, MessageSecurityMode::None);
}

#[tokio::test]
async fn diagnostics_summary() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let _ = c.create_subscription(1000.0, 100, 10).await;
    let v = c
        .read(vec![
            ReadValueId::value_of(
                VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_CurrentSessionCount,
            ),
            ReadValueId::value_of(
                VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_CurrentSubscriptionCount,
            ),
            ReadValueId::value_of(VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary),
        ])
        .await
        .unwrap();
    assert_eq!(v[0].value, Some(Variant::UInt32(1)));
    assert_eq!(v[1].value, Some(Variant::UInt32(1)));
    let Some(Variant::ExtensionObject(eo)) = &v[2].value else {
        panic!()
    };
    let s: ServerDiagnosticsSummaryDataType = eo.decode_inner(&DecodingOptions::default()).unwrap();
    assert_eq!(s.cumulated_session_count, 1);
}
