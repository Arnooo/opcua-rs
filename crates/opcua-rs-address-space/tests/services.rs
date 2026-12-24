//! Browse, TranslateBrowsePaths, Read on namespace 0 and the server object.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use opcua_rs_address_space::*;
use opcua_rs_types::*;

fn space() -> AddressSpace {
    AddressSpace::new_standard().unwrap()
}

fn ctx() -> AccessContext {
    AccessContext::anonymous()
}

fn read(s: &AddressSpace, id: impl Into<NodeId>, attr: AttributeId) -> DataValue {
    s.read(
        &id.into(),
        attr,
        None,
        &QualifiedName::default(),
        TimestampsToReturn::Both,
        0.0,
        &ctx(),
    )
}

fn browse(s: &AddressSpace, desc: BrowseDescription) -> Vec<ReferenceDescription> {
    s.browse(&desc, &ctx()).unwrap()
}

#[test]
fn browse_objects_folder() {
    let s = space();
    let refs = browse(
        &s,
        BrowseDescription {
            node_id: ObjectId::ObjectsFolder.into(),
            browse_direction: BrowseDirection::Forward,
            reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
            include_subtypes: true,
            node_class_mask: 0,
            result_mask: BrowseResultMask::All as u32,
        },
    );
    let server = refs
        .iter()
        .find(|r| r.node_id.node_id == ObjectId::Server)
        .expect("Server under Objects");
    assert_eq!(server.browse_name, QualifiedName::new(0, "Server"));
    assert_eq!(server.display_name.text.as_str(), "Server");
    assert_eq!(server.node_class, NodeClass::Object);
    assert!(server.is_forward);
    assert_eq!(server.reference_type_id, ReferenceTypeId::Organizes);
    assert_eq!(server.type_definition.node_id, ObjectTypeId::ServerType);

    // determinism
    let again = browse(
        &s,
        BrowseDescription {
            node_id: ObjectId::ObjectsFolder.into(),
            browse_direction: BrowseDirection::Forward,
            reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
            include_subtypes: true,
            node_class_mask: 0,
            result_mask: BrowseResultMask::All as u32,
        },
    );
    assert_eq!(refs, again);

    // without subtypes, HierarchicalReferences itself matches nothing
    let none = browse(
        &s,
        BrowseDescription {
            node_id: ObjectId::ObjectsFolder.into(),
            browse_direction: BrowseDirection::Forward,
            reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
            include_subtypes: false,
            node_class_mask: 0,
            result_mask: 63,
        },
    );
    assert!(none.is_empty());
}

#[test]
fn browse_inverse_masks_and_errors() {
    let s = space();
    let inv = browse(
        &s,
        BrowseDescription {
            node_id: ObjectId::Server.into(),
            browse_direction: BrowseDirection::Inverse,
            reference_type_id: NodeId::NULL,
            include_subtypes: true,
            node_class_mask: 0,
            result_mask: 63,
        },
    );
    assert!(
        inv.iter()
            .any(|r| r.node_id.node_id == ObjectId::ObjectsFolder && !r.is_forward)
    );
    assert!(inv.iter().all(|r| !r.is_forward));

    // node class mask: only variables of Server
    let vars = browse(
        &s,
        BrowseDescription {
            node_id: ObjectId::Server.into(),
            browse_direction: BrowseDirection::Forward,
            reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
            include_subtypes: true,
            node_class_mask: NodeClass::Variable as u32,
            result_mask: 63,
        },
    );
    assert!(!vars.is_empty());
    assert!(vars.iter().all(|r| r.node_class == NodeClass::Variable));
    assert!(vars.iter().any(|r| r.browse_name.name.as_str() == "ServerStatus"));

    // HasProperty only
    let props = browse(
        &s,
        BrowseDescription {
            node_id: ObjectId::Server.into(),
            browse_direction: BrowseDirection::Forward,
            reference_type_id: ReferenceTypeId::HasProperty.into(),
            include_subtypes: false,
            node_class_mask: 0,
            result_mask: 63,
        },
    );
    assert!(
        props
            .iter()
            .any(|r| r.browse_name.name.as_str() == "NamespaceArray")
    );
    assert!(
        props
            .iter()
            .all(|r| r.reference_type_id == ReferenceTypeId::HasProperty)
    );

    // result mask: only browse name
    let bn = browse(
        &s,
        BrowseDescription {
            node_id: ObjectId::RootFolder.into(),
            browse_direction: BrowseDirection::Forward,
            reference_type_id: ReferenceTypeId::Organizes.into(),
            include_subtypes: false,
            node_class_mask: 0,
            result_mask: BrowseResultMask::BrowseName as u32,
        },
    );
    assert_eq!(bn.len(), 3);
    assert!(
        bn.iter()
            .all(|r| r.display_name.text.is_null() && r.reference_type_id.is_null())
    );
    assert!(bn.iter().any(|r| r.browse_name.name.as_str() == "Objects"));

    let err = |d: BrowseDescription| s.browse(&d, &ctx()).unwrap_err();
    assert_eq!(
        err(BrowseDescription {
            node_id: NodeId::numeric(0, 999_999),
            ..Default::default()
        }),
        StatusCode::BAD_NODE_ID_UNKNOWN
    );
    assert_eq!(
        err(BrowseDescription {
            node_id: ObjectId::Server.into(),
            reference_type_id: ObjectId::Server.into(),
            ..Default::default()
        }),
        StatusCode::BAD_REFERENCE_TYPE_ID_INVALID
    );
    assert_eq!(
        err(BrowseDescription {
            node_id: ObjectId::Server.into(),
            browse_direction: BrowseDirection::Invalid,
            ..Default::default()
        }),
        StatusCode::BAD_BROWSE_DIRECTION_INVALID
    );
    assert!(s.check_view(&ViewDescription::default()).is_ok());
    assert_eq!(
        s.check_view(&ViewDescription {
            view_id: ObjectId::Server.into(),
            ..Default::default()
        }),
        Err(StatusCode::BAD_VIEW_ID_UNKNOWN)
    );
}

#[test]
fn translate_browse_paths() {
    let s = space();
    let root: NodeId = ObjectId::RootFolder.into();
    let targets = s
        .resolve_path(&root, "/Objects/Server.ServerStatus.State")
        .unwrap();
    assert_eq!(targets, vec![VariableId::Server_ServerStatus_State.node_id()]);
    let t = s
        .resolve_path(
            &root,
            "/0:Objects/0:Server/0:ServerStatus/0:BuildInfo.ProductName",
        )
        .unwrap();
    assert_eq!(
        t,
        vec![VariableId::Server_ServerStatus_BuildInfo_ProductName.node_id()]
    );
    let t = s
        .resolve_path(&ObjectId::Server.into(), "<!Organizes>Objects")
        .unwrap();
    assert_eq!(t, vec![ObjectId::ObjectsFolder.node_id()]);
    let t = s
        .resolve_path(&root, "<Organizes>Objects<#Organizes>Server")
        .unwrap();
    assert_eq!(t, vec![ObjectId::Server.node_id()]);
    assert_eq!(
        s.resolve_path(&root, "/Objects/Nothing"),
        Err(StatusCode::BAD_NO_MATCH)
    );
    assert_eq!(
        s.resolve_path(&root, "<NoSuchRef>X"),
        Err(StatusCode::BAD_REFERENCE_TYPE_ID_INVALID)
    );
    // HasComponent is not a subtype of Organizes
    assert_eq!(
        s.resolve_path(
            &root,
            "<Organizes>Objects<Organizes>Server<#Organizes>ServerStatus"
        ),
        Err(StatusCode::BAD_NO_MATCH)
    );

    let path = |elements: Vec<RelativePathElement>| BrowsePath {
        starting_node: root.clone(),
        relative_path: RelativePath {
            elements: Some(elements),
        },
    };
    let r = s.translate_browse_path(&path(vec![]));
    assert_eq!(r.status_code, StatusCode::BAD_NOTHING_TO_DO);
    let r = s.translate_browse_path(&path(vec![RelativePathElement {
        reference_type_id: ReferenceTypeId::Organizes.into(),
        include_subtypes: true,
        target_name: QualifiedName::default(),
        ..Default::default()
    }]));
    assert_eq!(r.status_code, StatusCode::BAD_BROWSE_NAME_INVALID);
    let r = s.translate_browse_path(&path(vec![RelativePathElement {
        reference_type_id: ReferenceTypeId::Organizes.into(),
        include_subtypes: true,
        target_name: QualifiedName::new(0, "Objects"),
        ..Default::default()
    }]));
    assert!(r.status_code.is_good());
    let t = r.targets.unwrap();
    assert_eq!(t[0].target_id.node_id, ObjectId::ObjectsFolder);
    assert_eq!(t[0].remaining_path_index, u32::MAX);
    // wrong namespace in the target name
    let r = s.translate_browse_path(&path(vec![RelativePathElement {
        reference_type_id: ReferenceTypeId::Organizes.into(),
        include_subtypes: true,
        target_name: QualifiedName::new(1, "Objects"),
        ..Default::default()
    }]));
    assert_eq!(r.status_code, StatusCode::BAD_NO_MATCH);
    let r = s.translate_browse_path(&BrowsePath {
        starting_node: NodeId::numeric(5, 5),
        ..Default::default()
    });
    assert_eq!(r.status_code, StatusCode::BAD_NODE_ID_UNKNOWN);
}

#[test]
fn read_attributes() {
    let s = space();
    let dv = read(&s, ObjectId::Server, AttributeId::BrowseName);
    assert_eq!(dv.value, Some(Variant::from(QualifiedName::new(0, "Server"))));
    assert_eq!(
        read(&s, ObjectId::Server, AttributeId::NodeClass).value,
        Some(Variant::Int32(1))
    );
    assert_eq!(
        read(&s, ObjectId::Server, AttributeId::EventNotifier).value,
        Some(Variant::Byte(1))
    );
    assert_eq!(
        read(&s, ObjectId::Server, AttributeId::Value).status(),
        StatusCode::BAD_ATTRIBUTE_ID_INVALID
    );
    assert_eq!(
        read(&s, ObjectId::Server, AttributeId::IsAbstract).status(),
        StatusCode::BAD_ATTRIBUTE_ID_INVALID
    );
    // RolePermissions of the standard nodeset are served (but not enforced by default)
    let rp = read(&s, ObjectId::Server, AttributeId::RolePermissions);
    assert!(rp.status().is_good());
    assert!(matches!(rp.value, Some(Variant::Array(_))));
    assert_eq!(
        read(&s, ObjectId::ObjectsFolder, AttributeId::AccessRestrictions).status(),
        StatusCode::BAD_ATTRIBUTE_ID_INVALID
    );
    assert_eq!(
        read(&s, NodeId::numeric(0, 999_999), AttributeId::NodeId).status(),
        StatusCode::BAD_NODE_ID_UNKNOWN
    );
    assert_eq!(
        read(&s, DataTypeId::Number, AttributeId::IsAbstract).value,
        Some(Variant::Boolean(true))
    );
    assert_eq!(
        read(&s, ReferenceTypeId::HasComponent, AttributeId::InverseName).value,
        Some(Variant::from(LocalizedText::text("ComponentOf")))
    );
    assert_eq!(
        read(&s, ReferenceTypeId::HasComponent, AttributeId::Symmetric).value,
        Some(Variant::Boolean(false))
    );
    assert_eq!(
        read(&s, VariableId::Server_ServerStatus_State, AttributeId::DataType).value,
        Some(Variant::from(DataTypeId::ServerState.node_id()))
    );
    assert_eq!(
        read(&s, VariableId::Server_NamespaceArray, AttributeId::ValueRank).value,
        Some(Variant::Int32(1))
    );
    assert_eq!(
        read(&s, MethodId::Server_GetMonitoredItems, AttributeId::Executable).value,
        Some(Variant::Boolean(true))
    );
    assert_eq!(
        read(
            &s,
            MethodId::Server_GetMonitoredItems,
            AttributeId::UserExecutable
        )
        .value,
        Some(Variant::Boolean(true))
    );
    assert_eq!(
        read(&s, VariableTypeId::BaseDataVariableType, AttributeId::ValueRank).value,
        Some(Variant::Int32(-2))
    );
    assert_eq!(
        read(&s, ObjectId::Server, AttributeId::Description)
            .value
            .map(|v| v.type_id()),
        Some(VariantTypeId::LocalizedText)
    );

    // namespace array
    let dv = read(&s, VariableId::Server_NamespaceArray, AttributeId::Value);
    assert_eq!(
        dv.value,
        Some(Variant::from(vec!["http://opcfoundation.org/UA/"]))
    );
    assert!(dv.server_timestamp.is_some());

    // data encoding on a non structured value
    let dv = s.read(
        &VariableId::Server_NamespaceArray.into(),
        AttributeId::Value,
        None,
        &QualifiedName::new(0, "Default Binary"),
        TimestampsToReturn::Both,
        0.0,
        &ctx(),
    );
    assert_eq!(dv.status(), StatusCode::BAD_DATA_ENCODING_INVALID);
    let dv = s.read(
        &ObjectId::Server.into(),
        AttributeId::BrowseName,
        None,
        &QualifiedName::new(0, "Default Binary"),
        TimestampsToReturn::Both,
        0.0,
        &ctx(),
    );
    assert_eq!(dv.status(), StatusCode::BAD_DATA_ENCODING_INVALID);
    let dv = s.read(
        &ObjectId::Server.into(),
        AttributeId::BrowseName,
        None,
        &QualifiedName::default(),
        TimestampsToReturn::Invalid,
        0.0,
        &ctx(),
    );
    assert_eq!(dv.status(), StatusCode::BAD_TIMESTAMPS_TO_RETURN_INVALID);
}

#[test]
fn server_object() {
    let mut s = space();
    s.install_server_object(ServerObjectInfo {
        product_uri: "urn:opcua-rs:test".into(),
        manufacturer_name: "opcua-rs".into(),
        product_name: "test server".into(),
        software_version: "0.1.0".into(),
        build_number: "1".into(),
        application_uri: "urn:test-host:opcua-rs".into(),
        namespace_array: Some(vec!["urn:test:ns".into()]),
        ..Default::default()
    })
    .unwrap();
    assert!(s.has_server_object());
    assert_eq!(s.namespace_index("urn:test:ns"), Some(1));
    let t1 = read(
        &s,
        VariableId::Server_ServerStatus_CurrentTime,
        AttributeId::Value,
    );
    let Some(Variant::DateTime(d1)) = t1.value else {
        panic!("{t1:?}")
    };
    assert!(d1.ticks() > DateTime::from_unix_millis(1_700_000_000_000).ticks());
    assert_eq!(
        read(&s, VariableId::Server_ServerStatus_State, AttributeId::Value).value,
        Some(Variant::Int32(0))
    );
    let status = read(&s, VariableId::Server_ServerStatus, AttributeId::Value);
    let Some(Variant::ExtensionObject(eo)) = status.value else {
        panic!()
    };
    let st = eo.inner_as::<ServerStatusDataType>().unwrap();
    assert_eq!(st.state, ServerState::Running);
    assert_eq!(st.build_info.product_name.as_str(), "test server");
    assert_eq!(
        read(
            &s,
            VariableId::Server_ServerStatus_BuildInfo_ManufacturerName,
            AttributeId::Value
        )
        .value,
        Some(Variant::from("opcua-rs"))
    );
    assert_eq!(
        read(&s, VariableId::Server_NamespaceArray, AttributeId::Value).value,
        Some(Variant::from(vec!["http://opcfoundation.org/UA/", "urn:test:ns"]))
    );
    assert_eq!(
        read(&s, VariableId::Server_ServerArray, AttributeId::Value).value,
        Some(Variant::from(vec!["urn:test-host:opcua-rs"]))
    );
    assert_eq!(
        read(&s, VariableId::Server_ServiceLevel, AttributeId::Value).value,
        Some(Variant::Byte(255))
    );
    assert_eq!(
        read(
            &s,
            VariableId::Server_ServerCapabilities_OperationLimits_MaxNodesPerRead,
            AttributeId::Value
        )
        .value,
        Some(Variant::UInt32(10_000))
    );
    // read-only for clients
    let w = s.write(
        &VariableId::Server_ServiceLevel.into(),
        AttributeId::Value,
        None,
        &DataValue::new(Variant::Byte(1)),
        &AccessContext::admin(),
    );
    assert_eq!(w, StatusCode::BAD_NOT_WRITABLE);

    // a namespace registered later shows up in NamespaceArray (watchers notified)
    let mut rx = s.watch_value(&VariableId::Server_NamespaceArray.into()).unwrap();
    s.register_namespace("urn:later");
    assert!(rx.has_changed().unwrap());
    let v = rx.borrow_and_update().clone();
    assert_eq!(
        v.value,
        Some(Variant::from(vec![
            "http://opcfoundation.org/UA/",
            "urn:test:ns",
            "urn:later"
        ]))
    );

    // ns0 method without handler
    assert_eq!(
        s.method_handler(
            &ObjectId::Server.into(),
            &MethodId::Server_GetMonitoredItems.into()
        )
        .err(),
        Some(StatusCode::BAD_NOT_IMPLEMENTED)
    );
}

/// Security review P-04: a method of a type that the instance only organizes (a reference that a
/// client may add) is not looked up again and again.
#[test]
fn type_method_organized_by_the_instance() {
    let mut space = AddressSpace::new_standard().unwrap();
    let ns = space.register_namespace("urn:p04");
    let mut n = space.namespace(ns);
    let ty = n.add_object_type("T", None, false).unwrap();
    let method = n
        .add_method(MethodOptions {
            browse_name: "M".into(),
            component_of: ty.clone(),
            handler: std::sync::Arc::new(|_, _| Ok(vec![])),
            ..Default::default()
        })
        .unwrap();
    let object = n
        .add_object(ObjectOptions {
            browse_name: "O".into(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            type_definition: Some(ty),
            ..Default::default()
        })
        .unwrap();
    n.add_reference(&object, &ReferenceTypeId::Organizes.into(), &method, true)
        .unwrap();
    assert!(space.method_handler(&object, &method).is_ok());
    // its own method replaces the one of the type, with its own rules
    let own = space
        .namespace(ns)
        .add_method(MethodOptions {
            browse_name: "M".into(),
            component_of: object.clone(),
            user_executable: false,
            ..Default::default()
        })
        .unwrap();
    let user = AccessContext::anonymous();
    for m in [&method, &own] {
        let r = space.method_handler_for(&object, m, &user);
        assert_eq!(r.err(), Some(StatusCode::BAD_USER_ACCESS_DENIED));
    }
}

/// Issues 12 and 27: values that do not have the type or the shape of the variable.
#[test]
fn check_value_type_and_shape() {
    let s = AddressSpace::new_standard().unwrap();
    let byte: NodeId = DataTypeId::Byte.into();
    let int: NodeId = DataTypeId::Int32.into();
    let range: NodeId = DataTypeId::Range.into();
    let bytes = |n: usize| Variant::ByteString(ByteString::from(vec![0u8; n]));
    let ints = |n: usize| Variant::Array(Box::new(VariantArray::new(ArrayValues::Int32(vec![0; n]))));
    let structure = |eo: ExtensionObject| Variant::ExtensionObject(Box::new(eo));
    let unknown = ExtensionObject {
        type_id: NodeId::numeric(99, 999),
        body: ExtensionObjectBody::Binary(vec![1, 2, 3].into()),
    };
    let ok = |t: &NodeId, rank, dims: Option<&[u32]>, v: &Variant| s.check_value(t, rank, dims, v).is_good();
    assert!(!ok(&byte, -1, None, &bytes(3)));
    assert!(ok(&byte, 1, None, &bytes(3)));
    assert!(ok(&byte, 1, Some(&[3]), &bytes(3)));
    assert!(!ok(&byte, 1, Some(&[2]), &bytes(3)));
    assert!(ok(&DataTypeId::ByteString.into(), -1, None, &bytes(3)));
    assert!(ok(&int, 0, Some(&[0]), &ints(100)));
    assert!(!ok(&int, 0, Some(&[3, 3]), &ints(100)));
    assert!(ok(
        &range,
        -1,
        None,
        &structure(ExtensionObject::from_value(Range::default()))
    ));
    assert!(!ok(&range, -1, None, &structure(ExtensionObject::null())));
    assert!(!ok(&range, -1, None, &structure(unknown.clone())));
    assert!(ok(&DataTypeId::Structure.into(), -1, None, &structure(unknown)));
}
