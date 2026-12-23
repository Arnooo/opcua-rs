//! AddNodes / AddReferences / DeleteNodes / DeleteReferences (Part 4 §5.7).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use opcua_rs_address_space::*;
use opcua_rs_types::*;

fn space() -> (AddressSpace, u16) {
    let mut s = AddressSpace::new_standard().unwrap();
    let ns = s.register_namespace("urn:nm");
    (s, ns)
}

fn admin() -> AccessContext {
    AccessContext::admin()
}

fn objects() -> ExpandedNodeId {
    ExpandedNodeId::new(NodeId::from(ObjectId::ObjectsFolder))
}

fn object_item(ns: u16, name: &str) -> AddNodesItem {
    AddNodesItem {
        parent_node_id: objects(),
        reference_type_id: ReferenceTypeId::Organizes.into(),
        requested_new_node_id: ExpandedNodeId::NULL,
        browse_name: QualifiedName::new(ns, name),
        node_class: NodeClass::Object,
        node_attributes: ExtensionObject::from_value(opcua_rs_types::ObjectAttributes {
            specified_attributes: (1 << 6) | (1 << 7),
            display_name: LocalizedText::text(format!("{name} display")),
            event_notifier: 1,
            ..Default::default()
        }),
        type_definition: ExpandedNodeId::new(NodeId::from(ObjectTypeId::FolderType)),
    }
}

fn one(s: &mut AddressSpace, item: AddNodesItem, ctx: &AccessContext) -> AddNodesResult {
    s.add_nodes(&[item], ctx).pop().unwrap()
}

#[test]
fn add_object_and_variable() {
    let (mut s, ns) = space();
    let r = one(&mut s, object_item(ns, "Folder1"), &admin());
    assert_eq!(r.status_code, StatusCode::GOOD);
    let id = r.added_node_id;
    assert_eq!(id.namespace, 1);
    let n = s.find_node(&id).unwrap();
    assert_eq!(n.display_name.text.as_str(), "Folder1 display");
    assert_eq!(n.type_definition(), Some(&ObjectTypeId::FolderType.node_id()));
    assert_eq!(
        s.find_child(
            &ObjectId::ObjectsFolder.into(),
            &QualifiedName::new(ns, "Folder1")
        ),
        Some(&id)
    );

    // an AnalogItemType variable: its mandatory EURange is instantiated
    let var = AddNodesItem {
        parent_node_id: ExpandedNodeId::new(id.clone()),
        reference_type_id: ReferenceTypeId::HasComponent.into(),
        requested_new_node_id: ExpandedNodeId::new(NodeId::string(ns, "Temp")),
        browse_name: QualifiedName::new(ns, "Temp"),
        node_class: NodeClass::Variable,
        node_attributes: ExtensionObject::from_value(opcua_rs_types::VariableAttributes {
            specified_attributes: (1 << 21) | (1 << 4) | (1 << 19) | 1 | (1 << 16),
            value: Variant::Double(12.5),
            data_type: DataTypeId::Double.into(),
            value_rank: -1,
            access_level: 3,
            user_access_level: 3,
            ..Default::default()
        }),
        type_definition: ExpandedNodeId::new(NodeId::from(VariableTypeId::AnalogItemType)),
    };
    let r = one(&mut s, var.clone(), &admin());
    assert_eq!(r.status_code, StatusCode::GOOD);
    assert_eq!(r.added_node_id, NodeId::string(ns, "Temp"));
    assert!(
        s.find_child(&r.added_node_id, &QualifiedName::new(0, "EURange"))
            .is_some()
    );
    assert_eq!(
        s.current_value(&r.added_node_id).unwrap().value,
        Some(Variant::Double(12.5))
    );
    assert_eq!(
        one(&mut s, var.clone(), &admin()).status_code,
        StatusCode::BAD_NODE_ID_EXISTS
    );

    // value not matching the data type
    let mut bad = var;
    bad.requested_new_node_id = ExpandedNodeId::NULL;
    bad.browse_name = QualifiedName::new(ns, "Temp2");
    if let ExtensionObjectBody::Decoded(_) = &bad.node_attributes.body {
        bad.node_attributes = ExtensionObject::from_value(opcua_rs_types::VariableAttributes {
            specified_attributes: (1 << 21) | (1 << 4),
            value: Variant::from("text"),
            data_type: DataTypeId::Double.into(),
            ..Default::default()
        });
    }
    assert_eq!(
        one(&mut s, bad, &admin()).status_code,
        StatusCode::BAD_TYPE_MISMATCH
    );
}

#[test]
fn add_types_and_methods() {
    let (mut s, ns) = space();
    let t = one(
        &mut s,
        AddNodesItem {
            parent_node_id: ExpandedNodeId::new(NodeId::from(ObjectTypeId::BaseObjectType)),
            reference_type_id: ReferenceTypeId::HasSubtype.into(),
            browse_name: QualifiedName::new(ns, "PumpType"),
            node_class: NodeClass::ObjectType,
            node_attributes: ExtensionObject::from_value(opcua_rs_types::ObjectTypeAttributes::default()),
            ..Default::default()
        },
        &admin(),
    );
    assert_eq!(t.status_code, StatusCode::GOOD);
    let pump_type = t.added_node_id;
    assert_eq!(
        s.supertype(&pump_type),
        Some(&ObjectTypeId::BaseObjectType.node_id())
    );
    let m = one(
        &mut s,
        AddNodesItem {
            parent_node_id: ExpandedNodeId::new(pump_type.clone()),
            reference_type_id: ReferenceTypeId::HasComponent.into(),
            browse_name: QualifiedName::new(ns, "Start"),
            node_class: NodeClass::Method,
            node_attributes: ExtensionObject::from_value(opcua_rs_types::MethodAttributes::default()),
            ..Default::default()
        },
        &admin(),
    );
    assert_eq!(m.status_code, StatusCode::GOOD);
    let method = s.find_node(&m.added_node_id).unwrap().as_method().unwrap();
    assert!(method.executable && method.user_executable && method.handler.is_none());
    s.set_modelling_rule(&m.added_node_id, Some(ModellingRule::Mandatory))
        .unwrap();
    // an object of the new type gets the method
    let mut item = object_item(ns, "Pump1");
    item.type_definition = ExpandedNodeId::new(pump_type.clone());
    let p = one(&mut s, item, &admin());
    assert_eq!(p.status_code, StatusCode::GOOD);
    assert!(
        s.find_child(&p.added_node_id, &QualifiedName::new(ns, "Start"))
            .is_some()
    );
    // the other type classes
    for (parent, class, attrs) in [
        (
            NodeId::from(ReferenceTypeId::NonHierarchicalReferences),
            NodeClass::ReferenceType,
            ExtensionObject::from_value(opcua_rs_types::ReferenceTypeAttributes {
                specified_attributes: 1 << 10,
                inverse_name: LocalizedText::text("IsDrivenBy"),
                ..Default::default()
            }),
        ),
        (
            NodeId::from(DataTypeId::Structure),
            NodeClass::DataType,
            ExtensionObject::from_value(opcua_rs_types::DataTypeAttributes::default()),
        ),
        (
            NodeId::from(VariableTypeId::BaseDataVariableType),
            NodeClass::VariableType,
            ExtensionObject::from_value(opcua_rs_types::VariableTypeAttributes::default()),
        ),
    ] {
        let r = one(
            &mut s,
            AddNodesItem {
                parent_node_id: ExpandedNodeId::new(parent),
                reference_type_id: ReferenceTypeId::HasSubtype.into(),
                browse_name: QualifiedName::new(ns, format!("New{class:?}")),
                node_class: class,
                node_attributes: attrs,
                ..Default::default()
            },
            &admin(),
        );
        assert_eq!(r.status_code, StatusCode::GOOD, "{class:?}");
    }
    let view = one(
        &mut s,
        AddNodesItem {
            parent_node_id: ExpandedNodeId::new(NodeId::from(ObjectId::ViewsFolder)),
            reference_type_id: ReferenceTypeId::Organizes.into(),
            browse_name: QualifiedName::new(ns, "MyView"),
            node_class: NodeClass::View,
            ..Default::default()
        },
        &admin(),
    );
    assert_eq!(view.status_code, StatusCode::GOOD);
}

#[test]
fn add_nodes_validation() {
    let (mut s, ns) = space();
    let ok = object_item(ns, "Ok");
    let cases: Vec<(AddNodesItem, StatusCode)> = vec![
        (
            AddNodesItem {
                parent_node_id: ExpandedNodeId::new(NodeId::numeric(ns, 4242)),
                ..ok.clone()
            },
            StatusCode::BAD_PARENT_NODE_ID_INVALID,
        ),
        (
            AddNodesItem {
                parent_node_id: ExpandedNodeId {
                    server_index: 1,
                    ..objects()
                },
                ..ok.clone()
            },
            StatusCode::BAD_PARENT_NODE_ID_INVALID,
        ),
        (
            AddNodesItem {
                reference_type_id: NodeId::numeric(0, 4242),
                ..ok.clone()
            },
            StatusCode::BAD_REFERENCE_TYPE_ID_INVALID,
        ),
        (
            AddNodesItem {
                reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
                ..ok.clone()
            },
            StatusCode::BAD_REFERENCE_NOT_ALLOWED,
        ),
        (
            AddNodesItem {
                reference_type_id: ReferenceTypeId::HasTypeDefinition.into(),
                ..ok.clone()
            },
            StatusCode::BAD_REFERENCE_NOT_ALLOWED,
        ),
        (
            AddNodesItem {
                reference_type_id: ReferenceTypeId::HasProperty.into(),
                ..ok.clone()
            },
            StatusCode::BAD_REFERENCE_NOT_ALLOWED,
        ),
        (
            AddNodesItem {
                node_class: NodeClass::Unspecified,
                ..ok.clone()
            },
            StatusCode::BAD_NODE_CLASS_INVALID,
        ),
        (
            AddNodesItem {
                requested_new_node_id: ExpandedNodeId::new(NodeId::numeric(0, 5555)),
                ..ok.clone()
            },
            StatusCode::BAD_NODE_ID_REJECTED,
        ),
        (
            AddNodesItem {
                requested_new_node_id: ExpandedNodeId::new(NodeId::numeric(77, 5555)),
                ..ok.clone()
            },
            StatusCode::BAD_NODE_ID_REJECTED,
        ),
        (
            AddNodesItem {
                requested_new_node_id: ExpandedNodeId::new(NodeId::from(ObjectId::Server)),
                ..ok.clone()
            },
            StatusCode::BAD_NODE_ID_REJECTED,
        ),
        (
            AddNodesItem {
                browse_name: QualifiedName::default(),
                ..ok.clone()
            },
            StatusCode::BAD_BROWSE_NAME_INVALID,
        ),
        (
            AddNodesItem {
                browse_name: QualifiedName::new(0, "Server"),
                ..ok.clone()
            },
            StatusCode::BAD_BROWSE_NAME_DUPLICATED,
        ),
        (
            AddNodesItem {
                type_definition: ExpandedNodeId::NULL,
                ..ok.clone()
            },
            StatusCode::BAD_TYPE_DEFINITION_INVALID,
        ),
        (
            AddNodesItem {
                type_definition: ExpandedNodeId::new(NodeId::from(ObjectTypeId::BaseEventType)),
                ..ok.clone()
            },
            StatusCode::BAD_TYPE_DEFINITION_INVALID,
        ),
        (
            AddNodesItem {
                type_definition: ExpandedNodeId::new(NodeId::from(VariableTypeId::PropertyType)),
                ..ok.clone()
            },
            StatusCode::BAD_TYPE_DEFINITION_INVALID,
        ),
        (
            AddNodesItem {
                node_attributes: ExtensionObject::from_value(opcua_rs_types::VariableAttributes::default()),
                ..ok.clone()
            },
            StatusCode::BAD_NODE_ATTRIBUTES_INVALID,
        ),
        (
            AddNodesItem {
                node_class: NodeClass::Method,
                node_attributes: ExtensionObject::null(),
                ..ok.clone()
            },
            StatusCode::BAD_TYPE_DEFINITION_INVALID,
        ),
        (
            AddNodesItem {
                parent_node_id: ExpandedNodeId::new(NodeId::from(ObjectId::ObjectsFolder)),
                reference_type_id: ReferenceTypeId::HasSubtype.into(),
                node_class: NodeClass::ObjectType,
                type_definition: ExpandedNodeId::NULL,
                node_attributes: ExtensionObject::null(),
                ..ok.clone()
            },
            StatusCode::BAD_REFERENCE_NOT_ALLOWED,
        ),
    ];
    let before = s.node_count();
    for (i, (item, expected)) in cases.into_iter().enumerate() {
        assert_eq!(one(&mut s, item, &admin()).status_code, expected, "case {i}");
    }
    assert_eq!(s.node_count(), before);
    // anonymous and plain users may not add nodes when no RolePermissions grant AddNode
    for ctx in [
        AccessContext::anonymous(),
        AccessContext {
            user_is_admin: false,
            user_name: Some("joe".into()),
            ..Default::default()
        },
    ] {
        assert_eq!(
            one(&mut s, ok.clone(), &ctx).status_code,
            StatusCode::BAD_USER_ACCESS_DENIED
        );
    }
    // ... unless granted, e.g. ConfigureAdmin mapped to a user name
    s.add_role_identity(
        &WellKnownRole::ConfigureAdmin.node_id(),
        IdentityCriteria::UserName("joe".into()).to_rule(),
    )
    .unwrap();
    let joe = AccessContext {
        user_is_admin: false,
        user_name: Some("joe".into()),
        ..Default::default()
    };
    assert_eq!(one(&mut s, ok, &joe).status_code, StatusCode::GOOD);
    // too many operations
    let many = vec![object_item(ns, "x"); 10_001];
    assert!(
        s.add_nodes(&many, &admin())
            .iter()
            .all(|r| r.status_code == StatusCode::BAD_TOO_MANY_OPERATIONS)
    );
}

#[test]
fn references_add_and_delete() {
    let (mut s, ns) = space();
    let a = one(&mut s, object_item(ns, "A"), &admin()).added_node_id;
    let b = one(&mut s, object_item(ns, "B"), &admin()).added_node_id;
    let item = AddReferencesItem {
        source_node_id: a.clone(),
        reference_type_id: ReferenceTypeId::HasCause.into(),
        is_forward: true,
        target_server_uri: UaString::null(),
        target_node_id: ExpandedNodeId::new(b.clone()),
        target_node_class: NodeClass::Object,
    };
    assert_eq!(
        s.add_references(std::slice::from_ref(&item), &admin()),
        vec![StatusCode::GOOD]
    );
    assert!(
        s.find_node(&b)
            .unwrap()
            .inverse_targets(ReferenceTypeId::HasCause.into())
            .any(|x| *x == a)
    );
    let cases = vec![
        (item.clone(), StatusCode::BAD_DUPLICATE_REFERENCE_NOT_ALLOWED),
        (
            AddReferencesItem {
                source_node_id: NodeId::numeric(ns, 999),
                ..item.clone()
            },
            StatusCode::BAD_SOURCE_NODE_ID_INVALID,
        ),
        (
            AddReferencesItem {
                reference_type_id: NodeId::numeric(ns, 999),
                ..item.clone()
            },
            StatusCode::BAD_REFERENCE_TYPE_ID_INVALID,
        ),
        (
            AddReferencesItem {
                reference_type_id: ReferenceTypeId::References.into(),
                ..item.clone()
            },
            StatusCode::BAD_REFERENCE_NOT_ALLOWED,
        ),
        (
            AddReferencesItem {
                target_server_uri: "urn:elsewhere".into(),
                ..item.clone()
            },
            StatusCode::BAD_REFERENCE_LOCAL_ONLY,
        ),
        (
            AddReferencesItem {
                target_node_id: ExpandedNodeId::new(NodeId::numeric(ns, 999)),
                ..item.clone()
            },
            StatusCode::BAD_TARGET_NODE_ID_INVALID,
        ),
        (
            AddReferencesItem {
                target_node_class: NodeClass::Variable,
                ..item.clone()
            },
            StatusCode::BAD_NODE_CLASS_INVALID,
        ),
        (
            AddReferencesItem {
                reference_type_id: ReferenceTypeId::HasTypeDefinition.into(),
                target_node_id: ExpandedNodeId::new(NodeId::from(ObjectTypeId::BaseObjectType)),
                target_node_class: NodeClass::Unspecified,
                ..item.clone()
            },
            StatusCode::BAD_REFERENCE_NOT_ALLOWED,
        ),
        (
            AddReferencesItem {
                reference_type_id: ReferenceTypeId::HasSubtype.into(),
                ..item.clone()
            },
            StatusCode::BAD_REFERENCE_NOT_ALLOWED,
        ),
    ];
    for (i, (it, expected)) in cases.into_iter().enumerate() {
        assert_eq!(s.add_references(&[it], &admin()), vec![expected], "case {i}");
    }
    assert_eq!(
        s.add_references(
            &[AddReferencesItem {
                reference_type_id: ReferenceTypeId::HasEffect.into(),
                ..item.clone()
            }],
            &AccessContext::anonymous()
        ),
        vec![StatusCode::BAD_USER_ACCESS_DENIED]
    );

    // delete one direction only
    let del = DeleteReferencesItem {
        source_node_id: a.clone(),
        reference_type_id: ReferenceTypeId::HasCause.into(),
        is_forward: true,
        target_node_id: ExpandedNodeId::new(b.clone()),
        delete_bidirectional: false,
    };
    assert_eq!(
        s.delete_references(std::slice::from_ref(&del), &AccessContext::anonymous()),
        vec![StatusCode::BAD_USER_ACCESS_DENIED]
    );
    assert_eq!(
        s.delete_references(std::slice::from_ref(&del), &admin()),
        vec![StatusCode::GOOD]
    );
    assert!(
        !s.find_node(&a)
            .unwrap()
            .forward_targets(ReferenceTypeId::HasCause.into())
            .any(|x| *x == b)
    );
    assert!(
        s.find_node(&b)
            .unwrap()
            .inverse_targets(ReferenceTypeId::HasCause.into())
            .any(|x| *x == a)
    );
    assert_eq!(
        s.delete_references(std::slice::from_ref(&del), &admin()),
        vec![StatusCode::BAD_NOT_FOUND]
    );
    // bidirectional, from the target side
    let back = DeleteReferencesItem {
        source_node_id: b.clone(),
        is_forward: false,
        target_node_id: ExpandedNodeId::new(a.clone()),
        delete_bidirectional: true,
        ..del.clone()
    };
    assert_eq!(s.delete_references(&[back], &admin()), vec![StatusCode::GOOD]);
    assert!(
        !s.find_node(&b)
            .unwrap()
            .inverse_targets(ReferenceTypeId::HasCause.into())
            .any(|x| *x == a)
    );
    let invalid = DeleteReferencesItem {
        source_node_id: NodeId::numeric(ns, 999),
        ..del.clone()
    };
    assert_eq!(
        s.delete_references(&[invalid], &admin()),
        vec![StatusCode::BAD_SOURCE_NODE_ID_INVALID]
    );
    let invalid = DeleteReferencesItem {
        reference_type_id: a.clone(),
        ..del
    };
    assert_eq!(
        s.delete_references(&[invalid], &admin()),
        vec![StatusCode::BAD_REFERENCE_TYPE_ID_INVALID]
    );
}

#[test]
fn delete_nodes() {
    let (mut s, ns) = space();
    let mut item = object_item(ns, "Dev");
    item.type_definition = ExpandedNodeId::new(NodeId::from(ObjectTypeId::BaseObjectType));
    let dev = one(&mut s, item, &admin()).added_node_id;
    let var = s
        .namespace(ns)
        .add_variable(VariableOptions {
            browse_name: "V".into(),
            component_of: Some(dev.clone()),
            data_type: DataTypeId::Double.into(),
            ..Default::default()
        })
        .unwrap();
    let del = |id: &NodeId, t: bool| DeleteNodesItem {
        node_id: id.clone(),
        delete_target_references: t,
    };
    assert_eq!(
        s.delete_nodes(&[del(&dev, true)], &AccessContext::anonymous()),
        vec![StatusCode::BAD_USER_ACCESS_DENIED]
    );
    assert_eq!(
        s.delete_nodes(&[del(&ObjectId::Server.into(), true)], &admin()),
        vec![StatusCode::BAD_USER_ACCESS_DENIED]
    );
    assert_eq!(
        s.delete_nodes(&[del(&NodeId::numeric(ns, 9999), true)], &admin()),
        vec![StatusCode::BAD_NODE_ID_UNKNOWN]
    );
    assert_eq!(
        s.delete_nodes(&[del(&dev, true)], &admin()),
        vec![StatusCode::GOOD]
    );
    assert!(!s.contains(&dev) && !s.contains(&var), "children are deleted");
    let objects: NodeId = ObjectId::ObjectsFolder.into();
    assert!(
        !s.find_node(&objects)
            .unwrap()
            .forward_targets(ReferenceTypeId::Organizes.into())
            .any(|t| *t == dev)
    );

    // without delete_target_references the reference of the parent is left dangling
    let mut item = object_item(ns, "Dev2");
    item.type_definition = ExpandedNodeId::new(NodeId::from(ObjectTypeId::BaseObjectType));
    let dev2 = one(&mut s, item, &admin()).added_node_id;
    assert_eq!(
        s.delete_nodes(&[del(&dev2, false)], &admin()),
        vec![StatusCode::GOOD]
    );
    assert!(!s.contains(&dev2));
    assert!(
        s.find_node(&objects)
            .unwrap()
            .forward_targets(ReferenceTypeId::Organizes.into())
            .any(|t| *t == dev2)
    );
    // and the type does not keep a back reference
    let base: NodeId = ObjectTypeId::BaseObjectType.into();
    assert!(
        !s.find_node(&base)
            .unwrap()
            .inverse_targets(ReferenceTypeId::HasTypeDefinition.into())
            .any(|t| *t == dev2)
    );
}
