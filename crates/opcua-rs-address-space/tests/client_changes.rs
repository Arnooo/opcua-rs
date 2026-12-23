//! Rights of the clients that change the address space, and what a deleted node leaves behind
//! (0.2 security audit, findings S-xx of `docs/SECURITY-REVIEW.md`).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use opcua_rs_address_space::*;
use opcua_rs_types::*;
use parking_lot::RwLock;

const DENIED: StatusCode = StatusCode::BAD_USER_ACCESS_DENIED;

fn space() -> (AddressSpace, u16) {
    let mut s = AddressSpace::new_standard().unwrap();
    let ns = s.register_namespace("urn:own");
    (s, ns)
}

/// ConfigureAdmin, which is not SecurityAdmin.
fn configure_admin() -> AccessContext {
    AccessContext::anonymous().with_roles(vec![WellKnownRole::ConfigureAdmin.node_id()])
}

fn variable(s: &mut AddressSpace, ns: u16, name: &str, parent: &NodeId) -> NodeId {
    s.namespace(ns)
        .add_variable(VariableOptions {
            node_id: Some(NodeId::string(ns, name)),
            browse_name: name.into(),
            component_of: Some(parent.clone()),
            data_type: DataTypeId::Double.into(),
            access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
            value: VariableValue::Static(DataValue::new(1.0)),
            ..Default::default()
        })
        .unwrap()
}

fn object(s: &mut AddressSpace, ns: u16, name: &str) -> NodeId {
    s.namespace(ns)
        .add_object(ObjectOptions {
            browse_name: name.into(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            ..Default::default()
        })
        .unwrap()
}

/// Everything but the node management, for ConfigureAdmin.
fn protect(s: &mut AddressSpace, id: &NodeId) {
    let permissions = PermissionType(ALL_PERMISSIONS.0 & !ADMIN_ONLY_PERMISSIONS.0);
    let entry = RolePermissionType {
        role_id: WellKnownRole::ConfigureAdmin.node_id(),
        permissions,
    };
    s.set_role_permissions(id, Some(vec![entry])).unwrap();
}

fn delete(s: &mut AddressSpace, id: &NodeId, delete_target_references: bool) -> StatusCode {
    let item = DeleteNodesItem {
        node_id: id.clone(),
        delete_target_references,
    };
    s.delete_nodes(&[item], &configure_admin())[0]
}

fn add_variable(s: &mut AddressSpace, id: &NodeId, parent: &NodeId) -> StatusCode {
    let item = AddNodesItem {
        parent_node_id: ExpandedNodeId::new(parent.clone()),
        reference_type_id: ReferenceTypeId::HasComponent.into(),
        requested_new_node_id: ExpandedNodeId::new(id.clone()),
        browse_name: QualifiedName::new(id.namespace, "New"),
        node_class: NodeClass::Variable,
        node_attributes: ExtensionObject::null(),
        type_definition: ExpandedNodeId::new(VariableTypeId::BaseDataVariableType.node_id()),
    };
    s.add_nodes(&[item], &configure_admin())[0].status_code
}

fn reference(source: &NodeId, target: &NodeId, is_forward: bool) -> AddReferencesItem {
    AddReferencesItem {
        source_node_id: source.clone(),
        reference_type_id: ReferenceTypeId::HasComponent.into(),
        is_forward,
        target_node_id: ExpandedNodeId::new(target.clone()),
        ..Default::default()
    }
}

#[test]
fn a_protected_node_is_not_deleted_with_its_parent() {
    for with_references in [true, false] {
        let (mut s, ns) = space();
        let parent = object(&mut s, ns, "Parent");
        let child = variable(&mut s, ns, "Child", &parent);
        protect(&mut s, &child);
        assert_eq!(delete(&mut s, &child, with_references), DENIED);
        assert_eq!(delete(&mut s, &parent, with_references), DENIED);
        assert!(s.contains(&parent) && s.contains(&child));
        s.set_role_permissions(&child, None).unwrap();
        assert_eq!(delete(&mut s, &parent, with_references), StatusCode::GOOD);
        assert!(!s.contains(&parent) && !s.contains(&child));
    }
}

/// A new node with the NodeId of a deleted one does not get its recorder nor its value.
#[test]
fn nothing_is_left_of_a_deleted_node() {
    for with_references in [true, false] {
        let (mut s, ns) = space();
        let parent = object(&mut s, ns, "Parent");
        let id = variable(&mut s, ns, "Value", &parent);
        let recorded = Arc::new(AtomicUsize::new(0));
        let r = recorded.clone();
        let observer = move |_: &DataValue| {
            r.fetch_add(1, Ordering::Relaxed);
        };
        s.set_value_observer(&id, Some(Arc::new(observer))).unwrap();
        s.bind_user_value(&id, Arc::new(|_| DataValue::new("of the user")))
            .unwrap();
        assert_eq!(delete(&mut s, &id, with_references), StatusCode::GOOD);
        assert_eq!(add_variable(&mut s, &id, &parent), StatusCode::GOOD);
        s.set_value(&id, DataValue::new(2.0));
        assert_eq!(recorded.load(Ordering::Relaxed), 0);
        let v = s.read(
            &id,
            AttributeId::Value,
            None,
            &QualifiedName::null(),
            TimestampsToReturn::Neither,
            0.0,
            &configure_admin(),
        );
        assert_eq!(v.value, Some(Variant::Double(2.0)));
    }
}

/// An inverse reference adds a child to its target: the rights on the target count too.
#[test]
fn inverse_references_need_the_rights_of_both_nodes() {
    let (mut s, ns) = space();
    let protected = object(&mut s, ns, "Protected");
    let own = variable(&mut s, ns, "Own", &ObjectId::ObjectsFolder.into());
    let existing = variable(&mut s, ns, "Existing", &protected);
    protect(&mut s, &protected);
    let ctx = configure_admin();
    for r in [
        reference(&own, &protected, false),
        reference(&protected, &own, true),
    ] {
        assert_eq!(s.add_references(&[r], &ctx), [DENIED]);
    }
    let remove = DeleteReferencesItem {
        source_node_id: existing,
        reference_type_id: ReferenceTypeId::HasComponent.into(),
        is_forward: false,
        target_node_id: ExpandedNodeId::new(protected.clone()),
        delete_bidirectional: true,
    };
    assert_eq!(s.delete_references(&[remove], &ctx), [DENIED]);
    s.set_role_permissions(&protected, None).unwrap();
    assert_eq!(
        s.add_references(&[reference(&own, &protected, false)], &ctx),
        [StatusCode::GOOD]
    );
}

/// The server instantiates standard types itself (session diagnostics, roles, conditions): their
/// members are not changed by the clients.
#[test]
fn standard_types_do_not_get_new_members() {
    let (mut s, ns) = space();
    let ty = ObjectTypeId::SessionDiagnosticsObjectType.node_id();
    assert_eq!(add_variable(&mut s, &NodeId::string(ns, "x"), &ty), DENIED);
    let own = variable(&mut s, ns, "Own", &ObjectId::ObjectsFolder.into());
    let ctx = configure_admin();
    for r in [reference(&own, &ty, false), reference(&ty, &own, true)] {
        assert_eq!(s.add_references(&[r], &ctx), [DENIED]);
    }
    // a subtype is possible
    let mut subtype = reference(&ObjectTypeId::BaseObjectType.into(), &NodeId::NULL, true);
    subtype.reference_type_id = ReferenceTypeId::HasSubtype.into();
    let own_type = s.namespace(ns).add_object_type("T", None, false).unwrap();
    subtype.target_node_id = ExpandedNodeId::new(own_type.clone());
    if s.supertype(&own_type).is_none() {
        assert_eq!(s.add_references(&[subtype], &ctx), [StatusCode::GOOD]);
    }
}

/// The method of an instance made from a type runs the handler of the type: the permissions given
/// there apply.
#[test]
fn permissions_of_the_method_of_the_type() {
    let (mut s, ns) = space();
    let ty = s.namespace(ns).add_object_type("PumpType", None, false).unwrap();
    let method = s
        .namespace(ns)
        .add_method(MethodOptions {
            browse_name: "Reset".into(),
            component_of: ty.clone(),
            handler: Arc::new(|_, _| Ok(vec![])),
            ..Default::default()
        })
        .unwrap();
    s.set_modelling_rule(&method, Some(ModellingRule::Mandatory))
        .unwrap();
    let entry = RolePermissionType {
        role_id: WellKnownRole::Operator.node_id(),
        permissions: PermissionType::BROWSE | PermissionType::CALL,
    };
    s.set_role_permissions(&method, Some(vec![entry])).unwrap();
    let item = AddNodesItem {
        parent_node_id: ExpandedNodeId::new(ObjectId::ObjectsFolder.node_id()),
        reference_type_id: ReferenceTypeId::Organizes.into(),
        browse_name: QualifiedName::new(ns, "Pump"),
        node_class: NodeClass::Object,
        type_definition: ExpandedNodeId::new(ty),
        ..Default::default()
    };
    let pump = s.add_nodes(&[item], &configure_admin()).remove(0).added_node_id;
    let reset = s.find_child(&pump, &"1:Reset".into()).cloned();
    let reset = reset.or_else(|| s.find_child(&pump, &QualifiedName::new(ns, "Reset")).cloned());
    let reset = reset.unwrap();
    let call = |ctx: &AccessContext| s.method_handler_for(&pump, &reset, ctx).map(|_| ());
    assert_eq!(call(&AccessContext::anonymous()), Err(DENIED));
    let operator = AccessContext::anonymous().with_roles(vec![WellKnownRole::Operator.node_id()]);
    assert_eq!(call(&operator), Ok(()));
}

/// The methods of ShelvingState act on the alarm: the permissions of the alarm apply.
#[test]
fn shelving_needs_the_rights_on_the_alarm() {
    let (mut s, ns) = space();
    let source = object(&mut s, ns, "Tank");
    let alarm = s
        .instantiate_condition(ConditionOptions {
            type_definition: Some(ObjectTypeId::AlarmConditionType.node_id()),
            browse_name: QualifiedName::new(ns, "Alarm"),
            condition_source: source,
            shelvable: true,
            ..Default::default()
        })
        .unwrap();
    let entry = RolePermissionType {
        role_id: WellKnownRole::Operator.node_id(),
        permissions: PermissionType::BROWSE | PermissionType::CALL,
    };
    s.set_role_permissions(&alarm, Some(vec![entry])).unwrap();
    let shelving = s.find_child(&alarm, &"ShelvingState".into()).unwrap().clone();
    let space = Arc::new(RwLock::new(s));
    AddressSpace::bind_condition_methods(&space).unwrap();
    let method = MethodId::ShelvedStateMachineType_OneShotShelve.node_id();
    let call = |ctx: &AccessContext| {
        let (handler, _, _) = space.read().method_handler_for(&shelving, &method, ctx)?;
        handler(&MethodContext::new(shelving.clone(), method.clone(), ctx), vec![])
    };
    assert_eq!(call(&AccessContext::anonymous()), Err(DENIED));
    let operator = AccessContext::anonymous().with_roles(vec![WellKnownRole::Operator.node_id()]);
    assert_eq!(call(&operator), Ok(vec![]));
}

/// A few types with nested mandatory members make thousands of nodes for each instance: the
/// clients cannot fill the memory with them.
#[test]
fn clients_add_a_limited_number_of_nodes() {
    let (mut s, ns) = space();
    let limit = s.node_count() + 5;
    s.set_client_node_limit(limit);
    let parent = ObjectId::ObjectsFolder.node_id();
    let results: Vec<StatusCode> = (0..10)
        .map(|i| {
            let item = AddNodesItem {
                parent_node_id: ExpandedNodeId::new(parent.clone()),
                reference_type_id: ReferenceTypeId::Organizes.into(),
                browse_name: QualifiedName::new(ns, format!("Node{i}")),
                node_class: NodeClass::Object,
                type_definition: ExpandedNodeId::new(ObjectTypeId::FolderType.node_id()),
                ..Default::default()
            };
            s.add_nodes(&[item], &configure_admin())[0].status_code
        })
        .collect();
    let added = results.iter().filter(|r| r.is_good()).count();
    assert_eq!(added, 5);
    assert_eq!(results[9], StatusCode::BAD_RESOURCE_UNAVAILABLE);
    // the application is not limited
    object(&mut s, ns, "Object");
}
