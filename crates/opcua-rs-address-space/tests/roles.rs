//! Roles, identity mapping and role permissions (Part 3 §5.2.9, Part 18).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use opcua_rs_address_space::*;
use opcua_rs_types::*;
use parking_lot::RwLock;

fn user(name: &str) -> AccessContext {
    AccessContext {
        user_is_admin: false,
        user_name: Some(name.into()),
        ..Default::default()
    }
}

fn read(s: &AddressSpace, id: &NodeId, a: AttributeId, ctx: &AccessContext) -> DataValue {
    s.read(
        id,
        a,
        None,
        &QualifiedName::default(),
        TimestampsToReturn::Neither,
        0.0,
        ctx,
    )
}

fn rp(role: WellKnownRole, p: PermissionType) -> RolePermissionType {
    RolePermissionType {
        role_id: role.node_id(),
        permissions: p,
    }
}

fn variable(s: &mut AddressSpace, ns: u16, name: &str) -> NodeId {
    s.namespace(ns)
        .add_variable(VariableOptions {
            browse_name: name.into(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            data_type: DataTypeId::Int32.into(),
            access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
            value: VariableValue::Static(DataValue::new(1i32)),
            ..Default::default()
        })
        .unwrap()
}

#[test]
fn well_known_roles_and_default_mappings() {
    let s = AddressSpace::new_standard().unwrap();
    let roles = s.role_ids();
    for r in WellKnownRole::ALL {
        assert!(roles.contains(&r.node_id()), "{r:?}");
        assert!(s.is_role(&r.node_id()));
        assert_eq!(s.role_info(&r.node_id()).unwrap().name.name.as_str(), r.name());
    }
    assert_eq!(
        s.roles_for_context(&AccessContext::anonymous()),
        vec![WellKnownRole::Anonymous.node_id()]
    );
    assert_eq!(
        s.roles_for_context(&user("joe")),
        vec![WellKnownRole::AuthenticatedUser.node_id()]
    );
    let admin = s.roles_for_context(&AccessContext::admin());
    for r in [
        WellKnownRole::AuthenticatedUser,
        WellKnownRole::SecurityAdmin,
        WellKnownRole::ConfigureAdmin,
    ] {
        assert!(admin.contains(&r.node_id()), "{r:?}");
    }
    assert!(s.is_security_admin(&AccessContext::admin()));
    assert!(!s.is_admin_context(&user("joe")));
    // the default mapping is visible in the Identities property
    assert_eq!(
        s.role_identities(&WellKnownRole::Anonymous.node_id()),
        vec![IdentityCriteria::Anonymous.to_rule()]
    );
    // an empty address space falls back to the claims
    let e = AddressSpace::new_empty();
    assert_eq!(
        e.roles_for_context(&user("x")),
        vec![WellKnownRole::AuthenticatedUser.node_id()]
    );
}

#[test]
fn identity_mapping_rules() {
    let mut s = AddressSpace::new_standard().unwrap();
    let operator = WellKnownRole::Operator.node_id();
    s.add_role_identity(&operator, IdentityCriteria::UserName("bob".into()).to_rule())
        .unwrap();
    s.add_role_identity(&operator, IdentityCriteria::UserName("bob".into()).to_rule())
        .unwrap(); // idempotent
    assert_eq!(s.role_identities(&operator).len(), 1);
    s.add_role_identity(
        &WellKnownRole::Engineer.node_id(),
        IdentityCriteria::Thumbprint("ABCDEF".into()).to_rule(),
    )
    .unwrap();
    s.add_role_identity(
        &WellKnownRole::Observer.node_id(),
        IdentityCriteria::GroupId("ops".into()).to_rule(),
    )
    .unwrap();
    assert!(s.roles_for_context(&user("bob")).contains(&operator));
    assert!(!s.roles_for_context(&user("alice")).contains(&operator));
    assert_eq!(
        s.roles_for_identity(&IdentityCriteria::Thumbprint("abcdef".into())),
        vec![WellKnownRole::Engineer.node_id()]
    );
    let claims = RoleClaims {
        identities: vec![
            IdentityCriteria::AuthenticatedUser,
            IdentityCriteria::GroupId("ops".into()),
            IdentityCriteria::UserName("bob".into()),
        ],
        ..Default::default()
    };
    let roles = s.roles_for_session(&claims);
    for r in [
        WellKnownRole::AuthenticatedUser,
        WellKnownRole::Observer,
        WellKnownRole::Operator,
    ] {
        assert!(roles.contains(&r.node_id()), "{r:?}");
    }
    // application restriction (allow list, then deny list)
    assert!(s.add_role_application(&operator, "urn:good-app").unwrap());
    assert!(!s.add_role_application(&operator, "urn:good-app").unwrap());
    assert!(!s.roles_for_session(&claims).contains(&operator));
    let with_app = RoleClaims {
        application_uri: Some("urn:good-app".into()),
        ..claims.clone()
    };
    assert!(s.roles_for_session(&with_app).contains(&operator));
    s.set_role_exclude_flags(&operator, true, false).unwrap();
    assert!(!s.roles_for_session(&with_app).contains(&operator));
    // an unauthenticated application may be the excluded one: not granted either
    assert!(!s.roles_for_session(&claims).contains(&operator));
    let other_app = RoleClaims {
        application_uri: Some("urn:other-app".into()),
        ..claims.clone()
    };
    assert!(s.roles_for_session(&other_app).contains(&operator));
    assert!(s.remove_role_application(&operator, "urn:good-app").unwrap());
    s.set_role_exclude_flags(&operator, false, false).unwrap();
    // endpoint restriction
    let ep = EndpointType {
        endpoint_url: "opc.tcp://host:4840".into(),
        ..Default::default()
    };
    assert!(s.add_role_endpoint(&operator, &ep).unwrap());
    assert!(!s.roles_for_session(&claims).contains(&operator));
    let via = RoleClaims {
        endpoint_url: Some("opc.tcp://host:4840".into()),
        ..claims.clone()
    };
    assert!(s.roles_for_session(&via).contains(&operator));
    assert!(s.remove_role_endpoint(&operator, &ep).unwrap());
    assert!(!s.remove_role_endpoint(&operator, &ep).unwrap());
    // removing the rule
    assert!(
        s.remove_role_identity(&operator, &IdentityCriteria::UserName("bob".into()).to_rule())
            .unwrap()
    );
    assert!(!s.roles_for_context(&user("bob")).contains(&operator));
    // not a role
    assert!(
        s.add_role_identity(&ObjectId::Server.into(), IdentityCriteria::Anonymous.to_rule())
            .is_err()
    );
}

#[test]
fn add_and_remove_roles() {
    let mut s = AddressSpace::new_standard().unwrap();
    let ns = s.register_namespace("urn:roles");
    let r = s.add_role("Maintenance", "urn:roles").unwrap();
    assert_eq!(r.namespace, ns);
    assert!(s.role_ids().contains(&r));
    assert!(s.find_child(&r, &QualifiedName::new(0, "Identities")).is_some());
    s.add_role_identity(&r, IdentityCriteria::UserName("tech".into()).to_rule())
        .unwrap();
    assert!(s.roles_for_context(&user("tech")).contains(&r));
    assert!(matches!(
        s.add_role("Maintenance", "urn:roles"),
        Err(AddressSpaceError::InvalidArgument(_))
    ));
    assert!(s.add_role("", "urn:roles").is_err());
    assert!(s.remove_role(&WellKnownRole::Observer.node_id()).is_err());
    s.remove_role(&r).unwrap();
    assert!(!s.contains(&r));
    assert!(!s.roles_for_context(&user("tech")).contains(&r));
}

#[test]
fn role_set_methods() {
    let space = Arc::new(RwLock::new(AddressSpace::new_standard().unwrap()));
    AddressSpace::bind_role_methods(&space).unwrap();
    let role_set: NodeId = ObjectId::Server_ServerCapabilities_RoleSet.into();
    let add_role: NodeId = MethodId::Server_ServerCapabilities_RoleSet_AddRole.into();
    let remove_role: NodeId = MethodId::Server_ServerCapabilities_RoleSet_RemoveRole.into();
    let call = |object: &NodeId, method: &NodeId, ctx: &AccessContext, args: Vec<Variant>| {
        let (h, _, _) = space.read().method_handler_for(object, method, ctx).unwrap();
        h(&MethodContext::new(object.clone(), method.clone(), ctx), args)
    };
    let admin = AccessContext::admin();
    let args = vec![Variant::from("Auditor"), Variant::from("urn:app")];
    assert_eq!(
        call(&role_set, &add_role, &user("joe"), args.clone()),
        Err(StatusCode::BAD_USER_ACCESS_DENIED)
    );
    let out = call(&role_set, &add_role, &admin, args.clone()).unwrap();
    let Variant::NodeId(role) = &out[0] else { panic!() };
    let role = (**role).clone();
    assert_eq!(
        call(&role_set, &add_role, &admin, args),
        Err(StatusCode::BAD_BROWSE_NAME_DUPLICATED)
    );
    assert_eq!(
        call(&role_set, &add_role, &admin, vec![Variant::Int32(1)]),
        Err(StatusCode::BAD_TYPE_MISMATCH)
    );

    // Role methods, on an added role and on a well-known role (methods of RoleType)
    let add_identity: NodeId = MethodId::RoleType_AddIdentity.into();
    let remove_identity: NodeId = MethodId::RoleType_RemoveIdentity.into();
    let rule = Variant::from(ExtensionObject::from_value(
        IdentityCriteria::UserName("eve".into()).to_rule(),
    ));
    for r in [role.clone(), WellKnownRole::Supervisor.node_id()] {
        assert_eq!(
            call(&r, &add_identity, &user("eve"), vec![rule.clone()]),
            Err(StatusCode::BAD_USER_ACCESS_DENIED)
        );
        call(&r, &add_identity, &admin, vec![rule.clone()]).unwrap();
        assert!(space.read().roles_for_context(&user("eve")).contains(&r));
        call(&r, &remove_identity, &admin, vec![rule.clone()]).unwrap();
        assert_eq!(
            call(&r, &remove_identity, &admin, vec![rule.clone()]),
            Err(StatusCode::BAD_NOT_FOUND)
        );
    }
    let add_app: NodeId = MethodId::RoleType_AddApplication.into();
    let remove_app: NodeId = MethodId::RoleType_RemoveApplication.into();
    call(&role, &add_app, &admin, vec![Variant::from("urn:x")]).unwrap();
    assert_eq!(
        space.read().role_info(&role).unwrap().applications,
        vec!["urn:x".to_owned()]
    );
    call(&role, &remove_app, &admin, vec![Variant::from("urn:x")]).unwrap();
    let add_ep: NodeId = MethodId::RoleType_AddEndpoint.into();
    let ep = Variant::from(ExtensionObject::from_value(EndpointType {
        endpoint_url: "opc.tcp://a".into(),
        ..Default::default()
    }));
    call(&role, &add_ep, &admin, vec![ep]).unwrap();
    assert_eq!(space.read().role_info(&role).unwrap().endpoints.len(), 1);

    // RemoveRole
    assert_eq!(
        call(
            &role_set,
            &remove_role,
            &admin,
            vec![Variant::from(WellKnownRole::Observer.node_id())]
        ),
        Err(StatusCode::BAD_USER_ACCESS_DENIED)
    );
    call(&role_set, &remove_role, &admin, vec![Variant::from(role.clone())]).unwrap();
    assert!(!space.read().contains(&role));
    assert_eq!(
        call(&role_set, &remove_role, &admin, vec![Variant::from(role)]),
        Err(StatusCode::BAD_NODE_ID_UNKNOWN)
    );
}

#[test]
fn role_permissions_restrict_services() {
    let mut s = AddressSpace::new_standard().unwrap();
    let ns = s.register_namespace("urn:perm");
    let v = variable(&mut s, ns, "Setpoint");
    let free = variable(&mut s, ns, "Free");
    s.add_role_identity(
        &WellKnownRole::Operator.node_id(),
        IdentityCriteria::UserName("bob".into()).to_rule(),
    )
    .unwrap();
    s.set_role_permissions(
        &v,
        Some(vec![
            rp(
                WellKnownRole::Anonymous,
                PermissionType::BROWSE | PermissionType::READ,
            ),
            rp(
                WellKnownRole::Operator,
                PermissionType::BROWSE
                    | PermissionType::READ
                    | PermissionType::WRITE
                    | PermissionType::READ_ROLE_PERMISSIONS,
            ),
        ]),
    )
    .unwrap();
    let anon = AccessContext::anonymous();
    let bob = user("bob");
    let alice = user("alice");
    let one = DataValue::new(2i32);
    // anonymous: read only
    assert!(read(&s, &v, AttributeId::Value, &anon).status().is_good());
    assert_eq!(
        s.write(&v, AttributeId::Value, None, &one, &anon),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    assert_eq!(
        read(&s, &v, AttributeId::UserAccessLevel, &anon).value,
        Some(Variant::Byte(1))
    );
    assert_eq!(
        read(&s, &v, AttributeId::AccessLevel, &anon).value,
        Some(Variant::Byte(3))
    );
    // operator: read / write
    assert_eq!(
        s.write(&v, AttributeId::Value, None, &one, &bob),
        StatusCode::GOOD
    );
    assert_eq!(
        read(&s, &v, AttributeId::UserAccessLevel, &bob).value,
        Some(Variant::Byte(3))
    );
    // a user without matching role: nothing, the node is hidden from browse
    assert_eq!(
        read(&s, &v, AttributeId::Value, &alice).status(),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    assert_eq!(
        read(&s, &v, AttributeId::DisplayName, &alice).status(),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    let browse = |ctx: &AccessContext| -> Vec<NodeId> {
        s.browse(
            &BrowseDescription {
                node_id: ObjectId::ObjectsFolder.into(),
                browse_direction: BrowseDirection::Forward,
                result_mask: 0x3F,
                ..Default::default()
            },
            ctx,
        )
        .unwrap()
        .into_iter()
        .map(|r| r.node_id.node_id)
        .collect()
    };
    assert!(!browse(&alice).contains(&v));
    assert!(browse(&alice).contains(&free));
    assert!(browse(&anon).contains(&v));
    assert_eq!(
        s.browse(
            &BrowseDescription {
                node_id: v.clone(),
                ..Default::default()
            },
            &alice
        )
        .unwrap_err(),
        StatusCode::BAD_NODE_ID_UNKNOWN
    );
    // nodes without RolePermissions keep the 0.1 behaviour
    assert_eq!(
        s.write(&free, AttributeId::Value, None, &one, &alice),
        StatusCode::GOOD
    );
    assert_eq!(
        s.permissions_for(&free, &alice),
        PermissionType(ALL_PERMISSIONS.0 & !ADMIN_ONLY_PERMISSIONS.0)
    );
    assert_eq!(s.permissions_for(&free, &AccessContext::admin()), ALL_PERMISSIONS);
    assert_eq!(
        s.permissions_for(&NodeId::numeric(ns, 9999), &alice),
        PermissionType::NONE
    );
    assert!(
        s.check_permission(&free, &anon, PermissionType::READ_HISTORY)
            .is_ok()
    );
    assert_eq!(
        s.check_permission(&v, &anon, PermissionType::RECEIVE_EVENTS),
        Err(StatusCode::BAD_USER_ACCESS_DENIED)
    );
    // RolePermissions / UserRolePermissions attributes
    assert_eq!(
        read(&s, &v, AttributeId::RolePermissions, &anon).status(),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    let all = read(&s, &v, AttributeId::RolePermissions, &bob);
    let Some(Variant::Array(a)) = all.value else {
        panic!("{all:?}")
    };
    assert_eq!(a.values.len(), 2);
    let mine = read(&s, &v, AttributeId::UserRolePermissions, &anon);
    let Some(Variant::Array(a)) = mine.value else {
        panic!("{mine:?}")
    };
    assert_eq!(a.values.len(), 1);
    assert_eq!(
        read(&s, &free, AttributeId::RolePermissions, &bob).status(),
        StatusCode::BAD_ATTRIBUTE_ID_INVALID
    );
    assert_eq!(
        s.permissions_for_roles(&v, &[WellKnownRole::Operator.node_id()])
            .0
            & PermissionType::WRITE.0,
        PermissionType::WRITE.0
    );
}

#[test]
fn writing_role_permissions_and_access_restrictions() {
    let mut s = AddressSpace::new_standard().unwrap();
    let ns = s.register_namespace("urn:perm");
    let v = variable(&mut s, ns, "X");
    let list = Variant::Array(Box::new(VariantArray::new(
        vec![ExtensionObject::from_value(rp(
            WellKnownRole::Observer,
            PermissionType::BROWSE,
        ))]
        .into(),
    )));
    let dv = DataValue::new(list);
    assert_eq!(
        s.write(
            &v,
            AttributeId::RolePermissions,
            None,
            &dv,
            &AccessContext::anonymous()
        ),
        StatusCode::BAD_NOT_WRITABLE
    );
    assert_eq!(
        s.write(
            &v,
            AttributeId::RolePermissions,
            None,
            &DataValue::new(1i32),
            &AccessContext::admin()
        ),
        StatusCode::BAD_TYPE_MISMATCH
    );
    assert_eq!(
        s.write(
            &v,
            AttributeId::RolePermissions,
            None,
            &dv,
            &AccessContext::admin()
        ),
        StatusCode::GOOD
    );
    assert_eq!(s.role_permissions(&v).unwrap().len(), 1);
    // the list grants nothing to the SecurityAdmin role: it can no longer write it through
    // the service (the server-side API still can)
    assert_eq!(
        s.write(
            &v,
            AttributeId::RolePermissions,
            None,
            &DataValue::new(Variant::Empty),
            &AccessContext::admin()
        ),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    s.set_role_permissions(&v, None).unwrap();
    assert!(s.role_permissions(&v).is_none());
    // AccessRestrictions
    assert_eq!(
        s.write(
            &v,
            AttributeId::AccessRestrictions,
            None,
            &DataValue::new(Variant::UInt16(3)),
            &AccessContext::admin()
        ),
        StatusCode::GOOD
    );
    assert_eq!(
        read(
            &s,
            &v,
            AttributeId::AccessRestrictions,
            &AccessContext::anonymous()
        )
        .value,
        Some(Variant::UInt16(3))
    );
    assert_eq!(
        s.check_access_restrictions(&v, true, false, true),
        Err(StatusCode::BAD_SECURITY_MODE_INSUFFICIENT)
    );
    assert!(s.check_access_restrictions(&v, true, true, true).is_ok());
    s.set_access_restrictions(&v, Some(AccessRestrictionType::SESSION_REQUIRED))
        .unwrap();
    assert!(s.check_access_restrictions(&v, false, false, false).is_err());
    assert!(
        s.check_access_restrictions(&ObjectId::ObjectsFolder.into(), false, false, false)
            .is_ok()
    );
}

#[test]
fn default_role_permissions_of_a_namespace() {
    let mut s = AddressSpace::new_standard().unwrap();
    let ns = s.register_namespace("urn:defaults");
    let v = variable(&mut s, ns, "X");
    assert!(s.set_default_role_permissions(99, None).is_err());
    s.set_default_role_permissions(
        ns,
        Some(vec![rp(
            WellKnownRole::AuthenticatedUser,
            PermissionType::BROWSE | PermissionType::READ,
        )]),
    )
    .unwrap();
    assert_eq!(
        read(&s, &v, AttributeId::Value, &AccessContext::anonymous()).status(),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    assert!(read(&s, &v, AttributeId::Value, &user("u")).status().is_good());
    assert_eq!(
        s.write(&v, AttributeId::Value, None, &DataValue::new(5i32), &user("u")),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    // the node's own RolePermissions win
    s.set_role_permissions(
        &v,
        Some(vec![rp(
            WellKnownRole::Anonymous,
            PermissionType::BROWSE | PermissionType::READ,
        )]),
    )
    .unwrap();
    assert!(
        read(&s, &v, AttributeId::Value, &AccessContext::anonymous())
            .status()
            .is_good()
    );
    assert_eq!(
        read(&s, &v, AttributeId::Value, &user("u")).status(),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    // snapshot round trip keeps the security attributes
    let copy = AddressSpace::from_snapshot(&s.to_snapshot().unwrap()).unwrap();
    assert_eq!(copy.role_permissions(&v), s.role_permissions(&v));
    assert_eq!(copy.default_role_permissions(ns), s.default_role_permissions(ns));
}

#[test]
fn standard_role_permissions_are_opt_in() {
    let mut s = AddressSpace::new_standard().unwrap();
    // the Server object's ServerStatus grants Read to Anonymous, not to AuthenticatedUser
    let status: NodeId = VariableId::Server_ServerStatus.into();
    assert!(s.role_permissions(&status).is_some());
    let u = user("u");
    assert!(read(&s, &status, AttributeId::Value, &u).status().is_good());
    s.set_enforce_standard_role_permissions(true);
    assert!(s.enforces_standard_role_permissions());
    let entries = s.role_permissions(&status).unwrap().to_vec();
    let auth_listed = entries
        .iter()
        .any(|e| e.role_id == WellKnownRole::AuthenticatedUser.node_id());
    let anon = read(&s, &status, AttributeId::Value, &AccessContext::anonymous());
    let expected_anon = entries.iter().any(|e| {
        e.role_id == WellKnownRole::Anonymous.node_id() && e.permissions.contains(PermissionType::READ)
    });
    assert_eq!(anon.status().is_good(), expected_anon);
    if !auth_listed {
        assert_eq!(
            read(&s, &status, AttributeId::Value, &u).status(),
            StatusCode::BAD_USER_ACCESS_DENIED
        );
    }
}

#[test]
fn call_permission() {
    let mut s = AddressSpace::new_standard().unwrap();
    let ns = s.register_namespace("urn:call");
    let obj = s
        .namespace(ns)
        .add_object(ObjectOptions {
            browse_name: "Obj".into(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            ..Default::default()
        })
        .unwrap();
    let m = s
        .namespace(ns)
        .add_method(MethodOptions {
            browse_name: "Go".into(),
            component_of: obj.clone(),
            handler: Arc::new(|_, _| Ok(vec![])),
            ..Default::default()
        })
        .unwrap();
    assert!(
        s.method_handler_for(&obj, &m, &AccessContext::anonymous())
            .is_ok()
    );
    s.set_role_permissions(
        &m,
        Some(vec![rp(
            WellKnownRole::Operator,
            PermissionType::CALL | PermissionType::BROWSE,
        )]),
    )
    .unwrap();
    assert_eq!(
        s.method_handler_for(&obj, &m, &AccessContext::anonymous()).err(),
        Some(StatusCode::BAD_USER_ACCESS_DENIED)
    );
    assert_eq!(
        read(&s, &m, AttributeId::UserExecutable, &user("x")).status(),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    s.add_role_identity(
        &WellKnownRole::Operator.node_id(),
        IdentityCriteria::UserName("op".into()).to_rule(),
    )
    .unwrap();
    assert!(s.method_handler_for(&obj, &m, &user("op")).is_ok());
    assert_eq!(
        read(&s, &m, AttributeId::UserExecutable, &user("op")).value,
        Some(Variant::Boolean(true))
    );
}
