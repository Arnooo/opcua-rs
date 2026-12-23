//! Access contexts built by the server: resolved roles, channel protection
//! (AccessRestrictions), permission-aware TranslateBrowsePaths, protection of the RoleSet.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use opcua_rs_address_space::*;
use opcua_rs_types::*;

const NONE: ChannelProtection = ChannelProtection {
    signed: false,
    encrypted: false,
};
const SIGN: ChannelProtection = ChannelProtection {
    signed: true,
    encrypted: false,
};
const ENCRYPT: ChannelProtection = ChannelProtection {
    signed: true,
    encrypted: true,
};

fn space() -> (AddressSpace, u16, NodeId) {
    let mut s = AddressSpace::new_standard().unwrap();
    let ns = s.register_namespace("urn:test");
    let id = s
        .namespace(ns)
        .add_variable(VariableOptions {
            browse_name: "V".into(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            data_type: DataTypeId::Double.into(),
            access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
            value: VariableValue::Static(DataValue::new(1.0)),
            ..Default::default()
        })
        .unwrap();
    (s, ns, id)
}

fn read(s: &AddressSpace, id: &NodeId, a: AttributeId, ctx: &AccessContext) -> StatusCode {
    s.read(
        id,
        a,
        None,
        &QualifiedName::default(),
        TimestampsToReturn::Both,
        0.0,
        ctx,
    )
    .status()
}

fn path(ns: u16) -> BrowsePath {
    BrowsePath {
        starting_node: ObjectId::ObjectsFolder.into(),
        relative_path: RelativePath {
            elements: Some(vec![RelativePathElement {
                reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
                is_inverse: false,
                include_subtypes: true,
                target_name: QualifiedName::new(ns, "V"),
            }]),
        },
    }
}

#[test]
fn access_restrictions_are_enforced_per_channel() {
    let (mut s, ns, id) = space();
    s.set_access_restrictions(&id, Some(AccessRestrictionType::ENCRYPTION_REQUIRED))
        .unwrap();
    let ctx = |c| AccessContext::admin().with_channel(c);
    let insufficient = StatusCode::BAD_SECURITY_MODE_INSUFFICIENT;
    for c in [NONE, SIGN] {
        assert_eq!(read(&s, &id, AttributeId::Value, &ctx(c)), insufficient);
        assert_eq!(
            s.write(&id, AttributeId::Value, None, &DataValue::new(2.0), &ctx(c)),
            insufficient
        );
        // the Browse permission is not restricted without ApplyRestrictionsToBrowse
        assert!(read(&s, &id, AttributeId::DisplayName, &ctx(c)).is_good());
        assert!(
            s.translate_browse_path_for(&path(ns), &ctx(c))
                .status_code
                .is_good()
        );
    }
    assert!(read(&s, &id, AttributeId::Value, &ctx(ENCRYPT)).is_good());
    assert!(
        s.write(&id, AttributeId::Value, None, &DataValue::new(2.0), &ctx(ENCRYPT))
            .is_good()
    );
    // the server application itself has no channel
    assert!(read(&s, &id, AttributeId::Value, &AccessContext::admin()).is_good());

    s.set_access_restrictions(
        &id,
        Some(AccessRestrictionType::SIGNING_REQUIRED | AccessRestrictionType::APPLY_RESTRICTIONS_TO_BROWSE),
    )
    .unwrap();
    assert_eq!(read(&s, &id, AttributeId::DisplayName, &ctx(NONE)), insufficient);
    let desc = BrowseDescription {
        node_id: ObjectId::ObjectsFolder.into(),
        reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
        include_subtypes: true,
        result_mask: 63,
        ..Default::default()
    };
    let sees = |c| {
        s.browse(&desc, &ctx(c))
            .unwrap()
            .iter()
            .any(|r| r.node_id.node_id == id)
    };
    assert!(!sees(NONE));
    assert!(sees(SIGN));
    assert_eq!(
        s.translate_browse_path_for(&path(ns), &ctx(NONE)).status_code,
        StatusCode::BAD_NO_MATCH
    );
    assert!(
        s.translate_browse_path_for(&path(ns), &ctx(SIGN))
            .status_code
            .is_good()
    );
}

#[test]
fn translate_hides_nodes_without_browse_permission() {
    let (mut s, ns, id) = space();
    s.set_role_permissions(
        &id,
        Some(vec![RolePermissionType {
            role_id: WellKnownRole::Operator.node_id(),
            permissions: PermissionType::BROWSE | PermissionType::READ,
        }]),
    )
    .unwrap();
    let anonymous = AccessContext::anonymous();
    assert_eq!(
        s.translate_browse_path_for(&path(ns), &anonymous).status_code,
        StatusCode::BAD_NO_MATCH
    );
    let operator = AccessContext::anonymous().with_roles(vec![WellKnownRole::Operator.node_id()]);
    assert!(
        s.translate_browse_path_for(&path(ns), &operator)
            .status_code
            .is_good()
    );
    assert!(read(&s, &id, AttributeId::Value, &operator).is_good());
    assert_eq!(
        read(&s, &id, AttributeId::Value, &anonymous),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    // hidden starting node
    let mut p = path(ns);
    p.starting_node = id;
    assert_eq!(
        s.translate_browse_path_for(&p, &anonymous).status_code,
        StatusCode::BAD_NODE_ID_UNKNOWN
    );
}

#[test]
fn explicit_roles_replace_the_derived_ones() {
    let (mut s, _, _) = space();
    s.add_role_identity(
        &WellKnownRole::ConfigureAdmin.node_id(),
        IdentityCriteria::UserName("bob".into()).to_rule(),
    )
    .unwrap();
    let mut bob = AccessContext {
        user_name: Some("bob".into()),
        ..Default::default()
    };
    assert!(s.is_admin_context(&bob));
    bob = bob.with_roles(vec![WellKnownRole::AuthenticatedUser.node_id()]);
    assert!(!s.is_admin_context(&bob));
    // administrators always hold the administration roles
    let admin = AccessContext::admin().with_roles(Vec::new());
    assert!(s.is_security_admin(&admin));
    assert_eq!(s.roles_for_context(&admin).len(), 2);
}

#[test]
fn explicit_security_of_standard_nodes_is_enforced() {
    let mut s = AddressSpace::new_standard().unwrap();
    let id: NodeId = VariableId::Server_ServiceLevel.into();
    let anonymous = AccessContext::anonymous().with_channel(NONE);
    assert_ne!(
        read(&s, &id, AttributeId::Value, &anonymous),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    s.set_role_permissions(&id, Some(Vec::new())).unwrap();
    assert_eq!(
        read(&s, &id, AttributeId::Value, &anonymous),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
}

#[test]
fn role_claims_need_an_authenticated_application_and_the_whole_endpoint() {
    let mut s = AddressSpace::new_standard().unwrap();
    let role = WellKnownRole::Operator.node_id();
    s.add_role_identity(&role, IdentityCriteria::Anonymous.to_rule())
        .unwrap();
    s.add_role_application(&role, "urn:blocked").unwrap();
    s.set_role_exclude_flags(&role, true, false).unwrap();
    let granted = |s: &AddressSpace, c: &RoleClaims| s.roles_for_session(c).contains(&role);
    // a client without certificate cannot prove that it is not the excluded one
    assert!(!granted(&s, &RoleClaims::anonymous()));
    let app = |uri: &str| RoleClaims {
        application_uri: Some(uri.into()),
        ..RoleClaims::anonymous()
    };
    assert!(!granted(&s, &app("urn:blocked")));
    assert!(granted(&s, &app("urn:other")));

    s.remove_role_application(&role, "urn:blocked").unwrap();
    let revision = s.role_revision();
    s.add_role_endpoint(
        &role,
        &EndpointType {
            security_mode: MessageSecurityMode::SignAndEncrypt,
            ..Default::default()
        },
    )
    .unwrap();
    assert_ne!(s.role_revision(), revision);
    let on = |mode| RoleClaims {
        endpoint_url: Some("opc.tcp://h:4840".into()),
        security_mode: Some(mode),
        ..RoleClaims::anonymous()
    };
    assert!(granted(&s, &on(MessageSecurityMode::SignAndEncrypt)));
    assert!(!granted(&s, &on(MessageSecurityMode::None)));
}

/// A ConfigureAdmin (node management) must not be able to change the role configuration.
#[test]
fn configure_admin_cannot_touch_the_role_set() {
    let (mut s, ns, id) = space();
    let role = s.add_role("Custom", "urn:test").unwrap();
    let ctx = AccessContext::anonymous().with_roles(vec![WellKnownRole::ConfigureAdmin.node_id()]);
    let denied = StatusCode::BAD_USER_ACCESS_DENIED;
    let identities = s
        .find_child(&role, &QualifiedName::new(0, "Identities"))
        .unwrap()
        .clone();
    for node_id in [role.clone(), identities] {
        let r = s.delete_nodes(
            &[DeleteNodesItem {
                node_id,
                delete_target_references: true,
            }],
            &ctx,
        );
        assert_eq!(r, vec![denied]);
    }
    let security_admin = WellKnownRole::SecurityAdmin.node_id();
    let r = s.add_references(
        &[
            AddReferencesItem {
                source_node_id: security_admin.clone(),
                reference_type_id: ReferenceTypeId::HasProperty.into(),
                is_forward: true,
                target_node_id: id.clone().into(),
                ..Default::default()
            },
            AddReferencesItem {
                source_node_id: id,
                reference_type_id: ReferenceTypeId::HasProperty.into(),
                is_forward: false,
                target_node_id: security_admin.into(),
                ..Default::default()
            },
        ],
        &ctx,
    );
    assert_eq!(r, vec![denied; 2]);
    let r = s.add_nodes(
        &[AddNodesItem {
            parent_node_id: ObjectId::Server_ServerCapabilities_RoleSet.node_id().into(),
            reference_type_id: ReferenceTypeId::HasComponent.into(),
            browse_name: QualifiedName::new(ns, "Evil"),
            node_class: NodeClass::Object,
            type_definition: ObjectTypeId::RoleType.node_id().into(),
            ..Default::default()
        }],
        &ctx,
    );
    assert_eq!(r[0].status_code, denied);
}
