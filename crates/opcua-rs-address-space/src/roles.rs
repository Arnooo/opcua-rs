//! Role model (Part 18): well-known roles, identity mapping rules, the RoleSet methods
//! (AddRole / RemoveRole) and the Role methods (AddIdentity / RemoveIdentity /
//! AddApplication / RemoveApplication / AddEndpoint / RemoveEndpoint). Port of
//! node-opcua `node-opcua-role-set-*` / `RoleSet` / `UserManager.getUserRoles`.
//!
//! The roles of a session are resolved from the `Identities`, `Applications(Exclude)` and
//! `Endpoints(Exclude)` properties of the Role objects of the RoleSet
//! (`Server.ServerCapabilities.RoleSet`): [`AddressSpace::roles_for_session`] is what the
//! server calls at ActivateSession; [`AddressSpace::roles_for_context`] derives the roles of
//! an [`AccessContext`] (anonymous ⇒ `Anonymous` criteria, user name ⇒ `AuthenticatedUser`
//! and `UserName` criteria, administrator ⇒ also `SecurityAdmin` and `ConfigureAdmin`).

use std::borrow::Cow;
use std::sync::{Arc, Weak};

use opcua_rs_types::{
    DataTypeId, DataValue, EndpointType, ExtensionObject, IdentityCriteriaType, IdentityMappingRuleType,
    MessageSecurityMode, MethodId, NodeClass, NodeId, ObjectId, ObjectTypeId, QualifiedName, StatusCode,
    UaString, Variant, VariantArray,
};
use parking_lot::RwLock;

use crate::address_space::AddressSpace;
use crate::error::AddressSpaceError;
use crate::ids;
use crate::instantiate::InstantiateOptions;
use crate::node::{AccessContext, MethodContext, MethodHandler, VariableValue};

/// Maximum number of identity rules, applications or endpoints of one role.
pub const MAX_ROLE_ENTRIES: usize = 1_000;
/// Maximum number of roles in the RoleSet.
pub const MAX_ROLES: usize = 1_000;

/// The well-known roles of Part 18 §4.4, present in namespace 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WellKnownRole {
    /// Anonymous sessions.
    Anonymous,
    /// Sessions with valid non-anonymous credentials.
    AuthenticatedUser,
    /// Browse, read live data, read history, subscribe to events.
    Observer,
    /// Observer + write live data, call methods.
    Operator,
    /// Operator + change the non-security configuration.
    Engineer,
    /// Operator + browse / read / write the non-security configuration.
    Supervisor,
    /// Change the non-security configuration of the server.
    ConfigureAdmin,
    /// Change the security configuration of the server.
    SecurityAdmin,
    /// Sessions of trusted client applications.
    TrustedApplication,
}

impl WellKnownRole {
    /// Every well-known role.
    pub const ALL: [WellKnownRole; 9] = [
        Self::Anonymous,
        Self::AuthenticatedUser,
        Self::Observer,
        Self::Operator,
        Self::Engineer,
        Self::Supervisor,
        Self::ConfigureAdmin,
        Self::SecurityAdmin,
        Self::TrustedApplication,
    ];

    /// The NodeId of the role object (`WellKnownRole_Anonymous`...).
    pub const fn node_id(self) -> NodeId {
        match self {
            Self::Anonymous => ObjectId::WellKnownRole_Anonymous.node_id(),
            Self::AuthenticatedUser => ObjectId::WellKnownRole_AuthenticatedUser.node_id(),
            Self::Observer => ObjectId::WellKnownRole_Observer.node_id(),
            Self::Operator => ObjectId::WellKnownRole_Operator.node_id(),
            Self::Engineer => ObjectId::WellKnownRole_Engineer.node_id(),
            Self::Supervisor => ObjectId::WellKnownRole_Supervisor.node_id(),
            Self::ConfigureAdmin => ObjectId::WellKnownRole_ConfigureAdmin.node_id(),
            Self::SecurityAdmin => ObjectId::WellKnownRole_SecurityAdmin.node_id(),
            Self::TrustedApplication => ObjectId::WellKnownRole_TrustedApplication.node_id(),
        }
    }

    /// The browse name of the role.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Anonymous => "Anonymous",
            Self::AuthenticatedUser => "AuthenticatedUser",
            Self::Observer => "Observer",
            Self::Operator => "Operator",
            Self::Engineer => "Engineer",
            Self::Supervisor => "Supervisor",
            Self::ConfigureAdmin => "ConfigureAdmin",
            Self::SecurityAdmin => "SecurityAdmin",
            Self::TrustedApplication => "TrustedApplication",
        }
    }

    /// The well-known role with this NodeId.
    pub fn from_node_id(id: &NodeId) -> Option<Self> {
        Self::ALL.into_iter().find(|r| &r.node_id() == id)
    }
}

impl From<WellKnownRole> for NodeId {
    fn from(r: WellKnownRole) -> Self {
        r.node_id()
    }
}

/// An identity claim of a session, matched against the identity mapping rules
/// (`IdentityMappingRuleType`) of the roles.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IdentityCriteria {
    /// A user name (case sensitive).
    UserName(String),
    /// The SHA-1 thumbprint of a user certificate, hexadecimal (case insensitive).
    Thumbprint(String),
    /// A role name given by an external authorization service.
    Role(String),
    /// A user group given by an external authorization service.
    GroupId(String),
    /// Anonymous session.
    Anonymous,
    /// Any non-anonymous session.
    AuthenticatedUser,
    /// The application URI of the client certificate.
    Application(String),
    /// The subject of the user certificate.
    X509Subject(String),
    /// The client certificate is trusted.
    TrustedApplication,
}

impl IdentityCriteria {
    /// The criteria type.
    pub fn criteria_type(&self) -> IdentityCriteriaType {
        match self {
            Self::UserName(_) => IdentityCriteriaType::UserName,
            Self::Thumbprint(_) => IdentityCriteriaType::Thumbprint,
            Self::Role(_) => IdentityCriteriaType::Role,
            Self::GroupId(_) => IdentityCriteriaType::GroupId,
            Self::Anonymous => IdentityCriteriaType::Anonymous,
            Self::AuthenticatedUser => IdentityCriteriaType::AuthenticatedUser,
            Self::Application(_) => IdentityCriteriaType::Application,
            Self::X509Subject(_) => IdentityCriteriaType::X509Subject,
            Self::TrustedApplication => IdentityCriteriaType::TrustedApplication,
        }
    }

    fn criteria(&self) -> &str {
        match self {
            Self::UserName(s)
            | Self::Thumbprint(s)
            | Self::Role(s)
            | Self::GroupId(s)
            | Self::Application(s)
            | Self::X509Subject(s) => s,
            Self::Anonymous | Self::AuthenticatedUser | Self::TrustedApplication => "",
        }
    }

    /// The identity mapping rule matching this claim.
    pub fn to_rule(&self) -> IdentityMappingRuleType {
        IdentityMappingRuleType {
            criteria_type: self.criteria_type(),
            criteria: UaString::from(self.criteria()),
        }
    }

    /// The claim described by a rule.
    pub fn from_rule(rule: &IdentityMappingRuleType) -> Self {
        let s = rule.criteria.as_str().to_owned();
        match rule.criteria_type {
            IdentityCriteriaType::UserName => Self::UserName(s),
            IdentityCriteriaType::Thumbprint => Self::Thumbprint(s),
            IdentityCriteriaType::Role => Self::Role(s),
            IdentityCriteriaType::GroupId => Self::GroupId(s),
            IdentityCriteriaType::Anonymous => Self::Anonymous,
            IdentityCriteriaType::AuthenticatedUser => Self::AuthenticatedUser,
            IdentityCriteriaType::Application => Self::Application(s),
            IdentityCriteriaType::X509Subject => Self::X509Subject(s),
            IdentityCriteriaType::TrustedApplication => Self::TrustedApplication,
        }
    }

    /// `true` if this claim satisfies `rule`.
    pub fn matches(&self, rule: &IdentityMappingRuleType) -> bool {
        if rule.criteria_type != self.criteria_type() {
            return false;
        }
        match self {
            Self::Anonymous | Self::AuthenticatedUser | Self::TrustedApplication => true,
            Self::Thumbprint(t) => t.eq_ignore_ascii_case(rule.criteria.as_str()),
            _ => self.criteria() == rule.criteria.as_str(),
        }
    }
}

/// What the server knows about a session when resolving its roles (ActivateSession).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleClaims {
    /// Identity claims (`Anonymous`, or `AuthenticatedUser` + `UserName` / `Thumbprint` /
    /// `X509Subject`..., plus `Application` / `TrustedApplication` for the client).
    pub identities: Vec<IdentityCriteria>,
    /// The **authenticated** client application URI (from the certificate of a secured
    /// channel), checked against the `Applications` of the roles. Without it, a role with an
    /// application list (allowed or excluded) is not granted.
    pub application_uri: Option<String>,
    /// The URL of the endpoint used by the session (checked against the `Endpoints`).
    pub endpoint_url: Option<String>,
    /// The security mode of the endpoint used by the session.
    pub security_mode: Option<MessageSecurityMode>,
    /// The security policy URI of the endpoint used by the session.
    pub security_policy_uri: Option<String>,
}

impl RoleClaims {
    /// Claims of an anonymous session.
    pub fn anonymous() -> Self {
        Self {
            identities: vec![IdentityCriteria::Anonymous],
            ..Default::default()
        }
    }

    /// Claims of a session authenticated with a user name.
    pub fn user(name: &str) -> Self {
        Self {
            identities: vec![
                IdentityCriteria::AuthenticatedUser,
                IdentityCriteria::UserName(name.to_owned()),
            ],
            ..Default::default()
        }
    }
}

impl RoleClaims {
    /// `true` if the session uses the endpoint `e`: the fields left empty in `e` (null URL or
    /// policy, mode Invalid) match everything, as Part 18 §4.4.2 says.
    fn uses_endpoint(&self, e: &EndpointType) -> bool {
        let same = |wanted: &str, actual: Option<&str>| wanted.is_empty() || actual == Some(wanted);
        same(e.endpoint_url.as_str(), self.endpoint_url.as_deref())
            && same(
                e.security_policy_uri.as_str(),
                self.security_policy_uri.as_deref(),
            )
            && (e.security_mode == MessageSecurityMode::Invalid
                || self.security_mode == Some(e.security_mode))
    }
}

/// Configuration of one role, read from its properties.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RoleInfo {
    /// The role object.
    pub node_id: NodeId,
    /// Its browse name.
    pub name: QualifiedName,
    /// Identity mapping rules (`Identities`).
    pub identities: Vec<IdentityMappingRuleType>,
    /// Application URIs (`Applications`).
    pub applications: Vec<String>,
    /// `ApplicationsExclude`: the list is a deny list.
    pub applications_exclude: bool,
    /// Endpoints (`Endpoints`).
    pub endpoints: Vec<EndpointType>,
    /// `EndpointsExclude`: the list is a deny list.
    pub endpoints_exclude: bool,
}

impl RoleInfo {
    fn grants(&self, claims: &RoleClaims) -> bool {
        if !self
            .identities
            .iter()
            .any(|rule| claims.identities.iter().any(|c| c.matches(rule)))
        {
            return false;
        }
        if !self.applications.is_empty() {
            // an unauthenticated application could claim any URI: not granted
            let Some(uri) = claims.application_uri.as_deref() else {
                return false;
            };
            if self.applications.iter().any(|x| x == uri) == self.applications_exclude {
                return false;
            }
        }
        if !self.endpoints.is_empty() {
            if self.endpoints.iter().any(|e| claims.uses_endpoint(e)) == self.endpoints_exclude {
                return false;
            }
        }
        true
    }
}

/// Administrators hold SecurityAdmin and ConfigureAdmin.
fn add_admin_roles(roles: &mut Vec<NodeId>) {
    for r in [WellKnownRole::SecurityAdmin, WellKnownRole::ConfigureAdmin] {
        if !roles.contains(&r.node_id()) {
            roles.push(r.node_id());
        }
    }
}

const ROLE_SET: NodeId = ObjectId::Server_ServerCapabilities_RoleSet.node_id();
const ROLE_TYPE: NodeId = ObjectTypeId::RoleType.node_id();

fn decode_list<T: opcua_rs_types::UaStructure>(v: Option<&Variant>) -> Vec<T> {
    let decode = |eo: &ExtensionObject| -> Option<T> {
        eo.inner_as::<T>().cloned().or_else(|| {
            eo.decode_inner::<T>(&opcua_rs_types::DecodingOptions::default())
                .ok()
        })
    };
    match v {
        Some(Variant::ExtensionObject(eo)) => decode(eo).into_iter().collect(),
        Some(Variant::Array(a)) => match &a.values {
            opcua_rs_types::ArrayValues::ExtensionObject(list) => list.iter().filter_map(decode).collect(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

fn structure_array<T: opcua_rs_types::UaStructure>(items: Vec<T>) -> Variant {
    let list: Vec<ExtensionObject> = items.into_iter().map(ExtensionObject::from_value).collect();
    Variant::Array(Box::new(VariantArray::new(list.into())))
}

fn input(args: &[Variant], i: usize) -> Result<&Variant, StatusCode> {
    args.get(i).ok_or(StatusCode::BAD_ARGUMENTS_MISSING)
}

fn input_structure<T: opcua_rs_types::UaStructure>(args: &[Variant], i: usize) -> Result<T, StatusCode> {
    match input(args, i)? {
        Variant::ExtensionObject(eo) => eo
            .inner_as::<T>()
            .cloned()
            .or_else(|| {
                eo.decode_inner::<T>(&opcua_rs_types::DecodingOptions::default())
                    .ok()
            })
            .ok_or(StatusCode::BAD_TYPE_MISMATCH),
        _ => Err(StatusCode::BAD_TYPE_MISMATCH),
    }
}

fn input_string(args: &[Variant], i: usize) -> Result<String, StatusCode> {
    match input(args, i)? {
        Variant::String(s) => Ok(s.as_str().to_owned()),
        _ => Err(StatusCode::BAD_TYPE_MISMATCH),
    }
}

impl AddressSpace {
    /// The Role objects of the RoleSet (well-known and added roles).
    pub fn role_ids(&self) -> Vec<NodeId> {
        let Some(set) = self.nodes.get(&ROLE_SET) else {
            return Vec::new();
        };
        set.references
            .iter()
            .filter(|r| r.is_forward && r.reference_type == ids::HAS_COMPONENT)
            .filter(|r| {
                self.nodes
                    .get(&r.target)
                    .and_then(|n| n.type_definition())
                    .is_some_and(|t| self.is_subtype_of(t, &ROLE_TYPE))
            })
            .map(|r| r.target.clone())
            .collect()
    }

    fn property_value(&self, node: &NodeId, name: &str) -> Option<Variant> {
        let id = self.find_child(node, &QualifiedName::new(0, name))?;
        self.current_value(id).and_then(|dv| dv.value)
    }

    /// The configuration of a role (`None` if `id` is not a role object).
    pub fn role_info(&self, id: &NodeId) -> Option<RoleInfo> {
        let node = self.nodes.get(id)?;
        if !node
            .type_definition()
            .is_some_and(|t| self.is_subtype_of(t, &ROLE_TYPE))
        {
            return None;
        }
        let strings = |v: Option<Variant>| -> Vec<String> {
            match v {
                Some(Variant::Array(a)) => match &a.values {
                    opcua_rs_types::ArrayValues::String(l) => {
                        l.iter().map(|s| s.as_str().to_owned()).collect()
                    }
                    _ => Vec::new(),
                },
                Some(Variant::String(s)) => vec![s.as_str().to_owned()],
                _ => Vec::new(),
            }
        };
        let flag = |v: Option<Variant>| matches!(v, Some(Variant::Boolean(true)));
        Some(RoleInfo {
            node_id: id.clone(),
            name: node.browse_name.clone(),
            identities: decode_list(self.property_value(id, "Identities").as_ref()),
            applications: strings(self.property_value(id, "Applications")),
            applications_exclude: flag(self.property_value(id, "ApplicationsExclude")),
            endpoints: decode_list(self.property_value(id, "Endpoints").as_ref()),
            endpoints_exclude: flag(self.property_value(id, "EndpointsExclude")),
        })
    }

    /// The roles granted to a session (node-opcua `userManager.getUserRoles`): every role of
    /// the RoleSet whose identity mapping rules match one of the claims and whose
    /// application / endpoint restrictions are satisfied. The server calls it at
    /// ActivateSession.
    ///
    /// Without a RoleSet (address spaces built with [`AddressSpace::new_empty`]) the
    /// `Anonymous` / `AuthenticatedUser` claims map to the corresponding well-known roles.
    pub fn roles_for_session(&self, claims: &RoleClaims) -> Vec<NodeId> {
        let roles = self.role_ids();
        if roles.is_empty() {
            let mut out = Vec::new();
            for c in &claims.identities {
                let r = match c {
                    IdentityCriteria::Anonymous => WellKnownRole::Anonymous,
                    IdentityCriteria::AuthenticatedUser => WellKnownRole::AuthenticatedUser,
                    _ => continue,
                };
                if !out.contains(&r.node_id()) {
                    out.push(r.node_id());
                }
            }
            return out;
        }
        roles
            .into_iter()
            .filter(|id| self.role_info(id).is_some_and(|info| info.grants(claims)))
            .collect()
    }

    /// The roles granted to a single identity claim.
    pub fn roles_for_identity(&self, criteria: &IdentityCriteria) -> Vec<NodeId> {
        self.roles_for_session(&RoleClaims {
            identities: vec![criteria.clone()],
            ..Default::default()
        })
    }

    /// The roles of an [`AccessContext`]: anonymous contexts get the roles of the
    /// `Anonymous` claim, contexts with a user name those of `AuthenticatedUser` and
    /// `UserName(name)`; administrators also get `SecurityAdmin` and `ConfigureAdmin`.
    ///
    /// When the context carries the roles resolved by the server
    /// ([`AccessContext::roles`]), these are returned.
    pub fn roles_for_context(&self, ctx: &AccessContext) -> Vec<NodeId> {
        self.roles_of(ctx).into_owned()
    }

    pub(crate) fn roles_of<'a>(&self, ctx: &'a AccessContext) -> Cow<'a, [NodeId]> {
        if let Some(roles) = &ctx.roles {
            let complete = !ctx.user_is_admin
                || [WellKnownRole::SecurityAdmin, WellKnownRole::ConfigureAdmin]
                    .iter()
                    .all(|r| roles.contains(&r.node_id()));
            if complete {
                return Cow::Borrowed(roles);
            }
            let mut roles = roles.to_vec();
            add_admin_roles(&mut roles);
            return Cow::Owned(roles);
        }
        let claims = match &ctx.user_name {
            Some(name) => RoleClaims::user(name),
            None if ctx.user_is_admin => RoleClaims {
                identities: vec![IdentityCriteria::AuthenticatedUser],
                ..Default::default()
            },
            None => RoleClaims::anonymous(),
        };
        let mut roles = self.roles_for_session(&claims);
        if ctx.user_is_admin {
            add_admin_roles(&mut roles);
        }
        Cow::Owned(roles)
    }

    /// Incremented each time the configuration of a role changes (identities, applications,
    /// endpoints, roles added or removed): the server then resolves the roles of the open
    /// sessions again.
    pub fn role_revision(&self) -> u64 {
        self.role_revision
    }

    pub(crate) fn note_role_deleted(&mut self, id: &NodeId) {
        if self.is_role_configuration(id) {
            self.role_revision = self.role_revision.wrapping_add(1);
        }
    }

    /// The RoleSet, a role, or a direct component / property of a role.
    pub(crate) fn is_role_configuration(&self, id: &NodeId) -> bool {
        *id == ROLE_SET
            || self.is_role(id)
            || self.nodes.get(id).is_some_and(|n| {
                n.references
                    .iter()
                    .any(|r| !r.is_forward && self.is_role(&r.target))
            })
    }

    /// Default identity mappings of a standard address space: `Anonymous` ⇐ Anonymous
    /// sessions, `AuthenticatedUser` ⇐ authenticated sessions.
    pub(crate) fn setup_role_set(&mut self) {
        for (role, claim) in [
            (WellKnownRole::Anonymous, IdentityCriteria::Anonymous),
            (
                WellKnownRole::AuthenticatedUser,
                IdentityCriteria::AuthenticatedUser,
            ),
        ] {
            if let Err(e) = self.add_role_identity(&role.node_id(), claim.to_rule()) {
                tracing::debug!(role = role.name(), error = %e, "default role identity not set");
            }
        }
    }

    fn role_property(
        &mut self,
        role: &NodeId,
        name: &str,
        data_type: NodeId,
        rank: i32,
    ) -> Result<NodeId, AddressSpaceError> {
        if self.role_info(role).is_none() {
            return Err(AddressSpaceError::InvalidNodeClass(role.clone()));
        }
        if let Some(id) = self.find_child(role, &QualifiedName::new(0, name)) {
            return Ok(id.clone());
        }
        let ns = role.namespace;
        let empty = match rank {
            -1 => Variant::Boolean(false),
            _ => Variant::Empty,
        };
        let id = self.namespace(ns).add_variable(crate::VariableOptions {
            browse_name: format!("0:{name}"),
            property_of: Some(role.clone()),
            data_type,
            value_rank: rank,
            value: VariableValue::Static(DataValue::new(empty)),
            ..Default::default()
        })?;
        Ok(id)
    }

    fn set_property(&mut self, id: &NodeId, value: Variant) -> Result<(), AddressSpaceError> {
        let s = self.set_value(id, DataValue::new_now(value));
        if s.is_bad() {
            return Err(AddressSpaceError::InvalidArgument(format!(
                "cannot set {id}: {s}"
            )));
        }
        self.role_revision = self.role_revision.wrapping_add(1);
        Ok(())
    }

    /// Add an identity mapping rule to a role (Role `AddIdentity`). Idempotent.
    pub fn add_role_identity(
        &mut self,
        role: &NodeId,
        rule: IdentityMappingRuleType,
    ) -> Result<(), AddressSpaceError> {
        let id = self.role_property(role, "Identities", DataTypeId::IdentityMappingRuleType.into(), 1)?;
        let mut list: Vec<IdentityMappingRuleType> =
            decode_list(self.current_value(&id).and_then(|v| v.value).as_ref());
        if list.contains(&rule) {
            return Ok(());
        }
        if list.len() >= MAX_ROLE_ENTRIES {
            return Err(AddressSpaceError::LimitExceeded("too many identities".into()));
        }
        list.push(rule);
        self.set_property(&id, structure_array(list))
    }

    /// Remove an identity mapping rule from a role (Role `RemoveIdentity`). Returns `false`
    /// if the rule was not present.
    pub fn remove_role_identity(
        &mut self,
        role: &NodeId,
        rule: &IdentityMappingRuleType,
    ) -> Result<bool, AddressSpaceError> {
        let id = self.role_property(role, "Identities", DataTypeId::IdentityMappingRuleType.into(), 1)?;
        let mut list: Vec<IdentityMappingRuleType> =
            decode_list(self.current_value(&id).and_then(|v| v.value).as_ref());
        let before = list.len();
        list.retain(|r| r != rule);
        if list.len() == before {
            return Ok(false);
        }
        self.set_property(&id, structure_array(list))?;
        Ok(true)
    }

    fn edit_applications(&mut self, role: &NodeId, uri: &str, add: bool) -> Result<bool, AddressSpaceError> {
        let id = self.role_property(role, "Applications", DataTypeId::String.into(), 1)?;
        let mut list = self.role_info(role).map(|r| r.applications).unwrap_or_default();
        let present = list.iter().any(|a| a == uri);
        if add == present {
            return Ok(false);
        }
        if add {
            if list.len() >= MAX_ROLE_ENTRIES {
                return Err(AddressSpaceError::LimitExceeded("too many applications".into()));
            }
            list.push(uri.to_owned());
        } else {
            list.retain(|a| a != uri);
        }
        self.set_property(&id, Variant::from(list))?;
        Ok(true)
    }

    /// Add an application URI to a role (Role `AddApplication`). Returns `false` if present.
    pub fn add_role_application(&mut self, role: &NodeId, uri: &str) -> Result<bool, AddressSpaceError> {
        self.edit_applications(role, uri, true)
    }

    /// Remove an application URI from a role (Role `RemoveApplication`).
    pub fn remove_role_application(&mut self, role: &NodeId, uri: &str) -> Result<bool, AddressSpaceError> {
        self.edit_applications(role, uri, false)
    }

    fn edit_endpoints(
        &mut self,
        role: &NodeId,
        endpoint: &EndpointType,
        add: bool,
    ) -> Result<bool, AddressSpaceError> {
        let id = self.role_property(role, "Endpoints", DataTypeId::EndpointType.into(), 1)?;
        let mut list = self.role_info(role).map(|r| r.endpoints).unwrap_or_default();
        let present = list.contains(endpoint);
        if add == present {
            return Ok(false);
        }
        if add {
            if list.len() >= MAX_ROLE_ENTRIES {
                return Err(AddressSpaceError::LimitExceeded("too many endpoints".into()));
            }
            list.push(endpoint.clone());
        } else {
            list.retain(|e| e != endpoint);
        }
        self.set_property(&id, structure_array(list))?;
        Ok(true)
    }

    /// Add an endpoint to a role (Role `AddEndpoint`). Returns `false` if present.
    pub fn add_role_endpoint(
        &mut self,
        role: &NodeId,
        endpoint: &EndpointType,
    ) -> Result<bool, AddressSpaceError> {
        self.edit_endpoints(role, endpoint, true)
    }

    /// Remove an endpoint from a role (Role `RemoveEndpoint`).
    pub fn remove_role_endpoint(
        &mut self,
        role: &NodeId,
        endpoint: &EndpointType,
    ) -> Result<bool, AddressSpaceError> {
        self.edit_endpoints(role, endpoint, false)
    }

    /// Set `ApplicationsExclude` / `EndpointsExclude` of a role.
    pub fn set_role_exclude_flags(
        &mut self,
        role: &NodeId,
        applications_exclude: bool,
        endpoints_exclude: bool,
    ) -> Result<(), AddressSpaceError> {
        let a = self.role_property(role, "ApplicationsExclude", DataTypeId::Boolean.into(), -1)?;
        self.set_property(&a, Variant::Boolean(applications_exclude))?;
        let e = self.role_property(role, "EndpointsExclude", DataTypeId::Boolean.into(), -1)?;
        self.set_property(&e, Variant::Boolean(endpoints_exclude))
    }

    /// Add a role to the RoleSet (RoleSet `AddRole`): a `RoleType` object named `name` in the
    /// namespace `namespace_uri` (registered if needed; the empty URI selects namespace 1, or
    /// 0 when no other namespace exists). Fails with `InvalidArgument` for an empty name and
    /// `NodeIdExists` / `InvalidArgument("duplicated")` when the role exists.
    pub fn add_role(&mut self, name: &str, namespace_uri: &str) -> Result<NodeId, AddressSpaceError> {
        if name.is_empty() {
            return Err(AddressSpaceError::InvalidArgument("empty role name".into()));
        }
        if !self.contains(&ROLE_SET) {
            return Err(AddressSpaceError::NodeNotFound(ROLE_SET));
        }
        let roles = self.role_ids();
        if roles.len() >= MAX_ROLES {
            return Err(AddressSpaceError::LimitExceeded("too many roles".into()));
        }
        let ns = if namespace_uri.is_empty() {
            if self.namespaces.len() > 1 { 1 } else { 0 }
        } else {
            self.register_namespace(namespace_uri)
        };
        let browse_name = QualifiedName::new(ns, name);
        if roles
            .iter()
            .any(|r| self.nodes.get(r).is_some_and(|n| n.browse_name == browse_name))
        {
            return Err(AddressSpaceError::InvalidArgument(format!(
                "role {name} duplicated"
            )));
        }
        let id = self.instantiate_object(
            &ROLE_TYPE,
            InstantiateOptions {
                browse_name: browse_name.clone(),
                namespace: Some(ns),
                component_of: Some(ROLE_SET),
                ..Default::default()
            },
        )?;
        Ok(id)
    }

    /// Remove a role added with [`add_role`](Self::add_role) (RoleSet `RemoveRole`). The
    /// well-known roles cannot be removed (`InvalidArgument`).
    pub fn remove_role(&mut self, role: &NodeId) -> Result<(), AddressSpaceError> {
        if WellKnownRole::from_node_id(role).is_some() {
            return Err(AddressSpaceError::InvalidArgument(
                "well-known roles cannot be removed".into(),
            ));
        }
        if !self.role_ids().contains(role) {
            return Err(AddressSpaceError::NodeNotFound(role.clone()));
        }
        self.delete_node_recursive(role)
    }

    /// Bind the RoleSet methods (`AddRole`, `RemoveRole`) and the Role methods
    /// (`AddIdentity`, `RemoveIdentity`, `AddApplication`, `RemoveApplication`,
    /// `AddEndpoint`, `RemoveEndpoint`) of a standard address space shared as
    /// `Arc<RwLock<AddressSpace>>` (the server does it at startup). The handlers hold a weak
    /// reference, take the write lock themselves (the server calls method handlers without
    /// holding the address space lock) and require the SecurityAdmin role
    /// (`BadUserAccessDenied` otherwise).
    pub fn bind_role_methods(space: &Arc<RwLock<AddressSpace>>) -> Result<(), AddressSpaceError> {
        let weak = Arc::downgrade(space);
        let mut guard = space.write();
        let bind = |s: &mut AddressSpace, id: NodeId, h: MethodHandler| -> Result<(), AddressSpaceError> {
            if s.contains(&id) {
                s.bind_method(&id, h)
            } else {
                Ok(())
            }
        };
        let rs = &mut *guard;
        for id in [
            MethodId::RoleSetType_AddRole,
            MethodId::Server_ServerCapabilities_RoleSet_AddRole,
        ] {
            bind(
                rs,
                id.into(),
                handler(&weak, |s, _ctx, args| {
                    let name = input_string(&args, 0)?;
                    let uri = input_string(&args, 1)?;
                    match s.add_role(&name, &uri) {
                        Ok(id) => Ok(vec![Variant::from(id)]),
                        Err(AddressSpaceError::InvalidArgument(m)) if m.ends_with("duplicated") => {
                            Err(StatusCode::BAD_BROWSE_NAME_DUPLICATED)
                        }
                        Err(AddressSpaceError::InvalidArgument(_)) => Err(StatusCode::BAD_INVALID_ARGUMENT),
                        Err(e) => Err(e.status_code()),
                    }
                }),
            )?;
        }
        for id in [
            MethodId::RoleSetType_RemoveRole,
            MethodId::Server_ServerCapabilities_RoleSet_RemoveRole,
        ] {
            bind(
                rs,
                id.into(),
                handler(&weak, |s, _ctx, args| {
                    let role = match input(&args, 0)? {
                        Variant::NodeId(n) => (**n).clone(),
                        _ => return Err(StatusCode::BAD_TYPE_MISMATCH),
                    };
                    match s.remove_role(&role) {
                        Ok(()) => Ok(Vec::new()),
                        Err(AddressSpaceError::NodeNotFound(_)) => Err(StatusCode::BAD_NODE_ID_UNKNOWN),
                        Err(AddressSpaceError::InvalidArgument(_)) => Err(StatusCode::BAD_USER_ACCESS_DENIED),
                        Err(e) => Err(e.status_code()),
                    }
                }),
            )?;
        }
        bind(
            rs,
            MethodId::RoleType_AddIdentity.into(),
            handler(&weak, |s, ctx, args| {
                let rule: IdentityMappingRuleType = input_structure(&args, 0)?;
                s.add_role_identity(&ctx.object_id, rule)
                    .map_err(|e| e.status_code())?;
                Ok(Vec::new())
            }),
        )?;
        bind(
            rs,
            MethodId::RoleType_RemoveIdentity.into(),
            handler(&weak, |s, ctx, args| {
                let rule: IdentityMappingRuleType = input_structure(&args, 0)?;
                match s.remove_role_identity(&ctx.object_id, &rule) {
                    Ok(true) => Ok(Vec::new()),
                    Ok(false) => Err(StatusCode::BAD_NOT_FOUND),
                    Err(e) => Err(e.status_code()),
                }
            }),
        )?;
        bind(
            rs,
            MethodId::RoleType_AddApplication.into(),
            handler(&weak, |s, ctx, args| {
                let uri = input_string(&args, 0)?;
                s.add_role_application(&ctx.object_id, &uri)
                    .map_err(|e| e.status_code())?;
                Ok(Vec::new())
            }),
        )?;
        bind(
            rs,
            MethodId::RoleType_RemoveApplication.into(),
            handler(&weak, |s, ctx, args| {
                let uri = input_string(&args, 0)?;
                match s.remove_role_application(&ctx.object_id, &uri) {
                    Ok(true) => Ok(Vec::new()),
                    Ok(false) => Err(StatusCode::BAD_NOT_FOUND),
                    Err(e) => Err(e.status_code()),
                }
            }),
        )?;
        bind(
            rs,
            MethodId::RoleType_AddEndpoint.into(),
            handler(&weak, |s, ctx, args| {
                let ep: EndpointType = input_structure(&args, 0)?;
                s.add_role_endpoint(&ctx.object_id, &ep)
                    .map_err(|e| e.status_code())?;
                Ok(Vec::new())
            }),
        )?;
        bind(
            rs,
            MethodId::RoleType_RemoveEndpoint.into(),
            handler(&weak, |s, ctx, args| {
                let ep: EndpointType = input_structure(&args, 0)?;
                match s.remove_role_endpoint(&ctx.object_id, &ep) {
                    Ok(true) => Ok(Vec::new()),
                    Ok(false) => Err(StatusCode::BAD_NOT_FOUND),
                    Err(e) => Err(e.status_code()),
                }
            }),
        )?;
        Ok(())
    }

    /// `true` if `id` is a Role object (its type definition is `RoleType` or a subtype).
    pub fn is_role(&self, id: &NodeId) -> bool {
        self.nodes.get(id).is_some_and(|n| {
            n.node_class() == NodeClass::Object
                && n.type_definition()
                    .is_some_and(|t| self.is_subtype_of(t, &ROLE_TYPE))
        })
    }

    /// The `Identities` property of a role, if any (convenience for tests and tools).
    pub fn role_identities(&self, role: &NodeId) -> Vec<IdentityMappingRuleType> {
        self.role_info(role).map(|r| r.identities).unwrap_or_default()
    }
}

/// A method handler running `f` with the write lock of the address space, for callers with
/// the SecurityAdmin role.
fn handler(
    weak: &Weak<RwLock<AddressSpace>>,
    f: impl Fn(&mut AddressSpace, &MethodContext, Vec<Variant>) -> Result<Vec<Variant>, StatusCode>
    + Send
    + Sync
    + 'static,
) -> MethodHandler {
    let weak = weak.clone();
    Arc::new(move |ctx: &MethodContext, args: Vec<Variant>| {
        let space = weak.upgrade().ok_or(StatusCode::BAD_SHUTDOWN)?;
        let mut guard = space.write();
        if !guard.is_security_admin(&ctx.access_context()) {
            return Err(StatusCode::BAD_USER_ACCESS_DENIED);
        }
        f(&mut guard, ctx, args)
    })
}
