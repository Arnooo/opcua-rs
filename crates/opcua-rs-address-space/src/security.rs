//! Role-based permissions (Part 3 §5.2.9 RolePermissions / UserRolePermissions /
//! AccessRestrictions, Part 18 role model). Port of node-opcua `SessionContext.checkPermission`
//! and `getUserRolePermissions`.
//!
//! Permissions are evaluated from the RolePermissions of a node or, when it has none, the
//! DefaultRolePermissions of its namespace. When neither applies the node grants every
//! permission except node management (AddNode, DeleteNode, AddReference, RemoveReference)
//! and WriteRolePermissions, which then require the ConfigureAdmin or SecurityAdmin role
//! (administrators have both): with no RolePermissions configured, reads, writes, browses and
//! calls behave exactly as in opcua-rs 0.1 (access levels, user access levels and user
//! executable flags only).
//!
//! The RolePermissions of namespace 0 nodes (loaded from the standard nodeset) are readable
//! but not enforced unless [`AddressSpace::set_enforce_standard_role_permissions`] is called:
//! they would hide most of the security related standard nodes from authenticated users.

use opcua_rs_types::{AccessRestrictionType, NodeId, PermissionType, RolePermissionType};

use crate::address_space::{AddressSpace, NodeMap};
use crate::error::AddressSpaceError;
use crate::node::{AccessContext, ChannelProtection};
use crate::roles::WellKnownRole;

/// Every permission bit defined by Part 3 (`PermissionType`, 17 bits).
pub const ALL_PERMISSIONS: PermissionType = PermissionType(0x1_FFFF);

/// Permissions that are only granted to ConfigureAdmin / SecurityAdmin when no
/// RolePermissions apply to a node.
pub const ADMIN_ONLY_PERMISSIONS: PermissionType = PermissionType(
    PermissionType::ADD_NODE.0
        | PermissionType::DELETE_NODE.0
        | PermissionType::ADD_REFERENCE.0
        | PermissionType::REMOVE_REFERENCE.0
        | PermissionType::WRITE_ROLE_PERMISSIONS.0,
);

/// RolePermissions and AccessRestrictions stored for a node.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct NodeSecurity {
    pub role_permissions: Option<Vec<RolePermissionType>>,
    pub access_restrictions: Option<AccessRestrictionType>,
    /// Set at run time (`set_role_permissions`, `set_access_restrictions`, a client write):
    /// enforced on namespace 0 nodes too, unlike the attributes of the standard nodeset.
    pub explicit: bool,
}

impl NodeSecurity {
    pub fn is_empty(&self) -> bool {
        self.role_permissions.is_none() && self.access_restrictions.is_none()
    }
}

/// The security attributes by node. Remembers which namespaces ever had some: most servers set
/// none on their own nodes, and each read of these nodes would otherwise search the map several
/// times.
#[derive(Debug, Default)]
pub(crate) struct SecurityMap {
    nodes: NodeMap<NodeSecurity>,
    /// Never shrinks: a namespace absent from the list has no entry in `nodes`.
    namespaces: Vec<u16>,
}

impl SecurityMap {
    /// `false` when no node of this namespace has security attributes.
    #[inline]
    pub fn covers(&self, namespace: u16) -> bool {
        self.namespaces.contains(&namespace)
    }

    pub fn get(&self, id: &NodeId) -> Option<&NodeSecurity> {
        if self.covers(id.namespace) {
            self.nodes.get(id)
        } else {
            None
        }
    }

    pub fn get_or_default(&mut self, id: &NodeId) -> &mut NodeSecurity {
        self.add_namespace(id.namespace);
        self.nodes.entry(id.clone()).or_default()
    }

    pub fn insert(&mut self, id: NodeId, security: NodeSecurity) {
        self.add_namespace(id.namespace);
        self.nodes.insert(id, security);
    }

    pub fn remove(&mut self, id: &NodeId) {
        self.nodes.remove(id);
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&NodeId, &NodeSecurity)> {
        self.nodes.iter()
    }

    fn add_namespace(&mut self, namespace: u16) {
        if !self.covers(namespace) {
            self.namespaces.push(namespace);
        }
    }
}

/// Merge the permissions granted to `roles` by `list`.
pub(crate) fn granted(list: &[RolePermissionType], roles: &[NodeId]) -> PermissionType {
    list.iter()
        .filter(|rp| roles.contains(&rp.role_id))
        .fold(PermissionType::NONE, |acc, rp| acc | rp.permissions)
}

impl AddressSpace {
    // ----------------------------------------------------------------- storage

    /// The RolePermissions attribute stored on a node (`None` when the node has none; the
    /// namespace DefaultRolePermissions then apply, see
    /// [`effective_role_permissions`](Self::effective_role_permissions)).
    pub fn role_permissions(&self, id: &NodeId) -> Option<&[RolePermissionType]> {
        self.security.get(id).and_then(|s| s.role_permissions.as_deref())
    }

    /// Set (or, with `None`, remove) the RolePermissions attribute of a node.
    pub fn set_role_permissions(
        &mut self,
        id: &NodeId,
        permissions: Option<Vec<RolePermissionType>>,
    ) -> Result<(), AddressSpaceError> {
        if !self.nodes.contains_key(id) {
            return Err(AddressSpaceError::NodeNotFound(id.clone()));
        }
        let entry = self.security.get_or_default(id);
        entry.role_permissions = permissions;
        entry.explicit = true;
        if entry.is_empty() {
            self.security.remove(id);
        }
        Ok(())
    }

    /// The AccessRestrictions attribute of a node (`None` when not set).
    pub fn access_restrictions(&self, id: &NodeId) -> Option<AccessRestrictionType> {
        self.security.get(id).and_then(|s| s.access_restrictions)
    }

    /// Set (or remove) the AccessRestrictions attribute of a node. The address space stores
    /// and serves the attribute; the server checks it against the secure channel with
    /// [`check_access_restrictions`](Self::check_access_restrictions).
    pub fn set_access_restrictions(
        &mut self,
        id: &NodeId,
        restrictions: Option<AccessRestrictionType>,
    ) -> Result<(), AddressSpaceError> {
        if !self.nodes.contains_key(id) {
            return Err(AddressSpaceError::NodeNotFound(id.clone()));
        }
        let entry = self.security.get_or_default(id);
        entry.access_restrictions = restrictions;
        entry.explicit = true;
        if entry.is_empty() {
            self.security.remove(id);
        }
        Ok(())
    }

    /// The DefaultRolePermissions of a namespace (Part 3 `NamespaceMetadataType`).
    pub fn default_role_permissions(&self, namespace: u16) -> Option<&[RolePermissionType]> {
        self.default_role_permissions.get(&namespace).map(Vec::as_slice)
    }

    /// Set (or remove) the DefaultRolePermissions of a namespace: they apply to every node
    /// of the namespace that has no RolePermissions attribute of its own.
    pub fn set_default_role_permissions(
        &mut self,
        namespace: u16,
        permissions: Option<Vec<RolePermissionType>>,
    ) -> Result<(), AddressSpaceError> {
        if usize::from(namespace) >= self.namespaces.len() {
            return Err(AddressSpaceError::NamespaceUnknown(namespace));
        }
        match permissions {
            Some(p) => {
                self.default_role_permissions.insert(namespace, p);
            }
            None => {
                self.default_role_permissions.remove(&namespace);
            }
        }
        Ok(())
    }

    /// Enforce the RolePermissions of namespace 0 nodes (default `false`, see the module
    /// documentation of `docs/API-address-space.md`).
    pub fn set_enforce_standard_role_permissions(&mut self, enforce: bool) {
        self.enforce_ns0_role_permissions = enforce;
    }

    /// `true` if the RolePermissions of namespace 0 are enforced.
    pub fn enforces_standard_role_permissions(&self) -> bool {
        self.enforce_ns0_role_permissions
    }

    /// The RolePermissions applying to a node: its own attribute, else the DefaultRolePermissions
    /// of its namespace. `None` when neither exists.
    pub fn effective_role_permissions(&self, id: &NodeId) -> Option<&[RolePermissionType]> {
        self.role_permissions(id)
            .or_else(|| self.default_role_permissions(id.namespace))
    }

    /// The RolePermissions that are enforced for a node (`None` for namespace 0 when the
    /// standard role permissions are not enforced).
    pub(crate) fn enforced_role_permissions(&self, id: &NodeId) -> Option<&[RolePermissionType]> {
        if !self.enforces_security_of(id) {
            return None;
        }
        if self.security.is_empty() && self.default_role_permissions.is_empty() {
            return None;
        }
        self.effective_role_permissions(id)
    }

    /// `true` when the security attributes of a node are enforced: always outside namespace
    /// 0, and in namespace 0 when they were set at run time or
    /// [`set_enforce_standard_role_permissions`](Self::set_enforce_standard_role_permissions)
    /// is on.
    fn enforces_security_of(&self, id: &NodeId) -> bool {
        id.namespace != 0
            || self.enforce_ns0_role_permissions
            || self.security.get(id).is_some_and(|s| s.explicit)
    }

    // ----------------------------------------------------------------- evaluation

    /// `true` if the caller holds the ConfigureAdmin or SecurityAdmin role (administrators
    /// always do).
    pub fn is_admin_context(&self, ctx: &AccessContext) -> bool {
        if ctx.user_is_admin {
            return true;
        }
        let roles = self.roles_of(ctx);
        roles.contains(&WellKnownRole::ConfigureAdmin.node_id())
            || roles.contains(&WellKnownRole::SecurityAdmin.node_id())
    }

    /// `true` if the caller holds the SecurityAdmin role (administrators always do).
    pub fn is_security_admin(&self, ctx: &AccessContext) -> bool {
        ctx.user_is_admin
            || self
                .roles_of(ctx)
                .contains(&WellKnownRole::SecurityAdmin.node_id())
    }

    /// The effective permissions of the caller on a node (node-opcua
    /// `sessionContext.getPermissions`): the union of the RolePermissions entries of the
    /// caller's roles, or — when no RolePermissions apply — every permission except
    /// [`ADMIN_ONLY_PERMISSIONS`] (granted to ConfigureAdmin / SecurityAdmin only).
    /// Unknown nodes have no permission.
    pub fn permissions_for(&self, id: &NodeId, ctx: &AccessContext) -> PermissionType {
        if !self.nodes.contains_key(id) {
            return PermissionType::NONE;
        }
        match self.enforced_role_permissions(id) {
            Some(list) => granted(list, &self.roles_of(ctx)),
            None => {
                if self.is_admin_context(ctx) {
                    ALL_PERMISSIONS
                } else {
                    PermissionType(ALL_PERMISSIONS.0 & !ADMIN_ONLY_PERMISSIONS.0)
                }
            }
        }
    }

    /// [`permissions_for`](Self::permissions_for) with an explicit role list (for callers
    /// that resolved the session roles themselves with
    /// [`roles_for_session`](Self::roles_for_session)).
    pub fn permissions_for_roles(&self, id: &NodeId, roles: &[NodeId]) -> PermissionType {
        if !self.nodes.contains_key(id) {
            return PermissionType::NONE;
        }
        match self.enforced_role_permissions(id) {
            Some(list) => granted(list, roles),
            None => {
                let admin = roles.contains(&WellKnownRole::ConfigureAdmin.node_id())
                    || roles.contains(&WellKnownRole::SecurityAdmin.node_id());
                if admin {
                    ALL_PERMISSIONS
                } else {
                    PermissionType(ALL_PERMISSIONS.0 & !ADMIN_ONLY_PERMISSIONS.0)
                }
            }
        }
    }

    /// `true` if the caller holds every bit of `needed` on the node. Cheap when no
    /// RolePermissions apply (no role resolution unless an admin-only bit is requested).
    pub fn has_permission(&self, id: &NodeId, ctx: &AccessContext, needed: PermissionType) -> bool {
        match self.enforced_role_permissions(id) {
            Some(list) => granted(list, &self.roles_of(ctx)).contains(needed),
            None => {
                if needed.0 & ADMIN_ONLY_PERMISSIONS.0 == 0 {
                    self.nodes.contains_key(id)
                } else {
                    self.nodes.contains_key(id) && self.is_admin_context(ctx)
                }
            }
        }
    }

    /// [`has_permission`](Self::has_permission) as a status: `Ok`, or `BadNodeIdUnknown` /
    /// `BadUserAccessDenied`. For services implemented by the server (HistoryRead needs
    /// `READ_HISTORY`, HistoryUpdate `INSERT_HISTORY` / `MODIFY_HISTORY` / `DELETE_HISTORY`,
    /// event monitored items `RECEIVE_EVENTS`...).
    pub fn check_permission(
        &self,
        id: &NodeId,
        ctx: &AccessContext,
        needed: PermissionType,
    ) -> Result<(), opcua_rs_types::StatusCode> {
        if !self.nodes.contains_key(id) {
            return Err(opcua_rs_types::StatusCode::BAD_NODE_ID_UNKNOWN);
        }
        if self.has_permission(id, ctx, needed) {
            Ok(())
        } else {
            Err(opcua_rs_types::StatusCode::BAD_USER_ACCESS_DENIED)
        }
    }

    /// The UserRolePermissions attribute of a node for the caller: the entries of the
    /// effective RolePermissions that belong to the caller's roles.
    pub fn user_role_permissions(&self, id: &NodeId, ctx: &AccessContext) -> Option<Vec<RolePermissionType>> {
        let list = self.effective_role_permissions(id)?;
        let roles = self.roles_of(ctx);
        Some(
            list.iter()
                .filter(|rp| roles.contains(&rp.role_id))
                .cloned()
                .collect(),
        )
    }

    /// Check the AccessRestrictions of a node against the security of the caller's channel
    /// (`signed`: the channel signs messages; `encrypted`: it encrypts them; `in_session`: the
    /// request comes within a session). Returns `BadSecurityModeInsufficient` when a
    /// restriction is not met. Restrictions of nodes without AccessRestrictions pass.
    pub fn check_access_restrictions(
        &self,
        id: &NodeId,
        signed: bool,
        encrypted: bool,
        in_session: bool,
    ) -> Result<(), opcua_rs_types::StatusCode> {
        let Some(r) = self.access_restrictions(id) else {
            return Ok(());
        };
        let ok = (!r.contains(AccessRestrictionType::SIGNING_REQUIRED) || signed || encrypted)
            && (!r.contains(AccessRestrictionType::ENCRYPTION_REQUIRED) || encrypted)
            && (!r.contains(AccessRestrictionType::SESSION_REQUIRED) || in_session);
        if ok {
            Ok(())
        } else {
            Err(opcua_rs_types::StatusCode::BAD_SECURITY_MODE_INSUFFICIENT)
        }
    }

    /// Checks the AccessRestrictions of a node for a service request: against the channel of
    /// `ctx` (nothing to check for internal calls, `ctx.channel == None`), for operations that
    /// need the Browse permission (`browse`) only when ApplyRestrictionsToBrowse is set.
    /// The restrictions of the standard nodeset follow the same rule as its RolePermissions
    /// (enforced on request only).
    #[inline]
    pub fn check_channel_access(
        &self,
        id: &NodeId,
        ctx: &AccessContext,
        browse: bool,
    ) -> Result<(), opcua_rs_types::StatusCode> {
        match ctx.channel {
            Some(channel) if self.security.covers(id.namespace) => {
                self.check_channel_restrictions(id, channel, browse)
            }
            _ => Ok(()),
        }
    }

    #[inline(never)]
    fn check_channel_restrictions(
        &self,
        id: &NodeId,
        channel: ChannelProtection,
        browse: bool,
    ) -> Result<(), opcua_rs_types::StatusCode> {
        let Some(r) = self.access_restrictions(id) else {
            return Ok(());
        };
        if (browse && !r.contains(AccessRestrictionType::APPLY_RESTRICTIONS_TO_BROWSE))
            || !self.enforces_security_of(id)
        {
            return Ok(());
        }
        self.check_access_restrictions(id, channel.signed, channel.encrypted, true)
    }

    /// `true` if the caller may see the node (Browse permission and AccessRestrictions that
    /// apply to browsing).
    pub(crate) fn is_browsable(&self, id: &NodeId, ctx: &AccessContext) -> bool {
        self.enforced_permissions(id, ctx)
            .is_none_or(|p| p.contains(PermissionType::BROWSE))
            && self.check_channel_access(id, ctx, true).is_ok()
    }

    /// The enforced permissions of the caller on a node, `None` when no RolePermissions
    /// apply (the 0.1 rules — access levels, user access levels... — then decide alone).
    #[inline]
    pub(crate) fn enforced_permissions(&self, id: &NodeId, ctx: &AccessContext) -> Option<PermissionType> {
        if !self.security.covers(id.namespace) && self.default_role_permissions.is_empty() {
            return None;
        }
        self.find_enforced_permissions(id, ctx)
    }

    #[inline(never)]
    fn find_enforced_permissions(&self, id: &NodeId, ctx: &AccessContext) -> Option<PermissionType> {
        self.enforced_role_permissions(id)
            .map(|list| granted(list, &self.roles_of(ctx)))
    }

    /// `true` when some node or namespace has role permissions (fast path for browse).
    pub(crate) fn has_any_role_permissions(&self) -> bool {
        !(self.security.is_empty() && self.default_role_permissions.is_empty())
    }
}
