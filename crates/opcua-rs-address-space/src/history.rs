//! Hooks used by historical access: value observers, historizing attributes, access checks.

use std::sync::Arc;

use opcua_rs_types::{AccessLevelType, DataValue, NodeId, PermissionType, StatusCode};

use crate::address_space::AddressSpace;
use crate::error::AddressSpaceError;
use crate::node::{AccessContext, NodeKind, VariableAttributes};

/// Called with every value of a variable set through Write or
/// [`set_value`](AddressSpace::set_value), in order and without loss.
///
/// Called while the caller holds the address space write lock: keep it fast, never block and
/// never lock the address space from inside it.
pub type ValueObserver = Arc<dyn Fn(&DataValue) + Send + Sync>;

impl AddressSpace {
    fn variable_mut(&mut self, id: &NodeId) -> Result<&mut VariableAttributes, AddressSpaceError> {
        match self.node_mut(id).map(|n| &mut n.kind) {
            Some(NodeKind::Variable(v)) => Ok(v),
            Some(_) => Err(AddressSpaceError::InvalidNodeClass(id.clone())),
            None => Err(AddressSpaceError::NodeNotFound(id.clone())),
        }
    }

    /// Sets (or removes) the observer of a variable. Unlike
    /// [`watch_value`](Self::watch_value), which only keeps the latest value, an observer sees
    /// every value. One observer per variable: a new one replaces the previous one.
    pub fn set_value_observer(
        &mut self,
        id: &NodeId,
        observer: Option<ValueObserver>,
    ) -> Result<(), AddressSpaceError> {
        self.variable_mut(id)?;
        match observer {
            Some(o) => self.observers.insert(id.clone(), o),
            None => self.observers.remove(id),
        };
        Ok(())
    }

    /// Sets the Historizing attribute of a variable.
    pub fn set_historizing(&mut self, id: &NodeId, historizing: bool) -> Result<(), AddressSpaceError> {
        self.variable_mut(id)?.historizing = historizing;
        Ok(())
    }

    /// Sets the AccessLevel and UserAccessLevel (of non-administrators) of a variable.
    pub fn set_access_levels(
        &mut self,
        id: &NodeId,
        access_level: AccessLevelType,
        user_access_level: AccessLevelType,
    ) -> Result<(), AddressSpaceError> {
        let v = self.variable_mut(id)?;
        v.access_level = access_level;
        v.user_access_level = user_access_level;
        Ok(())
    }

    /// Checks that a variable gives the caller access to its history: `HistoryRead` in the
    /// access levels and the `ReadHistory` permission or, when `update` lists the permissions
    /// of an update (Insert, Modify, DeleteHistory), `HistoryWrite` and these permissions.
    ///
    /// `BadNodeIdUnknown`, `BadHistoryOperationUnsupported` (not a variable, or no such access
    /// for anybody), `BadUserAccessDenied`, `BadSecurityModeInsufficient` (AccessRestrictions of the
    /// node and channel of `ctx`).
    pub fn check_history_access(
        &self,
        id: &NodeId,
        ctx: &AccessContext,
        update: Option<PermissionType>,
    ) -> Result<(), StatusCode> {
        let node = self.find_node(id).ok_or(StatusCode::BAD_NODE_ID_UNKNOWN)?;
        self.check_channel_access(id, ctx, false)?;
        let NodeKind::Variable(v) = &node.kind else {
            return Err(StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED);
        };
        let (bit, permission) = match update {
            None => (AccessLevelType::HISTORY_READ, PermissionType::READ_HISTORY),
            Some(p) => (AccessLevelType::HISTORY_WRITE, p),
        };
        let (access, user) = self.user_access(node, v, ctx);
        if !access.contains(bit) {
            return Err(StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED);
        }
        if !user.contains(bit) {
            return Err(StatusCode::BAD_USER_ACCESS_DENIED);
        }
        self.check_permission(id, ctx, permission)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::{VariableOptions, WellKnownRole};
    use opcua_rs_types::{AttributeId, ObjectId, RolePermissionType};
    use parking_lot::Mutex;

    #[test]
    fn observer_sees_every_value() {
        let mut space = AddressSpace::new_standard().unwrap();
        let ns = space.register_namespace("urn:t");
        let id = space
            .namespace(ns)
            .add_variable(VariableOptions {
                browse_name: "V".into(),
                organized_by: Some(ObjectId::ObjectsFolder.into()),
                access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
                ..Default::default()
            })
            .unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        space
            .set_value_observer(&id, Some(Arc::new(move |v| s.lock().push(v.value.clone()))))
            .unwrap();
        for i in 0..3 {
            space.set_value(&id, DataValue::new(i));
        }
        let ctx = AccessContext::anonymous();
        assert!(
            space
                .write(&id, AttributeId::Value, None, &DataValue::new(9), &ctx)
                .is_good()
        );
        assert_eq!(seen.lock().len(), 4);
        space.set_value_observer(&id, None).unwrap();
        space.set_value(&id, DataValue::new(1));
        assert_eq!(seen.lock().len(), 4);
        assert!(
            space
                .set_value_observer(&NodeId::numeric(ns, 9999), None)
                .is_err()
        );
    }

    #[test]
    fn history_access() {
        let mut space = AddressSpace::new_standard().unwrap();
        let ns = space.register_namespace("urn:t");
        let id = space
            .namespace(ns)
            .add_variable(VariableOptions {
                browse_name: "V".into(),
                organized_by: Some(ObjectId::ObjectsFolder.into()),
                ..Default::default()
            })
            .unwrap();
        let (user, admin) = (AccessContext::anonymous(), AccessContext::admin());
        let unsupported = Err(StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED);
        let denied = Err(StatusCode::BAD_USER_ACCESS_DENIED);
        assert_eq!(space.check_history_access(&id, &user, None), unsupported);
        assert_eq!(
            space.check_history_access(&ObjectId::ObjectsFolder.into(), &user, None),
            unsupported
        );
        assert_eq!(
            space.check_history_access(&NodeId::numeric(ns, 9999), &user, None),
            Err(StatusCode::BAD_NODE_ID_UNKNOWN)
        );
        let read = AccessLevelType::CURRENT_READ | AccessLevelType::HISTORY_READ;
        let write = read | AccessLevelType::HISTORY_WRITE;
        space.set_access_levels(&id, write, read).unwrap();
        let insert = Some(PermissionType::INSERT_HISTORY);
        assert_eq!(space.check_history_access(&id, &user, None), Ok(()));
        assert_eq!(space.check_history_access(&id, &user, insert), denied);
        assert_eq!(space.check_history_access(&id, &admin, insert), Ok(()));
        // role permissions: insert but not delete
        space.set_access_levels(&id, write, write).unwrap();
        space
            .set_role_permissions(
                &id,
                Some(vec![RolePermissionType {
                    role_id: WellKnownRole::Anonymous.node_id(),
                    permissions: PermissionType::INSERT_HISTORY,
                }]),
            )
            .unwrap();
        assert_eq!(space.check_history_access(&id, &user, insert), Ok(()));
        assert_eq!(space.check_history_access(&id, &user, None), denied);
        let delete = Some(PermissionType::DELETE_HISTORY);
        assert_eq!(space.check_history_access(&id, &user, delete), denied);
    }
}
