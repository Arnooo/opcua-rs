//! Methods of the conditions, bound on their ObjectTypes: the instances have no handler of
//! their own and fall back to them.

use std::sync::{Arc, Weak};

use opcua_rs_types::{ByteString, LocalizedText, MethodId, NodeId, PermissionType, StatusCode, Variant};
use parking_lot::RwLock;

use crate::address_space::AddressSpace;
use crate::error::AddressSpaceError;
use crate::ids;
use crate::node::{MethodContext, MethodHandler};

type Outcome = Result<(), StatusCode>;

fn bytes(args: &[Variant], i: usize) -> Result<ByteString, StatusCode> {
    match args.get(i) {
        Some(Variant::ByteString(b)) => Ok(b.clone()),
        Some(Variant::Empty) => Ok(ByteString::null()),
        Some(_) => Err(StatusCode::BAD_TYPE_MISMATCH),
        None => Err(StatusCode::BAD_ARGUMENTS_MISSING),
    }
}

fn text(args: &[Variant], i: usize) -> Result<LocalizedText, StatusCode> {
    match args.get(i) {
        Some(Variant::LocalizedText(t)) => Ok((**t).clone()),
        Some(Variant::Empty) => Ok(LocalizedText::null()),
        Some(_) => Err(StatusCode::BAD_TYPE_MISMATCH),
        None => Err(StatusCode::BAD_ARGUMENTS_MISSING),
    }
}

fn duration(args: &[Variant], i: usize) -> Result<f64, StatusCode> {
    match args.get(i) {
        Some(Variant::Double(ms)) => Ok(*ms),
        Some(_) => Err(StatusCode::BAD_TYPE_MISMATCH),
        None => Err(StatusCode::BAD_ARGUMENTS_MISSING),
    }
}

fn response(args: &[Variant]) -> Result<i32, StatusCode> {
    match args.first() {
        Some(Variant::Int32(i)) => Ok(*i),
        Some(_) => Err(StatusCode::BAD_TYPE_MISMATCH),
        None => Err(StatusCode::BAD_ARGUMENTS_MISSING),
    }
}

/// Handler running `f(space, condition, user, arguments)` with the write lock.
fn handler(
    weak: &Weak<RwLock<AddressSpace>>,
    f: impl Fn(&mut AddressSpace, &NodeId, Option<&str>, &[Variant]) -> Outcome + Send + Sync + 'static,
) -> MethodHandler {
    let weak = weak.clone();
    Arc::new(move |ctx: &MethodContext, args: Vec<Variant>| {
        let space = weak.upgrade().ok_or(StatusCode::BAD_SHUTDOWN)?;
        let mut guard = space.write();
        let id = guard
            .condition_of(&ctx.object_id)
            .ok_or(StatusCode::BAD_NODE_ID_INVALID)?;
        // called on its ShelvingState, the permissions of the condition were not checked yet
        let access = ctx.access_context();
        guard.check_permission(&id, &access, PermissionType::CALL)?;
        guard.check_channel_access(&id, &access, false)?;
        f(&mut guard, &id, ctx.user_name.as_deref(), &args)?;
        Ok(Vec::new())
    })
}

impl AddressSpace {
    /// The condition a method is called on: the object itself, or the condition owning it
    /// (`ShelvingState`).
    fn condition_of(&self, object: &NodeId) -> Option<NodeId> {
        if self.alarms.conditions.contains_key(object) {
            return Some(object.clone());
        }
        self.find_node(object)?
            .inverse_targets(ids::HAS_COMPONENT)
            .find(|p| self.alarms.conditions.contains_key(*p))
            .cloned()
    }

    /// The comment of the `*2` methods, recorded before the state change they make.
    fn with_comment(
        &mut self,
        id: &NodeId,
        user: Option<&str>,
        comment: &LocalizedText,
        change: impl FnOnce(&mut Self) -> Outcome,
    ) -> Outcome {
        let previous =
            ["Comment", "Comment.SourceTimestamp", "ClientUserId"].map(|f| (f, self.get_field(id, f)));
        self.put_comment(id, comment, user);
        change(self).inspect_err(|_| {
            for (field, value) in previous {
                self.put(id, field, value.unwrap_or_default());
            }
        })
    }

    /// Binds the methods of the ConditionTypes (`Enable`, `Disable`, `AddComment`,
    /// `Acknowledge`, `Confirm`, `TimedShelve`, `OneShotShelve`, `Unshelve`, `Suppress`,
    /// `Unsuppress`, `RemoveFromService`, `PlaceInService`, `Respond` and their `2` variants
    /// with a comment) of a shared standard address space. The server does it at startup;
    /// `ConditionRefresh` / `ConditionRefresh2` need the subscriptions and are implemented by
    /// the server itself.
    ///
    /// The handlers take the write lock: like all the methods, they must be called without
    /// holding the address space lock.
    pub fn bind_condition_methods(space: &Arc<RwLock<AddressSpace>>) -> Result<(), AddressSpaceError> {
        let weak = Arc::downgrade(space);
        let methods: Vec<(MethodId, MethodHandler)> = vec![
            (
                MethodId::ConditionType_Enable,
                handler(&weak, |s, id, _, _| s.set_condition_enabled(id, true)),
            ),
            (
                MethodId::ConditionType_Disable,
                handler(&weak, |s, id, _, _| s.set_condition_enabled(id, false)),
            ),
            (
                MethodId::ConditionType_AddComment,
                handler(&weak, |s, id, user, a| {
                    s.add_condition_comment(id, &bytes(a, 0)?, &text(a, 1)?, user)
                }),
            ),
            (
                MethodId::AcknowledgeableConditionType_Acknowledge,
                handler(&weak, |s, id, user, a| {
                    s.acknowledge_condition(id, &bytes(a, 0)?, &text(a, 1)?, user)
                }),
            ),
            (
                MethodId::AcknowledgeableConditionType_Confirm,
                handler(&weak, |s, id, user, a| {
                    s.confirm_condition(id, &bytes(a, 0)?, &text(a, 1)?, user)
                }),
            ),
            (
                MethodId::ShelvedStateMachineType_TimedShelve,
                handler(&weak, |s, id, _, a| s.timed_shelve(id, duration(a, 0)?)),
            ),
            (
                MethodId::ShelvedStateMachineType_TimedShelve2,
                handler(&weak, |s, id, user, a| {
                    let ms = duration(a, 0)?;
                    s.with_comment(id, user, &text(a, 1)?, |s| s.timed_shelve(id, ms))
                }),
            ),
            (
                MethodId::ShelvedStateMachineType_OneShotShelve,
                handler(&weak, |s, id, _, _| s.one_shot_shelve(id)),
            ),
            (
                MethodId::ShelvedStateMachineType_OneShotShelve2,
                handler(&weak, |s, id, user, a| {
                    s.with_comment(id, user, &text(a, 0)?, |s| s.one_shot_shelve(id))
                }),
            ),
            (
                MethodId::ShelvedStateMachineType_Unshelve,
                handler(&weak, |s, id, _, _| s.unshelve(id)),
            ),
            (
                MethodId::ShelvedStateMachineType_Unshelve2,
                handler(&weak, |s, id, user, a| {
                    s.with_comment(id, user, &text(a, 0)?, |s| s.unshelve(id))
                }),
            ),
            (
                MethodId::AlarmConditionType_Suppress,
                handler(&weak, |s, id, _, _| s.set_alarm_suppressed(id, true)),
            ),
            (
                MethodId::AlarmConditionType_Suppress2,
                handler(&weak, |s, id, user, a| {
                    s.with_comment(id, user, &text(a, 0)?, |s| s.set_alarm_suppressed(id, true))
                }),
            ),
            (
                MethodId::AlarmConditionType_Unsuppress,
                handler(&weak, |s, id, _, _| s.set_alarm_suppressed(id, false)),
            ),
            (
                MethodId::AlarmConditionType_Unsuppress2,
                handler(&weak, |s, id, user, a| {
                    s.with_comment(id, user, &text(a, 0)?, |s| s.set_alarm_suppressed(id, false))
                }),
            ),
            (
                MethodId::AlarmConditionType_RemoveFromService,
                handler(&weak, |s, id, _, _| s.set_alarm_out_of_service(id, true)),
            ),
            (
                MethodId::AlarmConditionType_RemoveFromService2,
                handler(&weak, |s, id, user, a| {
                    s.with_comment(id, user, &text(a, 0)?, |s| s.set_alarm_out_of_service(id, true))
                }),
            ),
            (
                MethodId::AlarmConditionType_PlaceInService,
                handler(&weak, |s, id, _, _| s.set_alarm_out_of_service(id, false)),
            ),
            (
                MethodId::AlarmConditionType_PlaceInService2,
                handler(&weak, |s, id, user, a| {
                    s.with_comment(id, user, &text(a, 0)?, |s| s.set_alarm_out_of_service(id, false))
                }),
            ),
            (
                MethodId::DialogConditionType_Respond,
                handler(&weak, |s, id, user, a| {
                    s.respond_to_dialog(id, response(a)?, user)
                }),
            ),
            (
                MethodId::DialogConditionType_Respond2,
                handler(&weak, |s, id, user, a| {
                    let r = response(a)?;
                    s.with_comment(id, user, &text(a, 1)?, |s| s.respond_to_dialog(id, r, user))
                }),
            ),
        ];
        let mut s = space.write();
        for (id, h) in methods {
            let id = id.node_id();
            if s.contains(&id) {
                s.bind_method(&id, h)?;
            }
        }
        Ok(())
    }
}
