//! Methods of the conditions and alarms (Part 9; node-opcua `acknowledgeCondition`,
//! `confirmCondition`, `callConditionRefresh`...).
//!
//! The condition methods are called with the NodeIds they have on the standard types, which
//! servers must accept (Part 9 §5.7.3), also when they do not expose the condition instances.
//! A bad operation status becomes [`ClientError::Status`]: `BadEventIdUnknown`,
//! `BadConditionBranchAlreadyAcked`, `BadConditionDisabled`...

use std::time::Duration;

use opcua_rs_types::{ByteString, LocalizedText, MethodId, NodeId, ObjectTypeId, StatusCode, Variant};

use crate::error::{ClientError, ClientResult};
use crate::session::Session;
use crate::stream::MonitoredItemHandle;
use crate::subscription::Subscription;

impl Session {
    async fn call_condition(
        &self,
        object: &NodeId,
        method: impl Into<NodeId>,
        arguments: Vec<Variant>,
    ) -> ClientResult<()> {
        let r = self.call(object, &method.into(), arguments).await?;
        if r.status_code.is_bad() {
            return Err(ClientError::Status(r.status_code));
        }
        Ok(())
    }

    /// Acknowledges the state of a condition identified by an EventId
    /// ([`EventData::event_id`](crate::EventData::event_id)).
    pub async fn acknowledge(
        &self,
        condition: &NodeId,
        event_id: &ByteString,
        comment: impl Into<LocalizedText>,
    ) -> ClientResult<()> {
        let args = vec![Variant::from(event_id.clone()), Variant::from(comment.into())];
        self.call_condition(
            condition,
            MethodId::AcknowledgeableConditionType_Acknowledge,
            args,
        )
        .await
    }

    /// Confirms an acknowledged state of a condition.
    pub async fn confirm(
        &self,
        condition: &NodeId,
        event_id: &ByteString,
        comment: impl Into<LocalizedText>,
    ) -> ClientResult<()> {
        let args = vec![Variant::from(event_id.clone()), Variant::from(comment.into())];
        self.call_condition(condition, MethodId::AcknowledgeableConditionType_Confirm, args)
            .await
    }

    /// Adds a comment to the state of a condition.
    pub async fn add_comment(
        &self,
        condition: &NodeId,
        event_id: &ByteString,
        comment: impl Into<LocalizedText>,
    ) -> ClientResult<()> {
        let args = vec![Variant::from(event_id.clone()), Variant::from(comment.into())];
        self.call_condition(condition, MethodId::ConditionType_AddComment, args)
            .await
    }

    /// Enables a condition.
    pub async fn enable_condition(&self, condition: &NodeId) -> ClientResult<()> {
        self.call_condition(condition, MethodId::ConditionType_Enable, Vec::new())
            .await
    }

    /// Disables a condition: it raises no more events.
    pub async fn disable_condition(&self, condition: &NodeId) -> ClientResult<()> {
        self.call_condition(condition, MethodId::ConditionType_Disable, Vec::new())
            .await
    }

    /// The `ShelvingState` object of an alarm (`BadNoMatch` when it does not support
    /// shelving).
    async fn shelving_state(&self, alarm: &NodeId) -> ClientResult<NodeId> {
        self.translate_browse_path_from(alarm, ".ShelvingState").await
    }

    /// Shelves an alarm for `duration` (TimedShelve).
    pub async fn timed_shelve(&self, alarm: &NodeId, duration: Duration) -> ClientResult<()> {
        let object = self.shelving_state(alarm).await?;
        let args = vec![Variant::Double(duration.as_secs_f64() * 1000.0)];
        self.call_condition(&object, MethodId::ShelvedStateMachineType_TimedShelve, args)
            .await
    }

    /// Shelves an alarm until it becomes inactive (OneShotShelve).
    pub async fn one_shot_shelve(&self, alarm: &NodeId) -> ClientResult<()> {
        let object = self.shelving_state(alarm).await?;
        self.call_condition(
            &object,
            MethodId::ShelvedStateMachineType_OneShotShelve,
            Vec::new(),
        )
        .await
    }

    /// Ends the shelving of an alarm (Unshelve).
    pub async fn unshelve(&self, alarm: &NodeId) -> ClientResult<()> {
        let object = self.shelving_state(alarm).await?;
        self.call_condition(&object, MethodId::ShelvedStateMachineType_Unshelve, Vec::new())
            .await
    }

    /// Suppresses (`true`) or unsuppresses (`false`) an alarm.
    pub async fn suppress(&self, alarm: &NodeId, suppressed: bool) -> ClientResult<()> {
        let method = if suppressed {
            MethodId::AlarmConditionType_Suppress
        } else {
            MethodId::AlarmConditionType_Unsuppress
        };
        self.call_condition(alarm, method, Vec::new()).await
    }

    /// Answers an active dialog with the index of an option of its `ResponseOptionSet`.
    pub async fn respond(&self, dialog: &NodeId, response: i32) -> ClientResult<()> {
        let args = vec![Variant::Int32(response)];
        self.call_condition(dialog, MethodId::DialogConditionType_Respond, args)
            .await
    }
}

impl Subscription {
    /// ConditionRefresh: the event items of this subscription receive a RefreshStartEvent, the
    /// current state of the retained conditions and a RefreshEndEvent
    /// ([`EventData::is_refresh_start`](crate::EventData::is_refresh_start)).
    pub async fn condition_refresh(&self) -> ClientResult<()> {
        self.session()
            .call_condition(
                &ObjectTypeId::ConditionType.into(),
                MethodId::ConditionType_ConditionRefresh,
                vec![Variant::UInt32(self.id())],
            )
            .await
    }

    /// ConditionRefresh2: refreshes one monitored item.
    pub async fn condition_refresh_item(&self, item: MonitoredItemHandle) -> ClientResult<()> {
        let server_id = self
            .server_item_id(item)
            .ok_or(ClientError::Status(StatusCode::BAD_MONITORED_ITEM_ID_INVALID))?;
        self.session()
            .call_condition(
                &ObjectTypeId::ConditionType.into(),
                MethodId::ConditionType_ConditionRefresh2,
                vec![Variant::UInt32(self.id()), Variant::UInt32(server_id)],
            )
            .await
    }
}
