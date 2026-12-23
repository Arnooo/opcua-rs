//! Changing a subscription and its monitored items: ModifySubscription, SetPublishingMode,
//! ModifyMonitoredItems, SetMonitoringMode (node-opcua `ClientSubscription.modify`,
//! `setPublishingMode`, `ClientMonitoredItem.modify`, `setMonitoringMode`).
//!
//! The changes accepted by the server are remembered: a subscription recreated after a
//! reconnection keeps them.

use std::sync::atomic::Ordering;

use opcua_rs_types::{
    ModifyMonitoredItemsRequest, ModifySubscriptionRequest, MonitoredItemModifyRequest,
    MonitoredItemModifyResult, MonitoringMode, ServiceResponse, SetMonitoringModeRequest,
    SetPublishingModeRequest, StatusCode, TimestampsToReturn,
};

use super::{MonitoredItemRequest, Revised, Sink, Subscription, SubscriptionOptions};
use crate::error::{ClientError, ClientResult};
use crate::events::field_names;
use crate::stream::MonitoredItemHandle;

/// Items per request, below the usual server operation limits.
const ITEMS_PER_CALL: usize = 1000;

fn unexpected<T>() -> ClientResult<T> {
    Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE))
}

fn same_len<T>(v: Option<Vec<T>>, n: usize) -> ClientResult<Vec<T>> {
    let v = v.unwrap_or_default();
    if v.len() == n {
        Ok(v)
    } else {
        Err(ClientError::Status(StatusCode::BAD_UNEXPECTED_ERROR))
    }
}

impl Subscription {
    fn check_alive(&self) -> ClientResult<()> {
        if self.state.deleted.load(Ordering::SeqCst) {
            Err(ClientError::Closed)
        } else {
            Ok(())
        }
    }

    /// ModifySubscription: changes the publishing interval, lifetime, keep-alive count,
    /// notifications per publish and priority (`publishing_enabled` is changed by
    /// [`set_publishing_mode`](Self::set_publishing_mode) and ignored here). The revised values
    /// are then available on the subscription.
    pub async fn modify(&self, options: SubscriptionOptions) -> ClientResult<()> {
        self.check_alive()?;
        let request = ModifySubscriptionRequest {
            subscription_id: self.id(),
            requested_publishing_interval: options.publishing_interval.as_secs_f64() * 1000.0,
            requested_lifetime_count: options.lifetime_count,
            requested_max_keep_alive_count: options.max_keep_alive_count,
            max_notifications_per_publish: options.max_notifications_per_publish,
            priority: options.priority,
            ..Default::default()
        };
        let ServiceResponse::ModifySubscription(r) = self.session.send_request(request.into()).await? else {
            return unexpected();
        };
        *self.state.revised.lock() = Revised {
            publishing_interval: r.revised_publishing_interval,
            lifetime_count: r.revised_lifetime_count,
            max_keep_alive_count: r.revised_max_keep_alive_count,
        };
        let mut o = self.state.options.lock();
        *o = SubscriptionOptions {
            publishing_enabled: o.publishing_enabled,
            ..options
        };
        Ok(())
    }

    /// SetPublishingMode: enables or disables the notifications (keep-alives continue, the
    /// items go on sampling).
    pub async fn set_publishing_mode(&self, enabled: bool) -> ClientResult<()> {
        self.check_alive()?;
        let request = SetPublishingModeRequest {
            publishing_enabled: enabled,
            subscription_ids: Some(vec![self.id()]),
            ..Default::default()
        };
        let ServiceResponse::SetPublishingMode(r) = self.session.send_request(request.into()).await? else {
            return unexpected();
        };
        for status in same_len(r.results, 1)? {
            if status.is_bad() {
                return Err(ClientError::Status(status));
            }
        }
        self.state.options.lock().publishing_enabled = enabled;
        Ok(())
    }

    /// The items of `handles` with their server ids and requests; `Err(BadMonitoredItemIdInvalid)`
    /// if one is not an item of this subscription.
    fn known_items(
        &self,
        handles: &[MonitoredItemHandle],
    ) -> ClientResult<Vec<(MonitoredItemHandle, u32, MonitoredItemRequest)>> {
        let items = self.state.items.lock();
        handles
            .iter()
            .map(|h| {
                items
                    .get(&h.0)
                    .map(|e| (*h, e.server_id, e.request.clone()))
                    .ok_or(ClientError::Status(StatusCode::BAD_MONITORED_ITEM_ID_INVALID))
            })
            .collect()
    }

    /// ModifyMonitoredItems: `change` edits the sampling interval, queue size, discard policy
    /// and filter of each item (changes of the node, attribute, range and mode are ignored).
    /// One result per handle, in order. For event items, prefer changing the where clause only:
    /// events published while the select clauses change may be read with the wrong names.
    ///
    /// ```no_run
    /// # async fn demo(sub: opcua_rs_client::Subscription, items: opcua_rs_client::MonitoredItems)
    /// # -> Result<(), opcua_rs_client::ClientError> {
    /// sub.modify_items(&items.handles(), |i| i.queue_size = 10).await?;
    /// # Ok(()) }
    /// ```
    pub async fn modify_items(
        &self,
        handles: &[MonitoredItemHandle],
        change: impl Fn(&mut MonitoredItemRequest),
    ) -> ClientResult<Vec<MonitoredItemModifyResult>> {
        self.check_alive()?;
        let mut items = self.known_items(handles)?;
        for (_, _, request) in &mut items {
            let mut edited = request.clone();
            change(&mut edited);
            request.sampling_interval = edited.sampling_interval;
            request.queue_size = edited.queue_size;
            request.discard_oldest = edited.discard_oldest;
            request.filter = edited.filter;
            request.aggregate_filter = edited.aggregate_filter;
            if request.event_filter.is_some() && edited.event_filter.is_some() {
                request.event_filter = edited.event_filter;
            }
        }
        let mut results = Vec::with_capacity(items.len());
        for chunk in items.chunks(ITEMS_PER_CALL) {
            let request = ModifyMonitoredItemsRequest {
                subscription_id: self.id(),
                timestamps_to_return: TimestampsToReturn::Both,
                items_to_modify: Some(
                    chunk
                        .iter()
                        .map(|(h, id, r)| MonitoredItemModifyRequest {
                            monitored_item_id: *id,
                            requested_parameters: r.to_create_request(h.0).requested_parameters,
                        })
                        .collect(),
                ),
                ..Default::default()
            };
            let ServiceResponse::ModifyMonitoredItems(r) = self.session.send_request(request.into()).await?
            else {
                return unexpected();
            };
            let rs = same_len(r.results, chunk.len())?;
            let mut entries = self.state.items.lock();
            for ((h, _, request), r) in chunk.iter().zip(&rs) {
                if r.status_code.is_good()
                    && let Some(e) = entries.get_mut(&h.0)
                {
                    e.request = request.clone();
                    if let (Sink::Events(_, names), Some(f)) = (&mut e.sink, &request.event_filter) {
                        *names = field_names(f);
                    }
                }
            }
            results.extend(rs);
        }
        Ok(results)
    }

    /// SetMonitoringMode of several items. One result per handle, in order.
    pub async fn set_monitoring_mode(
        &self,
        handles: &[MonitoredItemHandle],
        mode: MonitoringMode,
    ) -> ClientResult<Vec<StatusCode>> {
        self.check_alive()?;
        let items = self.known_items(handles)?;
        let mut results = Vec::with_capacity(items.len());
        for chunk in items.chunks(ITEMS_PER_CALL) {
            let request = SetMonitoringModeRequest {
                subscription_id: self.id(),
                monitoring_mode: mode,
                monitored_item_ids: Some(chunk.iter().map(|(_, id, _)| *id).collect()),
                ..Default::default()
            };
            let ServiceResponse::SetMonitoringMode(r) = self.session.send_request(request.into()).await?
            else {
                return unexpected();
            };
            let rs = same_len(r.results, chunk.len())?;
            let mut entries = self.state.items.lock();
            for ((h, _, _), status) in chunk.iter().zip(&rs) {
                if status.is_good()
                    && let Some(e) = entries.get_mut(&h.0)
                {
                    e.request.monitoring_mode = mode;
                }
            }
            results.extend(rs);
        }
        Ok(results)
    }
}
