//! Event monitored items (EventNotifier attribute): filter, bounded queue, overflow event,
//! permission checks, ConditionRefresh.
//!
//! A subscription with event items owns one bounded [`EventReceiver`] of the address space
//! (the emitters never wait for the subscriptions). The subscription task drains it, checks
//! that the user may receive each event, then evaluates the where clause of the items. The
//! queues hold shared references to the events; the select clauses are evaluated when a
//! Publish response is built.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use opcua_rs_address_space::{
    AccessContext, AddressSpace, CompiledEventFilter, Event, EventDelivery, EventFields, EventFilterLimits,
    EventReceiver, FilterTarget,
};
use opcua_rs_types::{
    CallMethodRequest, CallMethodResult, DecodingOptions, EventFieldList, EventFilter, ExtensionObject,
    MethodId, MonitoringMode, NodeId, ObjectTypeId, PermissionType, StatusCode, UaStructure, Variant,
};

use super::{SubState, Subscription, SubscriptionEnv};
use crate::config::ServerLimits;
use crate::server::ServerInner;
use crate::session::Session;

/// Events waiting for the subscription task.
pub(crate) const EVENT_BACKLOG: usize = 4096;
/// Deliveries handled per turn of the subscription task.
const DELIVERIES_PER_TURN: usize = 64;
/// Filters evaluated without interruption (each one costs at most about 30 µs).
const EVALUATIONS_PER_STEP: usize = 256;
/// Queue size when the client asks for 0 (default) or 1 (minimum supported for events).
const DEFAULT_EVENT_QUEUE: u32 = 1000;
/// Event fields in one NotificationMessage: the remaining events go in the next message.
pub(crate) const MAX_FIELDS_PER_MESSAGE: usize = 100_000;

/// Bounds of the client filters.
pub(crate) fn filter_limits() -> EventFilterLimits {
    EventFilterLimits {
        // evaluated on the runtime threads, for each event and item
        max_evaluation_cost: 10_000,
        ..Default::default()
    }
}

/// Validates the filter of an event item. The result is returned to the client in both cases.
pub(crate) fn compile_filter(
    space: &AddressSpace,
    filter: &ExtensionObject,
    options: &DecodingOptions,
) -> Result<(CompiledEventFilter, ExtensionObject), (StatusCode, ExtensionObject)> {
    if filter.type_id != EventFilter::binary_encoding_id() {
        return Err((StatusCode::BAD_FILTER_NOT_ALLOWED, ExtensionObject::null()));
    }
    let filter: EventFilter = filter.decode_inner(options).map_err(|_| {
        (
            StatusCode::BAD_MONITORED_ITEM_FILTER_INVALID,
            ExtensionObject::null(),
        )
    })?;
    let c = CompiledEventFilter::compile(space, &filter, &filter_limits(), options);
    let result = ExtensionObject::from_value(c.result);
    match c.filter {
        Ok(f) => Ok((f, result)),
        Err(s) => Err((s, result)),
    }
}

/// Checks that a node can be monitored for events by the user.
pub(crate) fn check_notifier(
    space: &AddressSpace,
    node: &NodeId,
    ctx: &AccessContext,
) -> Result<(), StatusCode> {
    match space.accepts_event_subscriptions(node) {
        None => Err(StatusCode::BAD_ATTRIBUTE_ID_INVALID),
        Some(false) => Err(StatusCode::BAD_NOT_SUPPORTED),
        Some(true) => {
            space.check_permission(node, ctx, PermissionType::RECEIVE_EVENTS)?;
            space.check_channel_access(node, ctx, false)
        }
    }
}

/// Revised queue size of an event item.
pub(crate) fn revise_event_queue(limits: &ServerLimits, requested: u32) -> usize {
    let max = limits.max_queue_size.max(1);
    let n = if requested <= 1 {
        DEFAULT_EVENT_QUEUE.min(max)
    } else {
        requested.min(max)
    };
    usize::try_from(n).unwrap_or(1)
}

/// Event part of a monitored item.
#[derive(Debug)]
pub(crate) struct EventItem {
    pub filter: CompiledEventFilter,
    queue: VecDeque<Arc<Event>>,
    /// Events up to this one were raised before the creation of the item.
    from_sequence: u64,
    /// EventQueueOverflowEvent, reported in addition to the queue; first when `true` (oldest
    /// events discarded), last otherwise.
    overflow: Option<(Arc<Event>, bool)>,
}

impl EventItem {
    pub fn new(filter: CompiledEventFilter, from_sequence: u64) -> Self {
        Self {
            filter,
            queue: VecDeque::new(),
            from_sequence,
            overflow: None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty() && self.overflow.is_none()
    }

    pub fn len(&self) -> usize {
        self.queue.len() + usize::from(self.overflow.is_some())
    }

    pub fn clear(&mut self) {
        self.queue.clear();
        self.overflow = None;
    }

    /// Queues an event; the first one discarded is replaced by `overflow` (Part 4 §5.13.1.5).
    fn push(&mut self, event: Arc<Event>, size: usize, discard_oldest: bool, overflow: Option<&Arc<Event>>) {
        if self.queue.len() >= size.max(1) {
            if discard_oldest {
                self.queue.pop_front();
            } else {
                self.queue.pop_back();
            }
            self.set_overflow(discard_oldest, overflow);
        }
        self.queue.push_back(event);
    }

    fn set_overflow(&mut self, first: bool, overflow: Option<&Arc<Event>>) {
        if self.overflow.is_none() {
            self.overflow = overflow.map(|o| (o.clone(), first));
        }
    }

    pub fn truncate(&mut self, size: usize, discard_oldest: bool) {
        while self.queue.len() > size.max(1) {
            if discard_oldest {
                self.queue.pop_front();
            } else {
                self.queue.pop_back();
            }
        }
    }

    /// The next event to report.
    fn pop(&mut self) -> Option<Arc<Event>> {
        let overflow_first = matches!(self.overflow, Some((_, true)));
        if !overflow_first && let Some(e) = self.queue.pop_front() {
            return Some(e);
        }
        self.overflow.take().map(|(e, _)| e)
    }

    /// The fields of the next event to report.
    pub fn next_fields(&mut self, client_handle: u32) -> Option<EventFieldList> {
        let event = self.pop()?;
        Some(EventFieldList {
            client_handle,
            event_fields: Some(self.filter.select(&*event)),
        })
    }
}

/// `true` when the user may receive this event: `ReceiveEvents` permission and
/// AccessRestrictions of the source, the event type and the condition. Audit events reveal user
/// names and written values: SecurityAdmin over an encrypted channel only.
pub(crate) fn may_receive(space: &AddressSpace, ctx: &AccessContext, event: &Event) -> bool {
    if event.bypasses_where_clause() {
        return true;
    }
    let allowed = |id: &NodeId| {
        space.has_permission(id, ctx, PermissionType::RECEIVE_EVENTS)
            && space.check_channel_access(id, ctx, false).is_ok()
    };
    if !allowed(event.source_node()) || !allowed(event.event_type()) {
        return false;
    }
    if event.condition_id().is_some_and(|c| !allowed(c)) {
        return false;
    }
    !event.is_of_type(&ObjectTypeId::AuditEventType.node_id())
        || (space.is_security_admin(ctx) && ctx.channel.is_none_or(|c| c.encrypted))
}

impl SubState {
    fn has_event_items(&self) -> bool {
        self.items.values().any(|i| i.event.is_some())
    }

    /// Nodes of the event items.
    fn event_nodes(&self) -> HashSet<NodeId> {
        self.items
            .values()
            .filter(|i| i.event.is_some())
            .map(|i| i.node_id.clone())
            .collect()
    }

    /// Drops every event received for the previous user: queued, waiting in the receiver, or
    /// being checked by [`deliver`].
    pub fn forget_events(&mut self) {
        for e in self.items.values_mut().filter_map(|i| i.event.as_mut()) {
            e.clear();
        }
        if let Some(rx) = &self.events {
            rx.drain(usize::MAX);
            self.events_dropped = rx.dropped();
        }
        self.events_epoch = self.events_epoch.wrapping_add(1);
    }

    /// Forgets the receiver when the last event item is gone.
    pub fn release_events(&mut self) {
        if self.events.is_some() && !self.has_event_items() {
            self.events = None;
        }
    }
}

/// Moves the events received by a subscription to the queues of its items.
///
/// The permissions are checked without holding the subscription lock. When the access context
/// changes meanwhile, they are checked again with the new one; when the user changed, the
/// events are dropped.
///
/// The filters are evaluated by steps of [`EVALUATIONS_PER_STEP`]: the other tasks run in between,
/// and the lock of the subscription is released.
pub(crate) async fn deliver(sub: &Subscription, env: &SubscriptionEnv) {
    let (deliveries, mut lost, may_overflow, forget_epoch, items) = {
        let mut st = sub.state.lock();
        st.release_events();
        let Some(rx) = st.events.clone() else { return };
        let deliveries = rx.drain(DELIVERIES_PER_TURN);
        let dropped = rx.dropped();
        let lost = dropped != st.events_dropped;
        st.events_dropped = dropped;
        let incoming: usize = deliveries
            .iter()
            .map(|d| match d {
                EventDelivery::Refresh { events, .. } => events.len(),
                _ => 1,
            })
            .sum();
        let may_overflow = lost
            || st.items.values().any(|i| {
                i.event
                    .as_ref()
                    .is_some_and(|e| e.queue.len() + incoming > i.queue_size)
            });
        let items = st.items.values().filter(|i| i.event.is_some()).count();
        (deliveries, lost, may_overflow, st.events_epoch, items)
    };
    if deliveries.is_empty() && !lost {
        return;
    }
    // one event each
    let deliveries: Vec<EventDelivery> = deliveries
        .into_iter()
        .flat_map(|d| match d {
            EventDelivery::Refresh { tag, events } => events
                .into_iter()
                .map(|e| EventDelivery::Refresh { tag, events: vec![e] })
                .collect(),
            d => vec![d],
        })
        .collect();
    let step = (EVALUATIONS_PER_STEP / items.max(1)).max(1);
    let mut rest = deliveries.as_slice();
    loop {
        let (now, later) = rest.split_at(step.min(rest.len()));
        let (ctx, epoch, nodes) = {
            let st = sub.state.lock();
            (st.access.clone(), st.access_epoch, st.event_nodes())
        };
        let checked = check_deliveries(&env.address_space.read(), &ctx, now, nodes, may_overflow);
        {
            let mut st = sub.state.lock();
            if st.events_epoch != forget_epoch {
                return;
            }
            if st.access_epoch != epoch {
                continue;
            }
            enqueue(&mut st, &checked, lost);
        }
        lost = false;
        rest = later;
        if rest.is_empty() {
            return;
        }
        tokio::task::yield_now().await;
    }
}

/// Deliveries the user may receive.
struct Checked {
    deliveries: Vec<EventDelivery>,
    /// Monitored nodes the user may still observe.
    nodes: HashSet<NodeId>,
    overflow: Option<Arc<Event>>,
}

fn check_deliveries(
    space: &AddressSpace,
    ctx: &AccessContext,
    deliveries: &[EventDelivery],
    mut nodes: HashSet<NodeId>,
    may_overflow: bool,
) -> Checked {
    nodes.retain(|n| check_notifier(space, n, ctx).is_ok());
    let deliveries = deliveries
        .iter()
        .filter_map(|d| match d {
            EventDelivery::Event(e) => may_receive(space, ctx, e).then(|| d.clone()),
            EventDelivery::Refresh { tag, events } => Some(EventDelivery::Refresh {
                tag: *tag,
                events: events
                    .iter()
                    .filter(|e| may_receive(space, ctx, e))
                    .cloned()
                    .collect(),
            }),
            _ => None,
        })
        .collect();
    let overflow = may_overflow.then(|| {
        space.build_system_event(
            &ObjectTypeId::EventQueueOverflowEventType.node_id(),
            EventFields::new().message("Event queue overflow: events were lost"),
        )
    });
    Checked {
        deliveries,
        nodes,
        overflow: overflow.and_then(Result::ok),
    }
}

fn enqueue(st: &mut SubState, checked: &Checked, lost: bool) {
    let overflow = checked.overflow.as_ref();
    for item in st.items.values_mut() {
        let (id, size, discard_oldest) = (item.id, item.queue_size, item.discard_oldest);
        let Some(events) = item.event.as_mut() else {
            continue;
        };
        if item.mode == MonitoringMode::Disabled || !checked.nodes.contains(&item.node_id) {
            continue;
        }
        if lost {
            events.set_overflow(true, overflow);
        }
        for d in &checked.deliveries {
            match d {
                EventDelivery::Event(e) => {
                    if e.sequence() > events.from_sequence
                        && e.is_notified_by(&item.node_id)
                        && events.filter.matches(&**e)
                    {
                        events.push(e.clone(), size, discard_oldest, overflow);
                    }
                }
                EventDelivery::Refresh { tag, events: list } => {
                    if tag.is_some_and(|t| t != id) {
                        continue;
                    }
                    for e in list {
                        if e.bypasses_where_clause()
                            || (e.is_notified_by(&item.node_id) && events.filter.matches(&**e))
                        {
                            events.push(e.clone(), size, discard_oldest, overflow);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// Drops the queued events that the new access context may not receive any more. `epoch`: the
/// change of context being applied; a later one does its own check.
pub(crate) fn recheck(sub: &Subscription, env: &SubscriptionEnv, ctx: &AccessContext, epoch: u64) {
    let (queued, mut nodes) = {
        let st = sub.state.lock();
        let queued: HashMap<*const Event, Arc<Event>> = st
            .items
            .values()
            .filter_map(|i| i.event.as_ref())
            .flat_map(|e| e.queue.iter())
            .map(|e| (Arc::as_ptr(e), e.clone()))
            .collect();
        (queued, st.event_nodes())
    };
    if queued.is_empty() {
        return;
    }
    let denied: HashSet<*const Event> = {
        let space = env.address_space.read();
        nodes.retain(|n| check_notifier(&space, n, ctx).is_ok());
        queued
            .iter()
            .filter(|(_, e)| !may_receive(&space, ctx, e))
            .map(|(p, _)| *p)
            .collect()
    };
    let mut st = sub.state.lock();
    if st.access_epoch != epoch {
        return;
    }
    for item in st.items.values_mut() {
        let allowed = nodes.contains(&item.node_id);
        if let Some(events) = &mut item.event {
            if allowed {
                events.queue.retain(|e| !denied.contains(&Arc::as_ptr(e)));
            } else {
                events.clear();
            }
        }
    }
}

/// Starts receiving events for a subscription (before its first event item is created).
pub(crate) fn subscribe(sub: &Subscription, env: &SubscriptionEnv) -> Arc<EventReceiver> {
    if let Some(rx) = &sub.state.lock().events {
        return rx.clone();
    }
    let rx = Arc::new(env.address_space.read().subscribe_events(EVENT_BACKLOG));
    let mut st = sub.state.lock();
    if st.events.is_none() {
        st.events = Some(rx.clone());
        st.events_dropped = 0;
    }
    st.events.clone().unwrap_or(rx)
}

/// ConditionRefresh and ConditionRefresh2 (Part 9 §5.5.7, §5.5.8): only the requesting
/// subscription (or monitored item) receives the refresh. `None` for other methods.
pub(crate) fn condition_refresh(
    inner: &ServerInner,
    session: &Session,
    m: &CallMethodRequest,
) -> Option<CallMethodResult> {
    let one = m.method_id == MethodId::ConditionType_ConditionRefresh2;
    if !(one || m.method_id == MethodId::ConditionType_ConditionRefresh)
        || m.object_id != ObjectTypeId::ConditionType
    {
        return None;
    }
    let status = |status_code| CallMethodResult {
        status_code,
        ..Default::default()
    };
    let args = m.input_arguments.as_deref().unwrap_or(&[]);
    let expected = if one { 2 } else { 1 };
    if args.len() != expected {
        return Some(status(if args.len() < expected {
            StatusCode::BAD_ARGUMENTS_MISSING
        } else {
            StatusCode::BAD_TOO_MANY_ARGUMENTS
        }));
    }
    let checks: Vec<StatusCode> = args
        .iter()
        .map(|a| match a {
            Variant::UInt32(_) => StatusCode::GOOD,
            _ => StatusCode::BAD_TYPE_MISMATCH,
        })
        .collect();
    let (Some(Variant::UInt32(subscription)), true) = (args.first(), checks.iter().all(|s| s.is_good()))
    else {
        return Some(CallMethodResult {
            status_code: StatusCode::BAD_INVALID_ARGUMENT,
            input_argument_results: Some(checks),
            ..Default::default()
        });
    };
    let Some(sub) = session.subscriptions.get(*subscription) else {
        return Some(status(StatusCode::BAD_SUBSCRIPTION_ID_INVALID));
    };
    let tag = match args.get(1) {
        Some(Variant::UInt32(item)) => Some(*item),
        _ => None,
    };
    let rx = {
        let st = sub.state.lock();
        if let Some(item) = tag
            && !st.items.get(&item).is_some_and(|i| i.event.is_some())
        {
            return Some(status(StatusCode::BAD_MONITORED_ITEM_ID_INVALID));
        }
        st.has_event_items().then(|| st.events.clone()).flatten()
    };
    let result = {
        let space = inner.address_space.read();
        let ctx = session.access();
        let denied = [&m.object_id, &m.method_id]
            .into_iter()
            .any(|id| !space.has_permission(id, &ctx, PermissionType::CALL));
        match rx {
            _ if denied => Err(StatusCode::BAD_USER_ACCESS_DENIED),
            Some(rx) => space.condition_refresh(&rx, tag).map(|_| ()),
            // no event item: nothing to refresh
            None => Ok(()),
        }
    };
    Some(match result {
        Ok(()) => CallMethodResult {
            status_code: StatusCode::GOOD,
            input_argument_results: Some(checks),
            output_arguments: Some(vec![]),
            ..Default::default()
        },
        Err(s) => status(s),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use opcua_rs_types::{AttributeId, ContentFilter, ObjectId, SimpleAttributeOperand, UaString};

    fn setup() -> (AddressSpace, EventItem) {
        let space = AddressSpace::new_standard().unwrap();
        let filter = EventFilter {
            select_clauses: Some(vec![SimpleAttributeOperand {
                type_definition_id: ObjectTypeId::BaseEventType.into(),
                browse_path: Some(vec!["Severity".into()]),
                attribute_id: AttributeId::Value.as_u32(),
                index_range: UaString::null(),
            }]),
            where_clause: ContentFilter::default(),
        };
        let (filter, _) = compile_filter(
            &space,
            &ExtensionObject::from_value(filter),
            &DecodingOptions::default(),
        )
        .unwrap();
        (space, EventItem::new(filter, 0))
    }

    fn event(space: &AddressSpace, severity: u16) -> Arc<Event> {
        space
            .raise_event(
                &ObjectId::Server.into(),
                &ObjectTypeId::BaseEventType.into(),
                EventFields::new().severity(severity),
            )
            .unwrap()
    }

    fn drain(item: &mut EventItem) -> Vec<Variant> {
        std::iter::from_fn(|| item.next_fields(1))
            .filter_map(|e| e.event_fields?.into_iter().next())
            .collect()
    }

    #[test]
    fn overflow_event_position() {
        for (discard_oldest, expected) in [(true, [999u16, 4, 5]), (false, [1, 5, 999])] {
            let (space, mut item) = setup();
            let overflow = event(&space, 999);
            for s in 1..=5 {
                item.push(event(&space, s), 2, discard_oldest, Some(&overflow));
            }
            assert_eq!(drain(&mut item), expected.map(Variant::UInt16));
            assert!(item.is_empty());
        }
    }

    #[test]
    fn queue_sizes() {
        let l = ServerLimits::default();
        assert_eq!(revise_event_queue(&l, 0), 1000);
        assert_eq!(revise_event_queue(&l, 1), 1000);
        assert_eq!(revise_event_queue(&l, 5), 5);
        assert_eq!(revise_event_queue(&l, u32::MAX), 1000);
    }

    #[test]
    fn audit_events_are_for_administrators() {
        let space = AddressSpace::new_standard().unwrap();
        let e = space
            .raise_event(
                &ObjectId::Server.into(),
                &ObjectTypeId::AuditSessionEventType.into(),
                EventFields::new(),
            )
            .unwrap();
        assert!(!may_receive(&space, &AccessContext::anonymous(), &e));
        assert!(may_receive(&space, &AccessContext::admin(), &e));
    }
}
