//! Subscription and MonitoredItem service sets.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use opcua_rs_address_space::{AccessContext, AddressSpace, CompiledEventFilter, IndexRange};
use opcua_rs_crypto::Certificate;
use opcua_rs_types::{
    AttributeId, BinaryEncode, CreateMonitoredItemsRequest, CreateMonitoredItemsResponse,
    CreateSubscriptionRequest, CreateSubscriptionResponse, DataTypeId, DataValue, DateTime,
    DeleteMonitoredItemsRequest, DeleteMonitoredItemsResponse, DeleteSubscriptionsRequest,
    DeleteSubscriptionsResponse, DiagnosticInfo, ExtensionObject, MemoryReservation,
    ModifyMonitoredItemsRequest, ModifyMonitoredItemsResponse, ModifySubscriptionRequest,
    ModifySubscriptionResponse, MonitoredItemCreateRequest, MonitoredItemCreateResult,
    MonitoredItemModifyResult, MonitoringMode, MonitoringParameters, NodeClass, NodeId, NotificationMessage,
    PublishRequest, QualifiedName, Range, ReferenceTypeId, RepublishRequest, RepublishResponse,
    ResponseHeader, ServiceResponse, SetMonitoringModeRequest, SetMonitoringModeResponse,
    SetPublishingModeRequest, SetPublishingModeResponse, SetTriggeringRequest, SetTriggeringResponse,
    StatusChangeNotification, StatusCode, TimestampsToReturn, TransferResult, TransferSubscriptionsRequest,
    TransferSubscriptionsResponse, Variant,
};
use tokio::sync::{oneshot, watch};

use super::attribute::index_range;
use super::{check_count, fault};
use crate::auth::SessionIdentity;
use crate::server::{Connection, ServerInner};
use crate::session::Session;
use crate::subscription::aggregate::{AggregateContext, AggregateItem, is_aggregate_filter};
use crate::subscription::events::{self, EventItem};
use crate::subscription::item::{ItemFilter, ItemSource, MonitoredItem, parse_filter};
use crate::subscription::{
    PendingPublish, Subscription, SubscriptionParams, WatchRegistration, next_generation,
};

/// Items prepared per lock acquisition: compiling an event filter may take some ms.
const LOCK_BATCH: usize = 16;

// ------------------------------------------------------------------ subscriptions

/// CreateSubscription.
pub(crate) fn create_subscription(
    inner: &ServerInner,
    session: &Session,
    r: &CreateSubscriptionRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    let l = &inner.config.limits;
    if session.subscriptions.count() >= l.max_subscriptions_per_session
        || !inner.metrics.try_add_subscription(l.max_subscriptions)
    {
        return fault(h, StatusCode::BAD_TOO_MANY_SUBSCRIPTIONS);
    }
    let params = SubscriptionParams::revise(
        l,
        r.requested_publishing_interval,
        r.requested_lifetime_count,
        r.requested_max_keep_alive_count,
        r.max_notifications_per_publish,
        r.publishing_enabled,
        r.priority,
    );
    let id = inner.next_subscription_id.fetch_add(1, Ordering::Relaxed);
    let sub = Subscription::start(id, params, session.access(), &session.subscriptions, &inner.env);
    if let Err(status) = session
        .subscriptions
        .insert(&sub, l.max_subscriptions_per_session)
    {
        sub.stop(&inner.env);
        return fault(h, status);
    }
    // the roles or the user may have changed since the context was read
    session.propagate_access(&inner.env, false);
    tracing::debug!(
        subscription_id = id,
        interval_ms = params.interval_ms(),
        lifetime = params.lifetime_count,
        keep_alive = params.max_keep_alive_count,
        "subscription created"
    );
    CreateSubscriptionResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        subscription_id: id,
        revised_publishing_interval: params.interval_ms(),
        revised_lifetime_count: params.lifetime_count,
        revised_max_keep_alive_count: params.max_keep_alive_count,
    }
    .into()
}

/// ModifySubscription.
pub(crate) fn modify_subscription(
    inner: &ServerInner,
    session: &Session,
    r: &ModifySubscriptionRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    let Some(sub) = session.subscriptions.get(r.subscription_id) else {
        return fault(h, StatusCode::BAD_SUBSCRIPTION_ID_INVALID);
    };
    let params = {
        let mut st = sub.state.lock();
        let params = SubscriptionParams::revise(
            &inner.config.limits,
            r.requested_publishing_interval,
            r.requested_lifetime_count,
            r.requested_max_keep_alive_count,
            r.max_notifications_per_publish,
            st.params.publishing_enabled,
            r.priority,
        );
        st.params = params;
        st.params_version += 1;
        params
    };
    sub.counters.modify.add(1);
    sub.wake();
    ModifySubscriptionResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        revised_publishing_interval: params.interval_ms(),
        revised_lifetime_count: params.lifetime_count,
        revised_max_keep_alive_count: params.max_keep_alive_count,
    }
    .into()
}

/// SetPublishingMode.
pub(crate) fn set_publishing_mode(session: &Session, r: &SetPublishingModeRequest) -> ServiceResponse {
    let h = &r.request_header;
    let ids = r.subscription_ids.as_deref().unwrap_or(&[]);
    if ids.is_empty() {
        return fault(h, StatusCode::BAD_NOTHING_TO_DO);
    }
    let results = ids
        .iter()
        .map(|id| match session.subscriptions.get(*id) {
            Some(sub) => {
                sub.state.lock().params.publishing_enabled = r.publishing_enabled;
                if r.publishing_enabled {
                    sub.counters.enable.add(1);
                } else {
                    sub.counters.disable.add(1);
                }
                sub.wake();
                StatusCode::GOOD
            }
            None => StatusCode::BAD_SUBSCRIPTION_ID_INVALID,
        })
        .collect();
    SetPublishingModeResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}

/// DeleteSubscriptions. Pending Publish requests are answered `BadNoSubscription` when the
/// last subscription is deleted.
pub(crate) async fn delete_subscriptions(
    inner: &ServerInner,
    session: &Session,
    r: &DeleteSubscriptionsRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    let ids = r.subscription_ids.as_deref().unwrap_or(&[]);
    if let Err(s) = check_count(ids.len(), 0) {
        return fault(h, s);
    }
    let results: Vec<StatusCode> = ids
        .iter()
        .map(|id| {
            if session.subscriptions.delete(*id, &inner.env) {
                StatusCode::GOOD
            } else {
                StatusCode::BAD_SUBSCRIPTION_ID_INVALID
            }
        })
        .collect();
    if session.subscriptions.count() == 0 {
        for p in session.subscriptions.queue.drain() {
            p.fail(StatusCode::BAD_NO_SUBSCRIPTION).await;
        }
    }
    DeleteSubscriptionsResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}

/// A subscription can be taken over by the same user only. Anonymous users are all the same
/// user: the client application must then be the same too (certificate and application URI).
fn may_transfer(source: &Session, target: &Session, identity: Option<&SessionIdentity>) -> bool {
    if identity.is_none() || source.state.lock().identity.as_ref() != identity {
        return false;
    }
    identity != Some(&SessionIdentity::Anonymous)
        || (source.client.description.application_uri == target.client.description.application_uri
            && source.client_certificate.as_ref().map(Certificate::as_der)
                == target.client_certificate.as_ref().map(Certificate::as_der))
}

/// `true` when `new` has the roles and the channel protection of `old`: the same user may have
/// less of them with another application or on another endpoint.
fn keeps_rights(old: &AccessContext, new: &AccessContext) -> bool {
    let roles = |c: &AccessContext| c.roles.clone().unwrap_or_default();
    let new_roles = roles(new);
    !crate::access::is_weaker(new.channel, old.channel)
        && (new.user_is_admin || !old.user_is_admin)
        && roles(old).iter().all(|r| new_roles.contains(r))
}

/// TransferSubscriptions: moves subscriptions of another session of the same user to this
/// session; the old session gets a `StatusChangeNotification(GoodSubscriptionTransferred)`.
pub(crate) async fn transfer_subscriptions(
    inner: &ServerInner,
    session: &Session,
    r: &TransferSubscriptionsRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    let ids = r.subscription_ids.as_deref().unwrap_or(&[]);
    if let Err(s) = check_count(ids.len(), inner.config.limits.max_subscriptions_per_session) {
        return fault(h, s);
    }
    let identity = session.state.lock().identity.clone();
    let access = session.access();
    let mut results = Vec::with_capacity(ids.len());
    for id in ids {
        let source = inner
            .sessions
            .all()
            .into_iter()
            .find(|s| s.subscriptions.get(*id).is_some());
        let Some(source) = source else {
            results.push(TransferResult {
                status_code: StatusCode::BAD_SUBSCRIPTION_ID_INVALID,
                available_sequence_numbers: None,
            });
            continue;
        };
        if !may_transfer(&source, session, identity.as_ref()) {
            results.push(TransferResult {
                status_code: StatusCode::BAD_USER_ACCESS_DENIED,
                available_sequence_numbers: None,
            });
            continue;
        }
        let own = std::ptr::eq(Arc::as_ptr(&source), session);
        if !own && session.subscriptions.count() >= inner.config.limits.max_subscriptions_per_session {
            results.push(TransferResult {
                status_code: StatusCode::BAD_TOO_MANY_SUBSCRIPTIONS,
                available_sequence_numbers: None,
            });
            continue;
        }
        let moved = if own {
            session.subscriptions.get(*id)
        } else {
            let sub = source.subscriptions.subscriptions.lock().remove(id);
            let max = inner.config.limits.max_subscriptions_per_session;
            if let Some(sub) = &sub
                && let Err(status) = session.subscriptions.insert(sub, max)
            {
                // filled or closed meanwhile: back to the other session
                if source.subscriptions.insert(sub, usize::MAX).is_err() {
                    sub.stop(&inner.env);
                }
                results.push(TransferResult {
                    status_code: status,
                    available_sequence_numbers: None,
                });
                continue;
            }
            if let Some(sub) = &sub {
                // before the first Publish of this session can take a value read with the rights
                // of the other one
                let forget = !keeps_rights(&sub.state.lock().access, &access);
                sub.set_access(&inner.env, access.clone(), forget);
                sub.set_owner(&session.subscriptions);
                let seq = sub.state.lock().next_sequence_number();
                source.subscriptions.queue.push_ready(
                    *id,
                    NotificationMessage {
                        sequence_number: seq,
                        publish_time: DateTime::now(),
                        notification_data: Some(vec![ExtensionObject::from_value(
                            StatusChangeNotification {
                                status: StatusCode::GOOD_SUBSCRIPTION_TRANSFERRED,
                                diagnostic_info: DiagnosticInfo::null(),
                            },
                        )]),
                    },
                );
                // the client of the other session may not read its channel
                let subscriptions = source.subscriptions.clone();
                tokio::spawn(async move { subscriptions.flush_ready().await });
            }
            sub
        };
        let Some(sub) = moved else {
            results.push(TransferResult {
                status_code: StatusCode::BAD_SUBSCRIPTION_ID_INVALID,
                available_sequence_numbers: None,
            });
            continue;
        };
        sub.counters.transfer_request.add(1);
        let same_client =
            source.client.description.application_uri == session.client.description.application_uri;
        if same_client {
            sub.counters.transferred_to_same_client.add(1);
        } else {
            sub.counters.transferred_to_alt_client.add(1);
        }
        // the rights of this session may have changed meanwhile
        session.propagate_access(&inner.env, false);
        let available = {
            let mut st = sub.state.lock();
            if r.send_initial_values {
                for item in st.items.values_mut() {
                    item.resend_last();
                }
            }
            st.available_sequence_numbers()
        };
        sub.wake();
        results.push(TransferResult {
            status_code: StatusCode::GOOD,
            available_sequence_numbers: Some(available),
        });
    }
    TransferSubscriptionsResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}

/// Publish: acknowledgements, then queue the request (answered by a subscription), or
/// answer at once (message of an expired subscription, no subscription).
pub(crate) async fn publish(
    inner: &ServerInner,
    session: &Session,
    conn: &Connection,
    request_id: u32,
    r: PublishRequest,
) -> Option<ServiceResponse> {
    let h = &r.request_header;
    let subs = &session.subscriptions;
    let results = r.subscription_acknowledgements.as_ref().map(|acks| {
        acks.iter()
            .map(|a| match subs.get(a.subscription_id) {
                Some(s) => s.state.lock().acknowledge(a.sequence_number),
                None => StatusCode::BAD_SUBSCRIPTION_ID_INVALID,
            })
            .collect::<Vec<_>>()
    });
    for sub in subs.all() {
        sub.counters.publish_request.add(1);
    }
    let deadline = (h.timeout_hint > 0)
        .then(|| tokio::time::Instant::now() + std::time::Duration::from_millis(u64::from(h.timeout_hint)));
    let pending = PendingPublish {
        request_id,
        request_handle: h.request_handle,
        deadline,
        results,
        sender: conn.sender.clone(),
    };
    if let Some((id, message)) = subs.queue.pop_ready() {
        let none = MemoryReservation::none();
        pending.deliver(id, Vec::new(), false, message, none).await;
        return None;
    }
    if subs.count() == 0 {
        return Some(fault(h, StatusCode::BAD_NO_SUBSCRIPTION));
    }
    let evicted = subs
        .queue
        .push(pending, inner.config.limits.max_pending_publish_per_session);
    for p in evicted {
        p.fail(StatusCode::BAD_TOO_MANY_PUBLISH_REQUESTS).await;
    }
    None
}

/// Republish.
pub(crate) fn republish(session: &Session, r: &RepublishRequest) -> ServiceResponse {
    let h = &r.request_header;
    let Some(sub) = session.subscriptions.get(r.subscription_id) else {
        return fault(h, StatusCode::BAD_SUBSCRIPTION_ID_INVALID);
    };
    let message = sub.state.lock().republish(r.retransmit_sequence_number);
    sub.counters.republish_request.add(1);
    if message.is_some() {
        sub.counters.republish_message.add(1);
    }
    match message {
        Some(notification_message) => RepublishResponse {
            response_header: ResponseHeader::new(h, StatusCode::GOOD),
            notification_message,
        }
        .into(),
        None => fault(h, StatusCode::BAD_MESSAGE_NOT_AVAILABLE),
    }
}

// ------------------------------------------------------------------ monitored items

/// What the address space tells about a monitored node.
struct NodeInfo {
    is_numeric: bool,
    eu_range: Option<Range>,
    min_sampling: f64,
    bound: bool,
    is_variable: bool,
}

fn node_info(space: &AddressSpace, id: &NodeId, inner: &ServerInner) -> Option<NodeInfo> {
    let node = space.find_node(id)?;
    let var = node.as_variable();
    let is_numeric = var.is_some_and(|v| space.is_subtype_of(&v.data_type, &DataTypeId::Number.into()));
    // 0:EURange; also accepted in another namespace (properties added by a namespace builder)
    let eu_range = space
        .find_child(id, &QualifiedName::new(0, "EURange"))
        .or_else(|| {
            node.forward_targets(ReferenceTypeId::HasProperty.into())
                .find(|t| {
                    space
                        .find_node(t)
                        .is_some_and(|n| n.browse_name.name.as_str() == "EURange")
                })
        })
        .and_then(|c| space.current_value(c))
        .and_then(|dv| match dv.value {
            Some(Variant::ExtensionObject(eo)) => eo.decode_inner::<Range>(&inner.decoding).ok(),
            _ => None,
        });
    Some(NodeInfo {
        is_numeric,
        eu_range,
        min_sampling: var.map_or(0.0, |v| v.minimum_sampling_interval),
        bound: node.is_bound(),
        is_variable: node.node_class() == NodeClass::Variable,
    })
}

fn revise_sampling(inner: &ServerInner, requested: f64, publishing_ms: f64, node_min: f64) -> f64 {
    let l = &inner.config.limits;
    let limit_min = l.min_sampling_interval.as_secs_f64() * 1000.0;
    let limit_max = (l.max_sampling_interval.as_secs_f64() * 1000.0).max(limit_min);
    // the node's MinimumSamplingInterval comes from the address space (nodesets, writes):
    // it may raise the minimum, never above the configured maximum (a huge value would
    // overflow the sampling timers)
    let min = limit_min
        .max(if node_min.is_finite() { node_min } else { 0.0 })
        .min(limit_max);
    let max = limit_max;
    let v = if requested.is_nan() || requested < 0.0 {
        publishing_ms
    } else {
        requested
    };
    v.clamp(min, max)
}

fn revise_queue_size(inner: &ServerInner, requested: u32) -> usize {
    let n = requested.clamp(1, inner.config.limits.max_queue_size.max(1));
    usize::try_from(n).unwrap_or(1)
}

/// A validated create request.
struct NewItem {
    attribute: AttributeId,
    range: Option<IndexRange>,
    initial: DataValue,
    filter: ItemFilter,
    source: ItemSource,
    watch: Option<watch::Receiver<DataValue>>,
    sampling: f64,
    event: Option<Box<EventItem>>,
    aggregate: Option<Box<AggregateItem>>,
    filter_result: ExtensionObject,
    /// Of the initial value, until the item exists.
    memory: MemoryReservation,
}

/// Filter of an item that does not report events: a data change filter, or the state of an
/// aggregate and its AggregateFilterResult.
type DataFilter = (ItemFilter, Option<Box<AggregateItem>>, ExtensionObject);

fn data_filter(
    inner: &ServerInner,
    space: &AddressSpace,
    (node, attribute, info): (&NodeId, AttributeId, &NodeInfo),
    filter: &ExtensionObject,
    (sampling, publishing): (f64, f64),
) -> Result<DataFilter, StatusCode> {
    if !is_aggregate_filter(filter) {
        let f = parse_filter(
            filter,
            attribute,
            info.is_numeric,
            info.eu_range.clone(),
            &inner.decoding,
        )?;
        return Ok((f, None, ExtensionObject::null()));
    }
    if attribute != AttributeId::Value || !info.is_variable {
        return Err(StatusCode::BAD_FILTER_NOT_ALLOWED);
    }
    let ctx = AggregateContext {
        space,
        node,
        defaults: inner.history.aggregate_options(node),
        sampling,
        publishing,
        decoding: &inner.decoding,
        max_samples: inner.config.limits.max_aggregate_values_per_item,
        memory: &inner.env.aggregate_memory,
    };
    let (item, result) = AggregateItem::prepare(filter, &ctx, DateTime::now())?;
    Ok((
        ItemFilter::default(),
        Some(item),
        ExtensionObject::from_value(result),
    ))
}

/// A refused create request, with the EventFilterResult if any.
struct Refused(StatusCode, ExtensionObject);

impl From<StatusCode> for Refused {
    fn from(s: StatusCode) -> Self {
        Self(s, ExtensionObject::null())
    }
}

fn prepare_item(
    inner: &ServerInner,
    space: &AddressSpace,
    ctx: &AccessContext,
    r: &MonitoredItemCreateRequest,
    publishing_ms: f64,
) -> Result<NewItem, Refused> {
    let rv = &r.item_to_monitor;
    let attribute =
        AttributeId::try_from(rv.attribute_id).map_err(|_| StatusCode::BAD_ATTRIBUTE_ID_INVALID)?;
    let info = node_info(space, &rv.node_id, inner).ok_or(StatusCode::BAD_NODE_ID_UNKNOWN)?;
    if attribute == AttributeId::EventNotifier {
        events::check_notifier(space, &rv.node_id, ctx)?;
        let (filter, filter_result) =
            events::compile_filter(space, &r.requested_parameters.filter, &inner.decoding)
                .map_err(|(s, result)| Refused(s, result))?;
        return Ok(NewItem {
            attribute,
            range: None,
            initial: DataValue::default(),
            filter: ItemFilter::default(),
            source: ItemSource::Events,
            watch: None,
            // events are not sampled
            sampling: 0.0,
            event: Some(Box::new(EventItem::new(filter, space.last_event_sequence()))),
            aggregate: None,
            filter_result,
            memory: MemoryReservation::none(),
        });
    }
    let range_str = index_range(&rv.index_range);
    let range = IndexRange::from_option(range_str)?;
    let initial = space.read(
        &rv.node_id,
        attribute,
        range_str,
        &rv.data_encoding,
        TimestampsToReturn::Both,
        0.0,
        ctx,
    );
    let status = initial.status();
    if matches!(
        status,
        StatusCode::BAD_ATTRIBUTE_ID_INVALID
            | StatusCode::BAD_INDEX_RANGE_INVALID
            | StatusCode::BAD_DATA_ENCODING_INVALID
            | StatusCode::BAD_DATA_ENCODING_UNSUPPORTED
            | StatusCode::BAD_SECURITY_MODE_INSUFFICIENT
    ) {
        return Err(status.into());
    }
    let memory = inner
        .env
        .session_memory
        .try_reserve(initial.byte_len())
        .map_err(|_| StatusCode::BAD_OUT_OF_MEMORY)?;
    let sampling = revise_sampling(
        inner,
        r.requested_parameters.sampling_interval,
        publishing_ms,
        info.min_sampling,
    );
    let (filter, aggregate, filter_result) = data_filter(
        inner,
        space,
        (&rv.node_id, attribute, &info),
        &r.requested_parameters.filter,
        (sampling, publishing_ms),
    )?;
    let watchable = attribute == AttributeId::Value && info.is_variable && !info.bound;
    let (source, watch) = if watchable {
        // also when the user may not read the value (the item then reports
        // BadUserAccessDenied): each change is checked again, roles may be granted later
        (ItemSource::Watch, space.watch_value(&rv.node_id))
    } else {
        (ItemSource::Sampled, None)
    };
    Ok(NewItem {
        attribute,
        range,
        initial,
        filter,
        source,
        watch,
        sampling,
        event: None,
        aggregate,
        filter_result,
        memory,
    })
}

fn failed(status_code: StatusCode) -> MonitoredItemCreateResult {
    MonitoredItemCreateResult {
        status_code,
        ..Default::default()
    }
}

/// CreateMonitoredItems.
pub(crate) fn create_monitored_items(
    inner: &ServerInner,
    session: &Session,
    r: &CreateMonitoredItemsRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    let Some(sub) = session.subscriptions.get(r.subscription_id) else {
        return fault(h, StatusCode::BAD_SUBSCRIPTION_ID_INVALID);
    };
    let items = r.items_to_create.as_deref().unwrap_or(&[]);
    let l = &inner.config.limits;
    if let Err(s) = check_count(items.len(), l.max_monitored_items_per_call) {
        return fault(h, s);
    }
    if r.timestamps_to_return == TimestampsToReturn::Invalid {
        return fault(h, StatusCode::BAD_TIMESTAMPS_TO_RETURN_INVALID);
    }
    let (publishing_ms, ctx, access_epoch) = {
        let st = sub.state.lock();
        (st.params.interval_ms(), st.access.clone(), st.access_epoch)
    };
    // events raised from now on are kept until the items exist
    let receiver = items
        .iter()
        .any(|i| i.item_to_monitor.attribute_id == AttributeId::EventNotifier.as_u32())
        .then(|| events::subscribe(&sub, &inner.env));
    let mut prepared: Vec<Result<NewItem, Refused>> = Vec::with_capacity(items.len());
    for batch in items.chunks(LOCK_BATCH) {
        let space = inner.address_space.read();
        prepared.extend(
            batch
                .iter()
                .map(|i| prepare_item(inner, &space, &ctx, i, publishing_ms)),
        );
    }
    let ok_count = prepared.iter().filter(|p| p.is_ok()).count();
    let mut reserved = inner
        .metrics
        .reserve_monitored_items(ok_count, l.max_monitored_items);
    let mut used = 0usize;
    let results: Vec<MonitoredItemCreateResult> = {
        let mut st = sub.state.lock();
        if sub.is_stopped() {
            // deleted meanwhile: its items are not counted down again
            drop(st);
            inner.metrics.monitored_items_removed(reserved);
            return fault(h, StatusCode::BAD_SUBSCRIPTION_ID_INVALID);
        }
        if st.events.is_none() {
            st.events = receiver;
        }
        let mut event_items = st.items.values().filter(|i| i.event.is_some()).count();
        let mut results = Vec::with_capacity(items.len());
        for (req, p) in items.iter().zip(prepared) {
            let new = match p {
                Ok(n) => n,
                Err(Refused(s, filter_result)) => {
                    results.push(MonitoredItemCreateResult {
                        filter_result,
                        ..failed(s)
                    });
                    continue;
                }
            };
            let is_event = new.event.is_some();
            if is_event && event_items >= l.max_event_items_per_subscription {
                results.push(failed(StatusCode::BAD_TOO_MANY_MONITORED_ITEMS));
                continue;
            }
            if reserved == 0 || st.items.len() >= l.max_monitored_items_per_subscription {
                results.push(failed(StatusCode::BAD_TOO_MANY_MONITORED_ITEMS));
                continue;
            }
            reserved -= 1;
            used += 1;
            let params: &MonitoringParameters = &req.requested_parameters;
            let id = st.next_item_id;
            st.next_item_id = st.next_item_id.wrapping_add(1).max(1);
            let generation = next_generation();
            let queue_size = if is_event {
                event_items += 1;
                events::revise_event_queue(l, params.queue_size)
            } else {
                revise_queue_size(inner, params.queue_size)
            };
            let mut item = MonitoredItem {
                id,
                client_handle: params.client_handle,
                node_id: req.item_to_monitor.node_id.clone(),
                attribute: new.attribute,
                index_range: req.item_to_monitor.index_range.clone(),
                range: new.range,
                data_encoding: req.item_to_monitor.data_encoding.clone(),
                timestamps: r.timestamps_to_return,
                mode: req.monitoring_mode,
                sampling_interval: new.sampling,
                source: new.source,
                filter: new.filter,
                queue: VecDeque::new(),
                queue_size,
                discard_oldest: params.discard_oldest,
                last_value: None,
                memory: inner.env.session_memory.try_reserve(0).unwrap_or_default(),
                generation,
                links: Vec::new(),
                event: new.event,
                aggregate: new.aggregate,
                watch_alive: None,
            };
            drop(new.memory);
            if !is_event {
                item.on_sample(new.initial);
            }
            if let Some(receiver) = new.watch {
                // a value written since `prepare_item` is still to be seen
                let (alive, item_dropped) = oneshot::channel();
                item.watch_alive = Some(alive);
                st.new_watchers.push(WatchRegistration {
                    item_id: id,
                    generation,
                    receiver,
                    item_dropped,
                });
            }
            if item.source == ItemSource::Sampled {
                st.sampling_dirty = true;
            }
            results.push(MonitoredItemCreateResult {
                status_code: StatusCode::GOOD,
                monitored_item_id: id,
                revised_sampling_interval: item.sampling_interval,
                revised_queue_size: u32::try_from(queue_size).unwrap_or(u32::MAX),
                filter_result: new.filter_result,
            });
            st.items.insert(id, item);
        }
        st.release_events();
        results
    };
    // the user changed while the initial values were read for the previous one
    let user_changed = sub.state.lock().access_epoch != access_epoch;
    if user_changed {
        session.propagate_access(&inner.env, true);
    }
    // release the unused reservations
    inner.metrics.monitored_items_removed(reserved);
    let _ = used;
    sub.wake();
    CreateMonitoredItemsResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}

/// Applies new parameters to an event item; the events already queued are kept.
fn modify_event_item(
    inner: &ServerInner,
    item: Option<&mut MonitoredItem>,
    p: &MonitoringParameters,
    compiled: Result<(CompiledEventFilter, ExtensionObject), (StatusCode, ExtensionObject)>,
) -> MonitoredItemModifyResult {
    let refused = |status_code, filter_result| MonitoredItemModifyResult {
        status_code,
        filter_result,
        ..Default::default()
    };
    let (filter, filter_result) = match compiled {
        Ok(c) => c,
        Err((s, result)) => return refused(s, result),
    };
    let Some((item, event)) = item.and_then(|i| i.event.take().map(|e| (i, e))) else {
        return refused(StatusCode::BAD_MONITORED_ITEM_ID_INVALID, ExtensionObject::null());
    };
    let mut event = event;
    event.filter = filter;
    item.event = Some(event);
    item.client_handle = p.client_handle;
    item.discard_oldest = p.discard_oldest;
    let queue_size = events::revise_event_queue(&inner.config.limits, p.queue_size);
    item.resize_queue(queue_size);
    MonitoredItemModifyResult {
        status_code: StatusCode::GOOD,
        revised_sampling_interval: 0.0,
        revised_queue_size: u32::try_from(queue_size).unwrap_or(u32::MAX),
        filter_result,
    }
}

/// ModifyMonitoredItems.
pub(crate) fn modify_monitored_items(
    inner: &ServerInner,
    session: &Session,
    r: &ModifyMonitoredItemsRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    let Some(sub) = session.subscriptions.get(r.subscription_id) else {
        return fault(h, StatusCode::BAD_SUBSCRIPTION_ID_INVALID);
    };
    let items = r.items_to_modify.as_deref().unwrap_or(&[]);
    if let Err(s) = check_count(items.len(), inner.config.limits.max_monitored_items_per_call) {
        return fault(h, s);
    }
    if r.timestamps_to_return == TimestampsToReturn::Invalid {
        return fault(h, StatusCode::BAD_TIMESTAMPS_TO_RETURN_INVALID);
    }
    // node ids of the items, then node information, then apply
    let (targets, publishing_ms): (Vec<Option<(NodeId, AttributeId)>>, f64) = {
        let st = sub.state.lock();
        (
            items
                .iter()
                .map(|m| {
                    st.items
                        .get(&m.monitored_item_id)
                        .map(|i| (i.node_id.clone(), i.attribute))
                })
                .collect(),
            st.params.interval_ms(),
        )
    };
    let mut event_filters: HashMap<usize, _> = HashMap::new();
    let filters: Vec<Option<Result<(f64, DataFilter), StatusCode>>> = {
        for (i, (t, m)) in targets.iter().zip(items).enumerate() {
            if matches!(t, Some((_, AttributeId::EventNotifier))) {
                let filter = &m.requested_parameters.filter;
                let space = inner.address_space.read();
                event_filters.insert(i, events::compile_filter(&space, filter, &inner.decoding));
            }
        }
        let space = inner.address_space.read();
        targets
            .into_iter()
            .zip(items)
            .map(|(t, m)| {
                let (id, attribute) = t?;
                let info = node_info(&space, &id, inner)?;
                let p = &m.requested_parameters;
                if attribute == AttributeId::EventNotifier {
                    return Some(Err(StatusCode::BAD_FILTER_NOT_ALLOWED)); // see `event_filters`
                }
                let sampling = revise_sampling(inner, p.sampling_interval, publishing_ms, info.min_sampling);
                let node = (&id, attribute, &info);
                Some(
                    data_filter(inner, &space, node, &p.filter, (sampling, publishing_ms))
                        .map(|f| (sampling, f)),
                )
            })
            .collect()
    };
    let results = {
        let mut st = sub.state.lock();
        items
            .iter()
            .zip(filters)
            .enumerate()
            .map(|(index, (m, filter))| {
                let bad = |status_code| MonitoredItemModifyResult {
                    status_code,
                    ..Default::default()
                };
                let Some(filter) = filter else {
                    return bad(StatusCode::BAD_MONITORED_ITEM_ID_INVALID);
                };
                let p = &m.requested_parameters;
                if let Some(compiled) = event_filters.remove(&index) {
                    let item = st.items.get_mut(&m.monitored_item_id);
                    return modify_event_item(inner, item, p, compiled);
                }
                let (sampling, (filter, aggregate, filter_result)) = match filter {
                    Ok(f) => f,
                    Err(s) => return bad(s),
                };
                let queue_size = revise_queue_size(inner, p.queue_size);
                let Some(item) = st.items.get_mut(&m.monitored_item_id) else {
                    return bad(StatusCode::BAD_MONITORED_ITEM_ID_INVALID);
                };
                item.client_handle = p.client_handle;
                item.set_filter(filter, aggregate);
                item.timestamps = r.timestamps_to_return;
                item.sampling_interval = sampling;
                item.discard_oldest = p.discard_oldest;
                item.resize_queue(queue_size);
                let sampled = item.source == ItemSource::Sampled;
                if sampled {
                    st.sampling_dirty = true;
                }
                MonitoredItemModifyResult {
                    status_code: StatusCode::GOOD,
                    revised_sampling_interval: sampling,
                    revised_queue_size: u32::try_from(queue_size).unwrap_or(u32::MAX),
                    filter_result,
                }
            })
            .collect()
    };
    sub.wake();
    ModifyMonitoredItemsResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}

/// DeleteMonitoredItems.
pub(crate) fn delete_monitored_items(
    inner: &ServerInner,
    session: &Session,
    r: &DeleteMonitoredItemsRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    let Some(sub) = session.subscriptions.get(r.subscription_id) else {
        return fault(h, StatusCode::BAD_SUBSCRIPTION_ID_INVALID);
    };
    let ids = r.monitored_item_ids.as_deref().unwrap_or(&[]);
    if let Err(s) = check_count(ids.len(), inner.config.limits.max_monitored_items_per_call) {
        return fault(h, s);
    }
    let mut removed = 0;
    let results = {
        let mut st = sub.state.lock();
        let results: Vec<StatusCode> = ids
            .iter()
            .map(|id| match st.items.remove(id) {
                Some(item) => {
                    removed += 1;
                    if item.source == ItemSource::Sampled {
                        st.sampling_dirty = true;
                    }
                    StatusCode::GOOD
                }
                None => StatusCode::BAD_MONITORED_ITEM_ID_INVALID,
            })
            .collect();
        let deleted: HashSet<&u32> = ids.iter().collect();
        for item in st.items.values_mut() {
            item.links.retain(|l| !deleted.contains(l));
        }
        st.release_events();
        results
    };
    inner.metrics.monitored_items_removed(removed);
    sub.wake();
    DeleteMonitoredItemsResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}

/// SetMonitoringMode. Disabling clears the queue; re-enabling samples the current value.
pub(crate) fn set_monitoring_mode(
    inner: &ServerInner,
    session: &Session,
    r: &SetMonitoringModeRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    let Some(sub) = session.subscriptions.get(r.subscription_id) else {
        return fault(h, StatusCode::BAD_SUBSCRIPTION_ID_INVALID);
    };
    let ids = r.monitored_item_ids.as_deref().unwrap_or(&[]);
    if let Err(s) = check_count(ids.len(), inner.config.limits.max_monitored_items_per_call) {
        return fault(h, s);
    }
    let mode = r.monitoring_mode;
    let mut reenabled: Vec<(
        u32,
        u64,
        NodeId,
        AttributeId,
        opcua_rs_types::UaString,
        QualifiedName,
    )> = Vec::new();
    let (results, ctx, access_epoch) = {
        let mut st = sub.state.lock();
        let results: Vec<StatusCode> = ids
            .iter()
            .map(|id| match st.items.get_mut(id) {
                Some(item) => {
                    let was_disabled = item.mode == MonitoringMode::Disabled;
                    item.mode = mode;
                    if mode == MonitoringMode::Disabled {
                        item.clear_queue();
                        item.forget_last();
                    } else if was_disabled && item.event.is_none() {
                        reenabled.push((
                            item.id,
                            item.generation,
                            item.node_id.clone(),
                            item.attribute,
                            item.index_range.clone(),
                            item.data_encoding.clone(),
                        ));
                    }
                    StatusCode::GOOD
                }
                None => StatusCode::BAD_MONITORED_ITEM_ID_INVALID,
            })
            .collect();
        st.sampling_dirty = true;
        (results, st.access.clone(), st.access_epoch)
    };
    if !reenabled.is_empty() {
        let values: Vec<(u32, u64, DataValue)> = {
            let space = inner.address_space.read();
            reenabled
                .into_iter()
                .map(|(id, generation, node, attr, range, enc)| {
                    let dv = space.read(
                        &node,
                        attr,
                        index_range(&range),
                        &enc,
                        TimestampsToReturn::Both,
                        0.0,
                        &ctx,
                    );
                    (id, generation, dv)
                })
                .collect()
        };
        let mut st = sub.state.lock();
        // read for the previous user: `Subscription::set_access` samples the items again
        let current = st.access_epoch == access_epoch;
        for (id, generation, dv) in values.into_iter().filter(|_| current) {
            if let Some(item) = st.items.get_mut(&id)
                && item.generation == generation
            {
                item.on_sample(dv);
            }
        }
    }
    sub.wake();
    SetMonitoringModeResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}

/// SetTriggering.
pub(crate) fn set_triggering(
    inner: &ServerInner,
    session: &Session,
    r: &SetTriggeringRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    let Some(sub) = session.subscriptions.get(r.subscription_id) else {
        return fault(h, StatusCode::BAD_SUBSCRIPTION_ID_INVALID);
    };
    let add = r.links_to_add.as_deref().unwrap_or(&[]);
    let remove = r.links_to_remove.as_deref().unwrap_or(&[]);
    let l = &inner.config.limits;
    if let Err(s) = check_count(add.len() + remove.len(), l.max_monitored_items_per_call) {
        return fault(h, s);
    }
    let mut st = sub.state.lock();
    if !st.items.contains_key(&r.triggering_item_id) {
        return fault(h, StatusCode::BAD_MONITORED_ITEM_ID_INVALID);
    }
    let remove_results: Vec<StatusCode> = remove
        .iter()
        .map(|id| {
            let links = st.items.get_mut(&r.triggering_item_id).map(|i| &mut i.links);
            match links {
                Some(links) if links.contains(id) => {
                    links.retain(|l| l != id);
                    StatusCode::GOOD
                }
                _ => StatusCode::BAD_MONITORED_ITEM_ID_INVALID,
            }
        })
        .collect();
    // links of the whole subscription
    let mut links: usize = st.items.values().map(|i| i.links.len()).sum();
    let add_results: Vec<StatusCode> = add
        .iter()
        .map(|id| {
            if !st.items.contains_key(id) {
                return StatusCode::BAD_MONITORED_ITEM_ID_INVALID;
            }
            if let Some(i) = st.items.get_mut(&r.triggering_item_id)
                && !i.links.contains(id)
            {
                if links >= l.max_monitored_items_per_subscription {
                    return StatusCode::BAD_TOO_MANY_MONITORED_ITEMS;
                }
                links += 1;
                i.links.push(*id);
            }
            StatusCode::GOOD
        })
        .collect();
    drop(st);
    SetTriggeringResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        add_results: Some(add_results),
        add_diagnostic_infos: None,
        remove_results: Some(remove_results),
        remove_diagnostic_infos: None,
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use opcua_rs_address_space::{ChannelProtection, WellKnownRole};

    #[test]
    fn rights_kept_by_a_transfer() {
        let operator = WellKnownRole::Operator.node_id();
        let user = WellKnownRole::AuthenticatedUser.node_id();
        let context = |roles: &[&NodeId], encrypted| {
            AccessContext::anonymous()
                .with_roles(roles.iter().map(|r| (*r).clone()).collect())
                .with_channel(ChannelProtection {
                    signed: true,
                    encrypted,
                })
        };
        let (more, less) = (context(&[&user, &operator], true), context(&[&user], true));
        assert!(keeps_rights(&less, &more) && keeps_rights(&more, &more));
        assert!(!keeps_rights(&more, &less));
        assert!(!keeps_rights(&less, &context(&[&user], false)));
    }
}
