//! Subscriptions, monitored items and the publish engine (node-opcua `ClientSubscription`,
//! `ClientMonitoredItem`, `ClientSidePublishEngine`).
//!
//! # Publish engine
//!
//! One task per session keeps `N` Publish requests outstanding while the session has
//! subscriptions: `N = max(2, subscriptions + 1)`, at most
//! [`max_publish_requests`](crate::ClientBuilder::max_publish_requests) and at most the
//! server limit (learnt from `BadTooManyPublishRequests`). Each response is dispatched to its
//! subscription: sequence numbers are acknowledged with the next Publish request, gaps
//! (detected on notifications and keep-alives) are filled with Republish when the server
//! still has the messages (`availableSequenceNumbers`), duplicates are dropped, data changes
//! are routed by client handle to the [`DataChangeStream`] of the `monitor` call that
//! created the item, and StatusChangeNotifications are reported as
//! [`SessionEvent::SubscriptionStatus`](crate::SessionEvent::SubscriptionStatus) (a
//! subscription whose lifetime expired on the server is recreated).
//!
//! Delivery never blocks the publish loop: streams are bounded and drop their oldest value
//! when the consumer lags (see [`DataChangeStream`]).

mod modify;

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::stream::FuturesUnordered;
use futures::{Stream, StreamExt};
use opcua_rs_types::{
    AggregateConfiguration, AggregateFilter, AggregateFilterResult, AttributeId, CreateMonitoredItemsRequest,
    CreateSubscriptionRequest, DataChangeFilter, DataChangeNotification, DataChangeTrigger, DateTime,
    DeadbandType, DeleteMonitoredItemsRequest, DeleteSubscriptionsRequest, EventFilter,
    EventNotificationList, ExtensionObject, MonitoredItemCreateRequest, MonitoredItemCreateResult,
    MonitoringMode, MonitoringParameters, NodeId, ObjectId, PublishRequest, PublishResponse, ReadValueId,
    RepublishRequest, RequestHeader, ServiceResponse, StatusChangeNotification, StatusCode,
    SubscriptionAcknowledgement, TimestampsToReturn, UaString, Variant,
};
use parking_lot::Mutex;
use tokio::time::Instant;

use crate::config::server_millis;
use crate::error::{ClientError, ClientResult};
use crate::events::{EventItems, EventQueue, field_names};
use crate::sequence::{Received, SequenceTracker};
use crate::session::{Session, SessionEvent, SessionInner};
use crate::stream::{ChangeQueue, DataChangeStream, MonitoredItemHandle};

/// Parameters of CreateSubscription.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SubscriptionOptions {
    /// Requested publishing interval (default 1 s).
    pub publishing_interval: Duration,
    /// Requested lifetime count, in publishing intervals (default 60; at least 3 × keep-alive).
    pub lifetime_count: u32,
    /// Requested max keep-alive count, in publishing intervals (default 10).
    pub max_keep_alive_count: u32,
    /// Maximum notifications per Publish response (default 0: no limit).
    pub max_notifications_per_publish: u32,
    /// Relative priority (default 0).
    pub priority: u8,
    /// Publishing enabled (default `true`).
    pub publishing_enabled: bool,
}

impl Default for SubscriptionOptions {
    fn default() -> Self {
        Self {
            publishing_interval: Duration::from_secs(1),
            lifetime_count: 60,
            max_keep_alive_count: 10,
            max_notifications_per_publish: 0,
            priority: 0,
            publishing_enabled: true,
        }
    }
}

/// Counters of a subscription.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubscriptionStats {
    /// NotificationMessages with notifications received (Publish and Republish).
    pub notification_messages: u64,
    /// Data change notifications delivered to streams.
    pub data_changes: u64,
    /// Events delivered to streams.
    pub events: u64,
    /// Keep-alive messages received.
    pub keep_alives: u64,
    /// Messages recovered with Republish.
    pub republished: u64,
    /// Missing messages the server could no longer provide.
    pub lost: u64,
    /// Number of times the subscription was recreated (new session or lifetime expiry).
    pub recreated: u32,
    /// Number of times the subscription was transferred to a new session.
    pub transferred: u32,
}

/// State of the publish engine of a session, see [`Session::publish_engine_stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PublishEngineStats {
    /// Number of Publish requests the engine currently wants outstanding.
    pub target: usize,
    /// Publish requests currently outstanding.
    pub outstanding: usize,
    /// Limit learnt from `BadTooManyPublishRequests`, if any.
    pub server_limit: Option<usize>,
    /// Number of `BadTooManyPublishRequests` received.
    pub too_many_publish_requests: u64,
}

/// Description of a monitored item to create (node-opcua `ClientMonitoredItem.create`
/// arguments): data changes with [`Subscription::monitor`], events with
/// [`Subscription::monitor_events`].
#[derive(Debug, Clone, PartialEq)]
pub struct MonitoredItemRequest {
    /// Node to monitor.
    pub node_id: NodeId,
    /// Attribute (default Value).
    pub attribute_id: AttributeId,
    /// Index range (`"1:3"`), if any.
    pub index_range: Option<String>,
    /// Sampling interval (`None`: the publishing interval, `Some(0)`: fastest / exception
    /// based).
    pub sampling_interval: Option<Duration>,
    /// Server queue size (default 1).
    pub queue_size: u32,
    /// Discard the oldest values when the server queue is full (default `true`).
    pub discard_oldest: bool,
    /// Data change filter.
    pub filter: Option<DataChangeFilter>,
    /// Event filter (EventNotifier attribute only).
    pub event_filter: Option<EventFilter>,
    /// Aggregate filter (Value attribute only), see [`aggregate`](Self::aggregate).
    pub aggregate_filter: Option<AggregateFilter>,
    /// Monitoring mode (default Reporting).
    pub monitoring_mode: MonitoringMode,
}

impl MonitoredItemRequest {
    /// Monitors the Value attribute of `node`.
    pub fn value(node: impl Into<NodeId>) -> Self {
        Self::attribute(node, AttributeId::Value)
    }

    /// Monitors an attribute of `node`.
    pub fn attribute(node: impl Into<NodeId>, attribute_id: AttributeId) -> Self {
        Self {
            node_id: node.into(),
            attribute_id,
            index_range: None,
            sampling_interval: None,
            queue_size: 1,
            discard_oldest: true,
            filter: None,
            event_filter: None,
            aggregate_filter: None,
            monitoring_mode: MonitoringMode::Reporting,
        }
    }

    /// Monitors all the events of the server (the `Server` object). The filter comes from an
    /// [`EventFilterBuilder`](crate::EventFilterBuilder).
    pub fn events(filter: impl Into<EventFilter>) -> Self {
        Self::events_of(ObjectId::Server, filter)
    }

    /// Monitors the events notified by `node`. Default queue size: 1000.
    pub fn events_of(node: impl Into<NodeId>, filter: impl Into<EventFilter>) -> Self {
        Self {
            event_filter: Some(filter.into()),
            sampling_interval: Some(Duration::ZERO),
            queue_size: 1000,
            ..Self::attribute(node, AttributeId::EventNotifier)
        }
    }

    /// Monitors an aggregate of the Value of `node`: the server samples the value and reports one
    /// result per `processing_interval`, e.g. the average of each minute:
    ///
    /// ```
    /// use std::time::Duration;
    /// use opcua_rs_client::{MonitoredItemRequest, NodeId, ObjectId};
    ///
    /// let request = MonitoredItemRequest::aggregate(
    ///     NodeId::string(1, "Temperature"),
    ///     ObjectId::AggregateFunction_Average,
    ///     Duration::from_secs(60),
    /// )
    /// .sampling_interval(Duration::from_secs(1));
    /// ```
    ///
    /// The intervals start now ([`aggregate_start`](Self::aggregate_start) to align them) and use
    /// the default configuration of the server
    /// ([`aggregate_configuration`](Self::aggregate_configuration)). The source timestamp of a
    /// result is the start of its interval. Default queue size: 10. What the server accepted is in
    /// [`MonitoredItem::aggregate`]; some servers ignore the filter and give an empty result.
    pub fn aggregate(
        node: impl Into<NodeId>,
        aggregate: impl Into<NodeId>,
        processing_interval: Duration,
    ) -> Self {
        Self {
            aggregate_filter: Some(AggregateFilter {
                start_time: DateTime::now(),
                aggregate_type: aggregate.into(),
                processing_interval: processing_interval.as_secs_f64() * 1000.0,
                aggregate_configuration: AggregateConfiguration {
                    use_server_capabilities_defaults: true,
                    ..Default::default()
                },
            }),
            queue_size: 10,
            ..Self::value(node)
        }
    }

    /// Start of an interval of the aggregate: the others are aligned on it. In the past, the
    /// server begins with the interval in progress. No effect without an aggregate.
    pub fn aggregate_start(mut self, start: DateTime) -> Self {
        if let Some(f) = &mut self.aggregate_filter {
            f.start_time = start;
        }
        self
    }

    /// Configuration of the aggregate. No effect without an aggregate.
    pub fn aggregate_configuration(mut self, configuration: AggregateConfiguration) -> Self {
        if let Some(f) = &mut self.aggregate_filter {
            f.aggregate_configuration = configuration;
        }
        self
    }

    /// Sampling interval.
    pub fn sampling_interval(mut self, interval: Duration) -> Self {
        self.sampling_interval = Some(interval);
        self
    }

    /// Server queue size.
    pub fn queue_size(mut self, size: u32) -> Self {
        self.queue_size = size;
        self
    }

    /// Discard policy of the server queue.
    pub fn discard_oldest(mut self, discard_oldest: bool) -> Self {
        self.discard_oldest = discard_oldest;
        self
    }

    /// Index range.
    pub fn index_range(mut self, range: impl Into<String>) -> Self {
        self.index_range = Some(range.into());
        self
    }

    fn filter_mut(&mut self) -> &mut DataChangeFilter {
        self.filter.get_or_insert_with(|| DataChangeFilter {
            trigger: DataChangeTrigger::StatusValue,
            deadband_type: DeadbandType::None.as_i32().unsigned_abs(),
            deadband_value: 0.0,
        })
    }

    /// Absolute deadband (DataChangeFilter, trigger StatusValue).
    pub fn deadband_absolute(mut self, value: f64) -> Self {
        let f = self.filter_mut();
        f.deadband_type = DeadbandType::Absolute.as_i32().unsigned_abs();
        f.deadband_value = value;
        self
    }

    /// Percent deadband (of the EURange; the server must support it).
    pub fn deadband_percent(mut self, value: f64) -> Self {
        let f = self.filter_mut();
        f.deadband_type = DeadbandType::Percent.as_i32().unsigned_abs();
        f.deadband_value = value;
        self
    }

    /// Data change trigger.
    pub fn trigger(mut self, trigger: DataChangeTrigger) -> Self {
        self.filter_mut().trigger = trigger;
        self
    }

    /// Monitoring mode.
    pub fn monitoring_mode(mut self, mode: MonitoringMode) -> Self {
        self.monitoring_mode = mode;
        self
    }

    fn to_create_request(&self, client_handle: u32) -> MonitoredItemCreateRequest {
        MonitoredItemCreateRequest {
            item_to_monitor: ReadValueId {
                node_id: self.node_id.clone(),
                attribute_id: self.attribute_id.as_u32(),
                index_range: self
                    .index_range
                    .as_deref()
                    .map_or_else(UaString::null, UaString::from),
                ..Default::default()
            },
            monitoring_mode: self.monitoring_mode,
            requested_parameters: MonitoringParameters {
                client_handle,
                sampling_interval: self.sampling_interval.map_or(-1.0, |d| d.as_secs_f64() * 1000.0),
                filter: match (&self.event_filter, &self.aggregate_filter, &self.filter) {
                    (Some(f), _, _) => ExtensionObject::from_message(f),
                    (None, Some(f), _) => ExtensionObject::from_message(f),
                    (None, None, Some(f)) => ExtensionObject::from_message(f),
                    (None, None, None) => ExtensionObject::null(),
                },
                queue_size: self.queue_size,
                discard_oldest: self.discard_oldest,
            },
        }
    }
}

/// A created monitored item.
#[derive(Debug, Clone, PartialEq)]
pub struct MonitoredItem {
    /// Client handle (the `item` of [`DataChange`](crate::DataChange)s).
    pub handle: MonitoredItemHandle,
    /// Monitored node.
    pub node_id: NodeId,
    /// Creation result (a bad status means the item does not exist on the server).
    pub status: StatusCode,
    /// Server id of the item (changes when the subscription is recreated).
    pub server_id: u32,
    /// Revised sampling interval (ms).
    pub revised_sampling_interval: f64,
    /// Revised server queue size.
    pub revised_queue_size: u32,
    /// Revised parameters of the aggregate, for [`MonitoredItemRequest::aggregate`].
    pub aggregate: Option<AggregateFilterResult>,
}

/// Result of [`Subscription::monitor`]: the items and their data change stream.
/// `MonitoredItems` is itself a `Stream<Item = DataChange>`.
#[derive(Debug)]
pub struct MonitoredItems {
    /// The items, in request order.
    pub items: Vec<MonitoredItem>,
    stream: DataChangeStream,
}

impl MonitoredItems {
    /// Client handles of the items, in request order.
    pub fn handles(&self) -> Vec<MonitoredItemHandle> {
        self.items.iter().map(|i| i.handle).collect()
    }

    /// Node of an item.
    pub fn node_id(&self, handle: MonitoredItemHandle) -> Option<&NodeId> {
        self.items.iter().find(|i| i.handle == handle).map(|i| &i.node_id)
    }

    /// The data change stream.
    pub fn stream(&mut self) -> &mut DataChangeStream {
        &mut self.stream
    }

    /// Splits into the items and the stream.
    pub fn into_parts(self) -> (Vec<MonitoredItem>, DataChangeStream) {
        (self.items, self.stream)
    }

    /// Next data change.
    pub async fn recv(&mut self) -> Option<crate::DataChange> {
        self.stream.recv().await
    }
}

impl Stream for MonitoredItems {
    type Item = crate::DataChange;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<crate::DataChange>> {
        Pin::new(&mut self.stream).poll_next(cx)
    }
}

#[derive(Debug, Clone, Copy)]
struct Revised {
    publishing_interval: f64,
    lifetime_count: u32,
    max_keep_alive_count: u32,
}

#[derive(Debug)]
struct ItemEntry {
    request: MonitoredItemRequest,
    server_id: u32,
    status: StatusCode,
    sink: Sink,
}

/// Where the notifications of an item go.
#[derive(Debug, Clone)]
enum Sink {
    Data(Arc<ChangeQueue>),
    Events(Arc<EventQueue>, Arc<[String]>),
}

impl Sink {
    fn close(&self) {
        match self {
            Self::Data(q) => q.close(),
            Self::Events(q, _) => q.close(),
        }
    }

    fn same_stream(&self, other: &Sink) -> bool {
        match (self, other) {
            (Self::Data(a), Self::Data(b)) => Arc::ptr_eq(a, b),
            (Self::Events(a, _), Self::Events(b, _)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

/// Shared state of a subscription (publish engine + handles).
#[derive(Debug)]
pub(crate) struct SubscriptionState {
    id: AtomicU32,
    options: Mutex<SubscriptionOptions>,
    revised: Mutex<Revised>,
    items: Mutex<HashMap<u32, ItemEntry>>,
    tracker: Mutex<SequenceTracker>,
    stats: Mutex<SubscriptionStats>,
    last_message: Mutex<Instant>,
    timeout_reported: AtomicBool,
    /// Session the subscription belongs to on the server.
    session_id: Mutex<NodeId>,
    /// The last recreation failed.
    needs_recreation: AtomicBool,
    /// One recreation at a time.
    recreating: tokio::sync::Mutex<()>,
    /// Last recreation after a bad status.
    recreated_at: Mutex<Option<Instant>>,
    deleted: AtomicBool,
}

/// Shortest time between two recreations of a subscription: a server closing it at once must not
/// make the client loop.
const MIN_RECREATION_INTERVAL: Duration = Duration::from_secs(1);

fn new_client_handle(counter: &AtomicU32) -> u32 {
    loop {
        let h = counter.fetch_add(1, Ordering::Relaxed);
        if h != 0 {
            return h;
        }
    }
}

impl SubscriptionState {
    pub(crate) fn id(&self) -> u32 {
        self.id.load(Ordering::SeqCst)
    }

    fn revised(&self) -> Revised {
        *self.revised.lock()
    }

    /// Keep-alive period of the server (publishing interval × max keep-alive count).
    fn keep_alive_period(&self) -> Duration {
        let r = self.revised();
        server_millis(
            r.publishing_interval * f64::from(r.max_keep_alive_count),
            Duration::from_secs(1_000_000),
        )
    }

    fn lifetime(&self) -> Duration {
        let r = self.revised();
        server_millis(
            r.publishing_interval * f64::from(r.lifetime_count),
            Duration::from_secs(1_000_000),
        )
    }

    pub(crate) fn close_streams(&self) {
        self.deleted.store(true, Ordering::SeqCst);
        let items = std::mem::take(&mut *self.items.lock());
        for e in items.values() {
            e.sink.close();
        }
    }

    pub(crate) fn touch(&self) {
        *self.last_message.lock() = Instant::now();
        self.timeout_reported.store(false, Ordering::SeqCst);
    }

    pub(crate) fn on_transferred(&self, session_id: &NodeId) {
        *self.session_id.lock() = session_id.clone();
        self.needs_recreation.store(false, Ordering::SeqCst);
        self.stats.lock().transferred += 1;
        self.touch();
    }

    fn route(&self, client_handle: u32, value: opcua_rs_types::DataValue) -> bool {
        let items = self.items.lock();
        match items.get(&client_handle).map(|e| &e.sink) {
            Some(Sink::Data(q)) => {
                q.push(MonitoredItemHandle(client_handle), value);
                true
            }
            _ => false,
        }
    }

    fn route_event(&self, client_handle: u32, values: Vec<Variant>) -> bool {
        let items = self.items.lock();
        match items.get(&client_handle).map(|e| &e.sink) {
            Some(Sink::Events(q, names)) => {
                q.push(MonitoredItemHandle(client_handle), names, values);
                true
            }
            _ => false,
        }
    }

    /// Delivers the notification data of a message. Returns the status changes seen.
    fn deliver(&self, data: Vec<ExtensionObject>) -> Vec<StatusCode> {
        let mut status_changes = Vec::new();
        let mut delivered = 0u64;
        let mut events = 0u64;
        for eo in data {
            let eo = match eo.into_inner::<DataChangeNotification>() {
                Ok(dcn) => {
                    for item in dcn.monitored_items.unwrap_or_default() {
                        if self.route(item.client_handle, item.value) {
                            delivered += 1;
                        } else {
                            tracing::debug!(
                                client_handle = item.client_handle,
                                "data change for an unknown item"
                            );
                        }
                    }
                    continue;
                }
                Err(eo) => eo,
            };
            let eo = match eo.into_inner::<EventNotificationList>() {
                Ok(list) => {
                    for e in list.events.unwrap_or_default() {
                        if self.route_event(e.client_handle, e.event_fields.unwrap_or_default()) {
                            events += 1;
                        } else {
                            tracing::debug!(client_handle = e.client_handle, "event for an unknown item");
                        }
                    }
                    continue;
                }
                Err(eo) => eo,
            };
            match eo.into_inner::<StatusChangeNotification>() {
                Ok(scn) => status_changes.push(scn.status),
                Err(eo) => {
                    tracing::debug!(type_id = %eo.type_id, "unknown notification ignored")
                }
            }
        }
        let mut stats = self.stats.lock();
        stats.notification_messages += 1;
        stats.data_changes += delivered;
        stats.events += events;
        status_changes
    }

    /// Creates the items on the server, without those removed meanwhile. Results in the order of
    /// `handles`, `None` for the items removed.
    async fn create_items(
        &self,
        session: &SessionInner,
        handles: &[u32],
    ) -> ClientResult<Vec<Option<MonitoredItemCreateResult>>> {
        let requests: Vec<MonitoredItemCreateRequest> = {
            let items = self.items.lock();
            handles
                .iter()
                .filter_map(|h| items.get(h).map(|e| e.request.to_create_request(*h)))
                .collect()
        };
        let mut results = Vec::with_capacity(handles.len());
        // stay below the usual server operation limits
        for chunk in requests.chunks(1000) {
            let r = session
                .send(
                    CreateMonitoredItemsRequest {
                        subscription_id: self.id(),
                        timestamps_to_return: TimestampsToReturn::Both,
                        items_to_create: Some(chunk.to_vec()),
                        ..Default::default()
                    }
                    .into(),
                    true,
                )
                .await?;
            let ServiceResponse::CreateMonitoredItems(r) = r else {
                return Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE));
            };
            let rs = r.results.unwrap_or_default();
            if rs.len() != chunk.len() {
                return Err(ClientError::Status(StatusCode::BAD_UNEXPECTED_ERROR));
            }
            results.extend(rs);
        }
        let mut created: HashMap<u32, MonitoredItemCreateResult> = requests
            .iter()
            .map(|r| r.requested_parameters.client_handle)
            .zip(results)
            .collect();
        let mut orphans = Vec::new();
        {
            let mut items = self.items.lock();
            created.retain(|h, r| match items.get_mut(h) {
                Some(e) => {
                    e.server_id = r.monitored_item_id;
                    e.status = r.status_code;
                    true
                }
                None => {
                    // removed while the server created it
                    orphans.extend(r.status_code.is_good().then_some(r.monitored_item_id));
                    false
                }
            });
        }
        if !orphans.is_empty() && !self.deleted.load(Ordering::SeqCst) {
            let request = DeleteMonitoredItemsRequest {
                subscription_id: self.id(),
                monitored_item_ids: Some(orphans),
                ..Default::default()
            };
            if let Err(e) = session.send(request.into(), true).await {
                tracing::debug!(error = %e, "monitored items not deleted");
            }
        }
        Ok(handles.iter().map(|h| created.remove(h)).collect())
    }

    async fn create_on_server(&self, session: &SessionInner) -> ClientResult<()> {
        let o = *self.options.lock();
        let session_id = session.session_id();
        let r = session
            .send(
                CreateSubscriptionRequest {
                    requested_publishing_interval: o.publishing_interval.as_secs_f64() * 1000.0,
                    requested_lifetime_count: o.lifetime_count,
                    requested_max_keep_alive_count: o.max_keep_alive_count,
                    max_notifications_per_publish: o.max_notifications_per_publish,
                    publishing_enabled: o.publishing_enabled,
                    priority: o.priority,
                    ..Default::default()
                }
                .into(),
                true,
            )
            .await?;
        let ServiceResponse::CreateSubscription(r) = r else {
            return Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE));
        };
        self.id.store(r.subscription_id, Ordering::SeqCst);
        *self.session_id.lock() = session_id;
        *self.revised.lock() = Revised {
            publishing_interval: r.revised_publishing_interval,
            lifetime_count: r.revised_lifetime_count,
            max_keep_alive_count: r.revised_max_keep_alive_count,
        };
        self.tracker.lock().reset();
        self.touch();
        Ok(())
    }

    /// Recreates the subscription and all its monitored items (same client handles) on the
    /// current session. After a failure, [`SessionInner::publish_loop`] tries again.
    pub(crate) async fn recreate(&self, session: &Arc<SessionInner>) -> ClientResult<()> {
        let _one = self.recreating.lock().await;
        self.recreate_locked(session).await
    }

    /// [`recreate`](Self::recreate) if the last one failed.
    async fn recreate_failed(&self, session: &Arc<SessionInner>) -> ClientResult<()> {
        let _one = self.recreating.lock().await;
        if self.needs_recreation.load(Ordering::SeqCst) {
            self.recreate_locked(session).await
        } else {
            Ok(())
        }
    }

    async fn recreate_locked(&self, session: &Arc<SessionInner>) -> ClientResult<()> {
        if self.deleted.load(Ordering::SeqCst) {
            return Ok(());
        }
        let again = self.needs_recreation.swap(true, Ordering::SeqCst);
        let old = self.id();
        let old_session = self.session_id.lock().clone();
        self.create_on_server(session).await?;
        let mut left = Vec::new();
        if again && old_session == *self.session_id.lock() && old != self.id() {
            // may have been created by the attempt that failed
            left.push(old);
        }
        if self.deleted.load(Ordering::SeqCst) {
            left.push(self.id());
        }
        if !left.is_empty() {
            let request = DeleteSubscriptionsRequest {
                subscription_ids: Some(left),
                ..Default::default()
            };
            // the server may be slow: the notifications do not wait for it
            let session = session.clone();
            tokio::spawn(async move {
                if let Err(e) = session.send(request.into(), false).await {
                    tracing::debug!(error = %e, "previous subscription not deleted");
                }
            });
        }
        let mut handles: Vec<u32> = self.items.lock().keys().copied().collect();
        handles.sort_unstable();
        if !handles.is_empty() {
            self.create_items(session, &handles).await?;
        }
        self.needs_recreation.store(false, Ordering::SeqCst);
        self.stats.lock().recreated += 1;
        tracing::info!(
            old,
            new = self.id(),
            items = handles.len(),
            "subscription recreated"
        );
        session.publish_wake.notify_one();
        Ok(())
    }
}

/// A subscription (node-opcua `ClientSubscription`). Cheap to clone. Dropping the handle
/// does not delete the subscription: call [`delete`](Self::delete).
#[derive(Debug, Clone)]
pub struct Subscription {
    session: Session,
    state: Arc<SubscriptionState>,
}

impl Subscription {
    pub(crate) async fn create(session: Session, options: SubscriptionOptions) -> ClientResult<Self> {
        let state = Arc::new(SubscriptionState {
            id: AtomicU32::new(0),
            options: Mutex::new(options),
            revised: Mutex::new(Revised {
                publishing_interval: 0.0,
                lifetime_count: 0,
                max_keep_alive_count: 0,
            }),
            items: Mutex::new(HashMap::new()),
            tracker: Mutex::new(SequenceTracker::new()),
            stats: Mutex::new(SubscriptionStats::default()),
            last_message: Mutex::new(Instant::now()),
            timeout_reported: AtomicBool::new(false),
            session_id: Mutex::new(NodeId::NULL),
            needs_recreation: AtomicBool::new(false),
            recreating: tokio::sync::Mutex::new(()),
            recreated_at: Mutex::new(None),
            deleted: AtomicBool::new(false),
        });
        let inner = session.inner().clone();
        state.create_on_server(&inner).await?;
        inner.subscriptions.lock().push(state.clone());
        inner.publish_wake.notify_one();
        tracing::debug!(subscription_id = state.id(), "subscription created");
        Ok(Self { session, state })
    }

    /// Subscription id on the server (changes when the subscription is recreated after a
    /// reconnection).
    pub fn id(&self) -> u32 {
        self.state.id()
    }

    /// Requested options, with the changes made by [`modify`](Self::modify) and
    /// [`set_publishing_mode`](Self::set_publishing_mode).
    pub fn options(&self) -> SubscriptionOptions {
        *self.state.options.lock()
    }

    /// Revised publishing interval.
    pub fn revised_publishing_interval(&self) -> Duration {
        server_millis(
            self.state.revised().publishing_interval,
            Duration::from_secs(1_000_000),
        )
    }

    /// Revised lifetime count.
    pub fn revised_lifetime_count(&self) -> u32 {
        self.state.revised().lifetime_count
    }

    /// Revised max keep-alive count.
    pub fn revised_max_keep_alive_count(&self) -> u32 {
        self.state.revised().max_keep_alive_count
    }

    /// Counters (notifications, keep-alives, republished / lost messages...).
    pub fn stats(&self) -> SubscriptionStats {
        *self.state.stats.lock()
    }

    /// Time since the last message (notification or keep-alive) of this subscription.
    pub fn since_last_message(&self) -> Duration {
        self.state.last_message.lock().elapsed()
    }

    /// The session.
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// Creates monitored items (node-opcua `ClientMonitoredItem.create` /
    /// `ClientMonitoredItemGroup.create`). Returns the items (with their creation status) and
    /// one stream receiving the data changes of all of them.
    pub async fn monitor(&self, requests: Vec<MonitoredItemRequest>) -> ClientResult<MonitoredItems> {
        if requests.iter().any(|r| r.event_filter.is_some()) {
            return Err(ClientError::Config("use monitor_events for event items".into()));
        }
        let queue = ChangeQueue::new(self.session.inner().client.config.data_change_queue_size);
        let sinks = requests.iter().map(|_| Sink::Data(queue.clone())).collect();
        let (items, _) = self.create_items(requests, sinks).await?;
        if self.nothing_to_wait_for(&items) {
            queue.close();
        }
        Ok(MonitoredItems {
            items,
            stream: DataChangeStream::new(queue),
        })
    }

    /// Creates event monitored items ([`MonitoredItemRequest::events`]). Returns the items
    /// (with their creation status and the validation of their filter) and the stream of their
    /// events, bounded by
    /// [`data_change_queue_size`](crate::ClientBuilder::data_change_queue_size).
    pub async fn monitor_events(&self, requests: Vec<MonitoredItemRequest>) -> ClientResult<EventItems> {
        let queue = EventQueue::new(self.session.inner().client.config.data_change_queue_size);
        let sinks = requests
            .iter()
            .map(|r| {
                let f = r.event_filter.as_ref()?;
                Some(Sink::Events(queue.clone(), field_names(f)))
            })
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| ClientError::Config("monitor_events needs event filters".into()))?;
        let (items, results) = self.create_items(requests, sinks).await?;
        if self.nothing_to_wait_for(&items) {
            queue.close();
        }
        let options = &self.session.inner().decoding;
        Ok(EventItems {
            items,
            filter_results: results
                .iter()
                .map(|r| r.filter_result.decode_inner(options).ok())
                .collect(),
            queue,
        })
    }

    /// `true` when no item will ever feed the stream of `items`.
    fn nothing_to_wait_for(&self, items: &[MonitoredItem]) -> bool {
        items.iter().all(|i| i.status.is_bad()) || self.state.deleted.load(Ordering::SeqCst)
    }

    /// Server id of an item (it changes when the subscription is recreated).
    pub(crate) fn server_item_id(&self, item: MonitoredItemHandle) -> Option<u32> {
        self.state.items.lock().get(&item.0).map(|e| e.server_id)
    }

    async fn create_items(
        &self,
        requests: Vec<MonitoredItemRequest>,
        sinks: Vec<Sink>,
    ) -> ClientResult<(Vec<MonitoredItem>, Vec<MonitoredItemCreateResult>)> {
        if self.state.deleted.load(Ordering::SeqCst) {
            return Err(ClientError::Closed);
        }
        let inner = self.session.inner();
        let mut handles = Vec::with_capacity(requests.len());
        {
            let mut items = self.state.items.lock();
            for (request, sink) in requests.iter().zip(sinks) {
                let h = new_client_handle(&inner.client_handles);
                handles.push(h);
                items.insert(
                    h,
                    ItemEntry {
                        request: request.clone(),
                        server_id: 0,
                        status: StatusCode::BAD_WAITING_FOR_INITIAL_DATA,
                        sink,
                    },
                );
            }
        }
        let results = self
            .state
            .create_items(inner, &handles)
            .await
            .and_then(|results| {
                // an item is missing when the subscription was deleted meanwhile
                let all: Option<Vec<MonitoredItemCreateResult>> = results.into_iter().collect();
                all.ok_or(ClientError::Closed)
            });
        let results = match results {
            Ok(r) => r,
            Err(e) => {
                let mut items = self.state.items.lock();
                for h in &handles {
                    items.remove(h);
                }
                return Err(e);
            }
        };
        let mut out = Vec::with_capacity(handles.len());
        {
            let mut items = self.state.items.lock();
            for ((h, r), req) in handles.iter().zip(&results).zip(requests) {
                if r.status_code.is_bad() {
                    items.remove(h);
                }
                out.push(MonitoredItem {
                    handle: MonitoredItemHandle(*h),
                    node_id: req.node_id,
                    status: r.status_code,
                    server_id: r.monitored_item_id,
                    revised_sampling_interval: r.revised_sampling_interval,
                    revised_queue_size: r.revised_queue_size,
                    aggregate: r.filter_result.decode_inner(&inner.decoding).ok(),
                });
            }
        }
        Ok((out, results))
    }

    /// Deletes monitored items. Their stream ends once all its items are removed.
    pub async fn unmonitor(&self, handles: &[MonitoredItemHandle]) -> ClientResult<Vec<StatusCode>> {
        let removed: Vec<(u32, ItemEntry)> = {
            let mut items = self.state.items.lock();
            handles
                .iter()
                .filter_map(|h| items.remove(&h.0).map(|e| (h.0, e)))
                .collect()
        };
        for (_, e) in &removed {
            let still_used = self
                .state
                .items
                .lock()
                .values()
                .any(|o| o.sink.same_stream(&e.sink));
            if !still_used {
                e.sink.close();
            }
        }
        let ids: Vec<u32> = removed
            .iter()
            .map(|(_, e)| e.server_id)
            .filter(|id| *id != 0)
            .collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let r = self
            .session
            .inner()
            .send(
                DeleteMonitoredItemsRequest {
                    subscription_id: self.id(),
                    monitored_item_ids: Some(ids),
                    ..Default::default()
                }
                .into(),
                true,
            )
            .await?;
        match r {
            ServiceResponse::DeleteMonitoredItems(r) => Ok(r.results.unwrap_or_default()),
            _ => Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE)),
        }
    }

    /// Deletes the subscription on the server and ends its streams.
    pub async fn delete(&self) -> ClientResult<()> {
        if self.state.deleted.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let inner = self.session.inner();
        inner
            .subscriptions
            .lock()
            .retain(|s| !Arc::ptr_eq(s, &self.state));
        self.state.close_streams();
        let r = inner
            .send(
                DeleteSubscriptionsRequest {
                    subscription_ids: Some(vec![self.id()]),
                    ..Default::default()
                }
                .into(),
                true,
            )
            .await?;
        match r {
            ServiceResponse::DeleteSubscriptions(r) => match r.results.unwrap_or_default().first() {
                Some(s) if s.is_bad() => Err(ClientError::Status(*s)),
                _ => Ok(()),
            },
            _ => Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE)),
        }
    }
}

type PublishOutcome = (ClientResult<ServiceResponse>, Vec<SubscriptionAcknowledgement>);

impl SessionInner {
    fn active_subscriptions(&self) -> Vec<Arc<SubscriptionState>> {
        self.subscriptions.lock().clone()
    }

    fn subscription(&self, id: u32) -> Option<Arc<SubscriptionState>> {
        self.subscriptions.lock().iter().find(|s| s.id() == id).cloned()
    }

    fn collect_acks(&self) -> Vec<SubscriptionAcknowledgement> {
        let mut acks = Vec::new();
        for s in self.active_subscriptions() {
            let id = s.id();
            acks.extend(
                s.tracker
                    .lock()
                    .take_acks()
                    .into_iter()
                    .map(|seq| SubscriptionAcknowledgement {
                        subscription_id: id,
                        sequence_number: seq,
                    }),
            );
        }
        acks
    }

    fn requeue_acks(&self, acks: Vec<SubscriptionAcknowledgement>) {
        for s in self.active_subscriptions() {
            let id = s.id();
            s.tracker.lock().requeue_acks(
                acks.iter()
                    .filter(|a| a.subscription_id == id)
                    .map(|a| a.sequence_number),
            );
        }
    }

    fn publish_timeout_hint(&self) -> u32 {
        let period = self
            .active_subscriptions()
            .iter()
            .map(|s| s.keep_alive_period())
            .max()
            .unwrap_or_default();
        let n = u32::try_from(self.client.config.max_publish_requests).unwrap_or(u32::MAX);
        let hint = period
            .saturating_mul(n.saturating_add(1))
            .saturating_add(self.request_timeout());
        u32::try_from(hint.as_millis()).unwrap_or(u32::MAX)
    }

    async fn publish_once(self: Arc<Self>) -> PublishOutcome {
        let acks = self.collect_acks();
        let request = PublishRequest {
            request_header: RequestHeader {
                timeout_hint: self.publish_timeout_hint(),
                ..Default::default()
            },
            subscription_acknowledgements: Some(acks.clone()),
        };
        (self.send(request.into(), false).await, acks)
    }

    /// The publish loop (one task per session).
    pub(crate) async fn publish_loop(self: Arc<Self>) {
        let mut inflight = FuturesUnordered::new();
        let mut server_limit = usize::MAX;
        let mut pause_until: Option<Instant> = None;
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let max = self.client.config.max_publish_requests.max(1);
        loop {
            let subs = self.subscriptions.lock().len();
            let paused = pause_until.is_some_and(|t| Instant::now() < t);
            let target = if subs == 0 || paused || !self.is_connected() {
                0
            } else {
                subs.saturating_add(1).max(2).min(max).min(server_limit).max(1)
            };
            while inflight.len() < target {
                inflight.push(self.clone().publish_once());
            }
            {
                let mut st = self.publish_stats.lock();
                st.target = target;
                st.outstanding = inflight.len();
                st.server_limit = (server_limit != usize::MAX).then_some(server_limit);
            }
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                Some((result, acks)) = inflight.next(), if !inflight.is_empty() => {
                    let outstanding = inflight.len();
                    if let Some(pause) = self.on_publish_result(result, acks, outstanding, &mut server_limit).await {
                        pause_until = Some(Instant::now() + pause);
                    }
                }
                _ = self.publish_wake.notified() => pause_until = None,
                _ = tick.tick() => {
                    self.check_lifetimes();
                    self.retry_recreations().await;
                }
            }
        }
    }

    /// Handles a Publish outcome; returns a pause before sending new requests.
    async fn on_publish_result(
        self: &Arc<Self>,
        result: ClientResult<ServiceResponse>,
        acks: Vec<SubscriptionAcknowledgement>,
        outstanding: usize,
        server_limit: &mut usize,
    ) -> Option<Duration> {
        match result {
            Ok(ServiceResponse::Publish(r)) => {
                if let Some(results) = &r.results {
                    for (ack, status) in acks.iter().zip(results) {
                        if status.is_bad() && *status != StatusCode::BAD_SEQUENCE_NUMBER_UNKNOWN {
                            tracing::debug!(?ack, %status, "acknowledgement rejected");
                        }
                    }
                }
                self.on_publish_response(*r).await;
                None
            }
            Ok(_) => None,
            Err(e) => {
                self.requeue_acks(acks);
                let code = e.status_code();
                if code == StatusCode::BAD_TOO_MANY_PUBLISH_REQUESTS {
                    *server_limit = outstanding.max(1);
                    self.publish_stats.lock().too_many_publish_requests += 1;
                    tracing::debug!(
                        limit = *server_limit,
                        "server limits the outstanding Publish requests"
                    );
                    None
                } else if code == StatusCode::BAD_NO_SUBSCRIPTION {
                    Some(Duration::from_millis(500))
                } else if matches!(e, ClientError::Timeout) || code == StatusCode::BAD_TIMEOUT {
                    None
                } else if matches!(e, ClientError::Closed) {
                    Some(Duration::from_secs(1))
                } else if e.is_connection_error() || e.is_session_error() {
                    Some(Duration::from_secs(2))
                } else {
                    tracing::warn!(error = %e, "Publish failed");
                    Some(Duration::from_secs(1))
                }
            }
        }
    }

    async fn on_publish_response(self: &Arc<Self>, r: PublishResponse) {
        let Some(sub) = self.subscription(r.subscription_id) else {
            tracing::debug!(
                subscription_id = r.subscription_id,
                "Publish response for an unknown subscription"
            );
            return;
        };
        sub.touch();
        let message = r.notification_message;
        let seq = message.sequence_number;
        let data = message.notification_data.unwrap_or_default();
        let mut status_changes = Vec::new();
        let (missing, current) = if data.is_empty() {
            sub.stats.lock().keep_alives += 1;
            (sub.tracker.lock().on_keep_alive(seq), None)
        } else {
            let received = sub.tracker.lock().on_notification(seq);
            match received {
                Received::Duplicate => (Vec::new(), None),
                Received::New { missing } => (missing, Some(data)),
            }
        };
        // missing (older) messages first, so that values are delivered in order
        if !missing.is_empty() {
            let available = r.available_sequence_numbers.unwrap_or_default();
            for s in missing {
                if !available.contains(&s) {
                    sub.stats.lock().lost += 1;
                    tracing::warn!(
                        subscription_id = sub.id(),
                        sequence_number = s,
                        "notification lost"
                    );
                    continue;
                }
                let rr = self
                    .send(
                        RepublishRequest {
                            subscription_id: sub.id(),
                            retransmit_sequence_number: s,
                            ..Default::default()
                        }
                        .into(),
                        false,
                    )
                    .await;
                match rr {
                    Ok(ServiceResponse::Republish(rr)) => {
                        let fresh = sub.tracker.lock().on_republished(s);
                        if fresh {
                            sub.stats.lock().republished += 1;
                            status_changes.extend(
                                sub.deliver(rr.notification_message.notification_data.unwrap_or_default()),
                            );
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        sub.stats.lock().lost += 1;
                        tracing::warn!(sequence_number = s, error = %e, "Republish failed");
                    }
                }
            }
        }
        if let Some(data) = current {
            status_changes.extend(sub.deliver(data));
        }
        let mut closed = false;
        for status in status_changes {
            tracing::info!(subscription_id = sub.id(), %status, "subscription status changed");
            let _ = self.events.send(SessionEvent::SubscriptionStatus {
                subscription_id: sub.id(),
                status,
            });
            closed |= status.is_bad();
        }
        if closed {
            // the server deleted the subscription (lifetime expired, ...): recreate it, once
            // whatever the number of status changes
            let last = sub.recreated_at.lock().replace(Instant::now());
            if let Some(last) = last {
                tokio::select! {
                    () = tokio::time::sleep_until(last + MIN_RECREATION_INTERVAL) => {}
                    () = self.cancel.cancelled() => return,
                }
                *sub.recreated_at.lock() = Some(Instant::now());
            }
            if let Err(e) = sub.recreate(self).await {
                tracing::warn!(error = %e, "cannot recreate the subscription");
            }
        }
    }

    /// Creates again the subscriptions whose recreation failed: they would stay silent otherwise.
    async fn retry_recreations(self: &Arc<Self>) {
        for s in self.active_subscriptions() {
            if self.is_connected()
                && s.needs_recreation.load(Ordering::SeqCst)
                && let Err(e) = s.recreate_failed(self).await
            {
                tracing::warn!(error = %e, "cannot recreate the subscription");
            }
        }
    }

    fn check_lifetimes(&self) {
        if !self.is_connected() {
            return;
        }
        for s in self.active_subscriptions() {
            let lifetime = s.lifetime();
            if lifetime.is_zero() {
                continue;
            }
            // keep-alives are expected every keep-alive period: no message during the whole
            // lifetime means the subscription expired on the server
            if s.last_message.lock().elapsed() > lifetime.saturating_add(s.keep_alive_period())
                && !s.timeout_reported.swap(true, Ordering::SeqCst)
            {
                tracing::warn!(
                    subscription_id = s.id(),
                    "no message within the subscription lifetime"
                );
                let _ = self.events.send(SessionEvent::SubscriptionStatus {
                    subscription_id: s.id(),
                    status: StatusCode::BAD_TIMEOUT,
                });
            }
        }
    }
}
