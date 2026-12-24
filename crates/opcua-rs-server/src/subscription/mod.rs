//! Subscription engine (node-opcua `ServerSidePublishEngine` / `Subscription` /
//! `MonitoredItem`).
//!
//! * One tokio task per subscription runs the publishing timer, the samplers and the value
//!   watches; there is no task or timer per monitored item:
//!   - sampled items (bound getters, non-Value attributes) are grouped by sampling interval,
//!     one deadline per group, sampled under a single address space read lock;
//!   - change-driven items hold a `watch::Receiver` of the address space; all receivers of
//!     a subscription are multiplexed in one `FuturesUnordered`.
//! * Publish requests are queued per session ([`PublishQueue`], bounded); a subscription
//!   that has something to send and finds no request becomes *late* and is woken when a
//!   request arrives.
//! * Every queue is bounded: monitored item queues (`queueSize`), notifications per message,
//!   the retransmission queue, publish requests.

pub(crate) mod aggregate;
pub(crate) mod events;
pub(crate) mod item;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use futures::StreamExt;
use futures::future::BoxFuture;
use futures::stream::FuturesUnordered;
use opcua_rs_address_space::{AccessContext, AddressSpace, EventReceiver};
use opcua_rs_secure_channel::ResponseSender;
use opcua_rs_types::{
    AttributeId, DataChangeNotification, DataValue, DateTime, DiagnosticInfo, EventNotificationList,
    ExtensionObject, MemoryBudget, MemoryReservation, MonitoringMode, NotificationMessage, PublishResponse,
    ReadValueId, ResponseHeader, ServiceFault, ServiceResponse, StatusChangeNotification, StatusCode,
    TimestampsToReturn,
};
use parking_lot::{Mutex, RwLock};
use tokio::sync::{Notify, oneshot, watch};
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::config::ServerLimits;
use crate::diagnostics::SubscriptionCounters;
use crate::metrics::Metrics;
use item::{ItemSource, MonitoredItem, Notifications};

/// Shared environment of the subscription tasks.
#[derive(Debug)]
pub(crate) struct SubscriptionEnv {
    pub address_space: Arc<RwLock<AddressSpace>>,
    pub limits: ServerLimits,
    pub metrics: Arc<Metrics>,
    /// Raw values of the items with an aggregate filter.
    pub aggregate_memory: Arc<MemoryBudget>,
    /// What is kept for the sessions: queued values, messages for Republish, browse results.
    pub session_memory: Arc<MemoryBudget>,
}

// ------------------------------------------------------------------ publish queue

/// Time given to a client that does not read to take the ServiceFault of a Publish request.
const FAIL_TIMEOUT: Duration = Duration::from_secs(5);

/// A queued Publish request.
#[derive(Debug)]
pub(crate) struct PendingPublish {
    pub request_id: u32,
    pub request_handle: u32,
    pub deadline: Option<Instant>,
    /// Results of the acknowledgements carried by the request.
    pub results: Option<Vec<StatusCode>>,
    pub sender: ResponseSender,
}

impl PendingPublish {
    /// Answers the request with a ServiceFault. Gives up after [`FAIL_TIMEOUT`]: the callers may
    /// work for the other sessions too.
    pub async fn fail(self, status: StatusCode) {
        let fault = ServiceResponse::ServiceFault(Box::new(ServiceFault {
            response_header: ResponseHeader::for_handle(self.request_handle, status),
        }));
        let _ = tokio::time::timeout(FAIL_TIMEOUT, self.sender.send(self.request_id, fault)).await;
    }

    /// Answers the request with a notification message.
    pub async fn deliver(
        self,
        subscription_id: u32,
        available: Vec<u32>,
        more_notifications: bool,
        message: NotificationMessage,
        reservation: MemoryReservation,
    ) {
        let response = PublishResponse {
            response_header: ResponseHeader::for_handle(self.request_handle, StatusCode::GOOD),
            subscription_id,
            available_sequence_numbers: Some(available),
            more_notifications,
            notification_message: message,
            results: self.results,
            diagnostic_infos: None,
        };
        let sent = self
            .sender
            .send_reserved(self.request_id, response.into(), reservation)
            .await;
        if sent.is_err() {
            tracing::debug!(subscription_id, "publish response lost: channel closed");
        }
    }
}

#[derive(Debug, Default)]
struct QueueInner {
    requests: VecDeque<PendingPublish>,
    /// Messages of subscriptions that no longer exist (StatusChangeNotification), sent
    /// with the next Publish request.
    ready: VecDeque<(u32, NotificationMessage)>,
}

/// Publish requests of a session.
#[derive(Debug)]
pub(crate) struct PublishQueue {
    inner: Mutex<QueueInner>,
    /// Channel of the session (0: not known yet): the requests of another one are not answered.
    channel_id: AtomicU32,
    signal: watch::Sender<u64>,
}

impl PublishQueue {
    fn new() -> Self {
        Self {
            inner: Mutex::new(QueueInner::default()),
            channel_id: AtomicU32::new(0),
            signal: watch::channel(0).0,
        }
    }

    /// The session moved to another channel. Returns the requests of the previous one: the
    /// notifications of the session must not be sent there any more. `current` is called with
    /// the lock: with overlapping activations, the last call sets the latest channel.
    pub fn set_channel(&self, current: impl FnOnce() -> u32) -> Vec<PendingPublish> {
        let mut q = self.inner.lock();
        let channel_id = current();
        self.channel_id.store(channel_id, Ordering::Relaxed);
        let (keep, stale) = std::mem::take(&mut q.requests)
            .into_iter()
            .partition(|r| r.sender.info().channel_id == channel_id);
        q.requests = keep;
        stale.into()
    }

    /// Takes the request back when it came through a channel the session has left.
    fn check_channel(&self, p: PendingPublish) -> Result<PendingPublish, PendingPublish> {
        let id = self.channel_id.load(Ordering::Relaxed);
        if id == 0 || p.sender.info().channel_id == id {
            Ok(p)
        } else {
            Err(p)
        }
    }

    /// Queues a request; returns the requests evicted because the queue is full (oldest
    /// first, to be answered `BadTooManyPublishRequests`).
    pub fn push(&self, p: PendingPublish, max: usize) -> Vec<PendingPublish> {
        let mut evicted = Vec::new();
        {
            let mut q = self.inner.lock();
            q.requests.retain(|r| !r.sender.is_closed());
            match self.check_channel(p) {
                Ok(p) => q.requests.push_back(p),
                Err(p) => evicted.push(p),
            }
            while q.requests.len() > max.max(1) {
                if let Some(old) = q.requests.pop_front() {
                    evicted.push(old);
                }
            }
        }
        self.signal.send_modify(|v| *v = v.wrapping_add(1));
        evicted
    }

    /// Takes the oldest request whose channel is still open.
    pub fn pop(&self) -> Option<PendingPublish> {
        let mut q = self.inner.lock();
        while let Some(p) = q.requests.pop_front() {
            if !p.sender.is_closed() {
                return Some(p);
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.inner.lock().requests.len()
    }

    pub fn has_requests(&self) -> bool {
        self.inner.lock().requests.iter().any(|r| !r.sender.is_closed())
    }

    pub fn push_ready(&self, subscription_id: u32, message: NotificationMessage) {
        let mut q = self.inner.lock();
        q.ready.push_back((subscription_id, message));
        while q.ready.len() > 64 {
            q.ready.pop_front();
        }
    }

    pub fn pop_ready(&self) -> Option<(u32, NotificationMessage)> {
        self.inner.lock().ready.pop_front()
    }

    /// Removes the requests whose timeout hint has expired.
    pub fn expire(&self, now: Instant) -> Vec<PendingPublish> {
        let mut q = self.inner.lock();
        let (expired, keep): (VecDeque<_>, VecDeque<_>) = q
            .requests
            .drain(..)
            .partition(|r| r.deadline.is_some_and(|d| d <= now));
        q.requests = keep;
        expired.into_iter().collect()
    }

    /// Removes the requests with this handle (Cancel).
    pub fn cancel(&self, request_handle: u32) -> Vec<PendingPublish> {
        let mut q = self.inner.lock();
        let (cancelled, keep) = std::mem::take(&mut q.requests)
            .into_iter()
            .partition(|r| r.request_handle == request_handle);
        q.requests = keep;
        cancelled.into()
    }

    pub fn drain(&self) -> Vec<PendingPublish> {
        self.inner.lock().requests.drain(..).collect()
    }

    fn subscribe(&self) -> watch::Receiver<u64> {
        self.signal.subscribe()
    }
}

// ------------------------------------------------------------------ session registry

/// The subscriptions and the publish queue of one session.
#[derive(Debug)]
pub(crate) struct SessionSubscriptions {
    pub subscriptions: Mutex<HashMap<u32, Arc<Subscription>>>,
    /// The session ended. Changed and read with the lock of `subscriptions`.
    closed: AtomicBool,
    pub queue: PublishQueue,
}

impl SessionSubscriptions {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            subscriptions: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
            queue: PublishQueue::new(),
        })
    }

    pub fn get(&self, id: u32) -> Option<Arc<Subscription>> {
        self.subscriptions.lock().get(&id).cloned()
    }

    /// Adds a subscription, unless the session ended meanwhile (`BadSessionClosed`) or has `max`
    /// subscriptions (`BadTooManySubscriptions`): the caller then stops it, nobody would do it later.
    pub fn insert(&self, sub: &Arc<Subscription>, max: usize) -> Result<(), StatusCode> {
        let mut map = self.subscriptions.lock();
        if self.closed.load(Ordering::Relaxed) {
            return Err(StatusCode::BAD_SESSION_CLOSED);
        }
        if map.len() >= max {
            return Err(StatusCode::BAD_TOO_MANY_SUBSCRIPTIONS);
        }
        map.insert(sub.id, sub.clone());
        Ok(())
    }

    pub fn count(&self) -> usize {
        self.subscriptions.lock().len()
    }

    pub fn all(&self) -> Vec<Arc<Subscription>> {
        self.subscriptions.lock().values().cloned().collect()
    }

    /// Removes and stops a subscription.
    pub fn delete(&self, id: u32, env: &SubscriptionEnv) -> bool {
        let sub = self.subscriptions.lock().remove(&id);
        match sub {
            Some(s) => {
                s.stop(env);
                true
            }
            None => false,
        }
    }

    /// Stops every subscription; no other can be added.
    pub fn stop_all(&self, env: &SubscriptionEnv) {
        let subs: Vec<_> = {
            let mut map = self.subscriptions.lock();
            self.closed.store(true, Ordering::Relaxed);
            map.drain().map(|(_, s)| s).collect()
        };
        for s in subs {
            s.stop(env);
        }
    }

    /// Stops every subscription and answers the pending publish requests with `status`.
    pub async fn close(&self, env: &SubscriptionEnv, status: StatusCode) {
        self.stop_all(env);
        futures::future::join_all(self.queue.drain().into_iter().map(|p| p.fail(status))).await;
    }

    /// Sends a ready message (expired subscription) if a request is waiting.
    pub(crate) async fn flush_ready(&self) {
        loop {
            let Some((id, msg)) = self.queue.pop_ready() else {
                return;
            };
            let Some(p) = self.queue.pop() else {
                // put it back
                self.queue.inner.lock().ready.push_front((id, msg));
                return;
            };
            p.deliver(id, Vec::new(), false, msg, MemoryReservation::none())
                .await;
        }
    }
}

// ------------------------------------------------------------------ subscription

/// Revised subscription parameters.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct SubscriptionParams {
    pub publishing_interval: Duration,
    pub lifetime_count: u32,
    pub max_keep_alive_count: u32,
    pub max_notifications: u32,
    pub publishing_enabled: bool,
    pub priority: u8,
}

impl SubscriptionParams {
    /// Revision per OPC 10000-4 §5.13.2: interval clamped to the server bounds, keep-alive
    /// count ≥ 1, lifetime ≥ 3 × keep-alive, lifetime × interval bounded.
    pub fn revise(
        limits: &ServerLimits,
        interval_ms: f64,
        lifetime: u32,
        keep_alive: u32,
        max_notifications: u32,
        publishing_enabled: bool,
        priority: u8,
    ) -> Self {
        let min = limits.min_publishing_interval.as_secs_f64() * 1000.0;
        let max = limits.max_publishing_interval.as_secs_f64() * 1000.0;
        let interval = if interval_ms.is_finite() && interval_ms > 0.0 {
            interval_ms.clamp(min, max.max(min))
        } else {
            min
        };
        let publishing_interval = Duration::from_secs_f64(interval / 1000.0);
        let interval_ms_u = interval.max(1.0);
        let max_lifetime_ms = limits.max_subscription_lifetime.as_secs_f64() * 1000.0;
        let cap_by_time = |count: f64| -> u32 {
            let limit = (max_lifetime_ms / interval_ms_u).floor().max(1.0);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let v = count.min(limit).min(f64::from(u32::MAX)) as u32;
            v.max(1)
        };
        let keep_alive = if keep_alive == 0 { 10 } else { keep_alive };
        let keep_alive = cap_by_time(f64::from(keep_alive.min(limits.max_keep_alive_count.max(1))));
        let lifetime = if lifetime == 0 {
            3 * u64::from(keep_alive).max(100)
        } else {
            u64::from(lifetime)
        };
        #[allow(clippy::cast_precision_loss)]
        let lifetime = cap_by_time(lifetime as f64).max(keep_alive.saturating_mul(3));
        let max_notifications = if max_notifications == 0 {
            limits.max_notifications_per_publish
        } else {
            max_notifications.min(limits.max_notifications_per_publish)
        }
        .max(1);
        Self {
            publishing_interval,
            lifetime_count: lifetime,
            max_keep_alive_count: keep_alive,
            max_notifications,
            publishing_enabled,
            priority,
        }
    }

    pub fn interval_ms(&self) -> f64 {
        self.publishing_interval.as_secs_f64() * 1000.0
    }
}

/// A watch registration waiting to be picked up by the subscription task.
#[derive(Debug)]
pub(crate) struct WatchRegistration {
    pub item_id: u32,
    pub generation: u64,
    pub receiver: watch::Receiver<DataValue>,
    /// Ends when the item is dropped: the watch ends too, even if the value never changes.
    pub item_dropped: oneshot::Receiver<()>,
}

/// Mutable state of a subscription.
#[derive(Debug)]
pub(crate) struct SubState {
    pub params: SubscriptionParams,
    pub params_version: u64,
    pub items: HashMap<u32, MonitoredItem>,
    pub next_item_id: u32,
    seq: u32,
    retransmission: VecDeque<(NotificationMessage, MemoryReservation)>,
    session_memory: Arc<MemoryBudget>,
    keep_alive_counter: u32,
    lifetime_counter: u32,
    late: bool,
    pub new_watchers: Vec<WatchRegistration>,
    /// Sampling items triggered by a reported item, with the number of notifications still to send:
    /// what did not fit in the last message.
    triggered: VecDeque<(u32, usize)>,
    pub sampling_dirty: bool,
    pub access: AccessContext,
    /// Changes with `access`: values read with an older context are discarded.
    pub access_epoch: u64,
    pub max_retransmission: usize,
    /// Events of the address space, when the subscription has event items.
    pub events: Option<Arc<EventReceiver>>,
    pub events_dropped: u64,
    /// Changes when the events received so far must be forgotten (another user).
    pub events_epoch: u64,
}

impl SubState {
    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.checked_add(1).unwrap_or(1);
        s
    }

    fn available(&self) -> Vec<u32> {
        self.retransmission
            .iter()
            .map(|(m, _)| m.sequence_number)
            .collect()
    }

    fn has_notifications(&self) -> bool {
        self.items
            .values()
            .any(|i| i.mode == MonitoringMode::Reporting && i.has_queued())
            || self.triggered.iter().any(|(id, _)| self.is_triggerable(*id))
    }

    fn is_triggerable(&self, id: u32) -> bool {
        self.items
            .get(&id)
            .is_some_and(|i| i.mode == MonitoringMode::Sampling && i.has_queued())
    }

    /// Adds what the triggered items had queued when they were triggered.
    fn drain_triggered(&mut self, out: &mut Notifications, max: usize) {
        while !out.is_full(max)
            && let Some((id, count)) = self.triggered.pop_front()
        {
            if !self.is_triggerable(id) {
                continue;
            }
            let sent = self.items.get_mut(&id).map_or(0, |i| i.drain_into(out, max));
            if sent > 0 && sent < count {
                self.triggered.push_front((id, count - sent));
            }
        }
    }

    /// Collects up to `max_notifications` notifications; `true` when more remain.
    fn collect(&mut self) -> (Notifications, bool) {
        let max = usize::try_from(self.params.max_notifications).unwrap_or(usize::MAX);
        let mut out = Notifications::default();
        self.drain_triggered(&mut out, max);
        let mut triggered: Vec<u32> = Vec::new();
        let mut ids: Vec<u32> = self
            .items
            .iter()
            .filter(|(_, i)| i.mode == MonitoringMode::Reporting && i.has_queued())
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        for id in ids {
            if out.is_full(max) {
                break;
            }
            if let Some(item) = self.items.get_mut(&id)
                && item.drain_into(&mut out, max) > 0
            {
                triggered.extend(item.links.iter().copied());
            }
        }
        for id in triggered {
            if self.is_triggerable(id) && !self.triggered.iter().any(|(t, _)| *t == id) {
                let count = self.items.get(&id).map_or(0, MonitoredItem::queued);
                self.triggered.push_back((id, count));
            }
        }
        self.drain_triggered(&mut out, max);
        (out, self.has_notifications())
    }

    pub fn next_sequence_number(&self) -> u32 {
        self.seq
    }

    /// (keep-alive counter, lifetime counter, unacknowledged messages)
    pub fn cycle_counters(&self) -> (u32, u32, usize) {
        (
            self.keep_alive_counter,
            self.lifetime_counter,
            self.retransmission.len(),
        )
    }

    fn data_message(&mut self, notifications: Notifications) -> NotificationMessage {
        let bytes = notifications.bytes;
        let mut data = Vec::new();
        if !notifications.data.is_empty() {
            data.push(ExtensionObject::from_value(DataChangeNotification {
                monitored_items: Some(notifications.data),
                diagnostic_infos: None,
            }));
        }
        if !notifications.events.is_empty() {
            data.push(ExtensionObject::from_value(EventNotificationList {
                events: Some(notifications.events),
            }));
        }
        let message = NotificationMessage {
            sequence_number: self.next_seq(),
            publish_time: DateTime::now(),
            notification_data: Some(data),
        };
        while self.retransmission.len() >= self.max_retransmission.max(1) {
            self.retransmission.pop_front();
        }
        // without memory left, the oldest messages are not kept any more, then none
        let memory = loop {
            match self.session_memory.try_reserve(bytes) {
                Ok(m) => break Some(m),
                Err(_) if self.retransmission.pop_front().is_some() => {}
                Err(_) => break None,
            }
        };
        if let Some(memory) = memory {
            self.retransmission.push_back((message.clone(), memory));
        }
        message
    }

    fn keep_alive_message(&self) -> NotificationMessage {
        NotificationMessage {
            sequence_number: self.seq,
            publish_time: DateTime::now(),
            notification_data: None,
        }
    }

    /// Acknowledges a notification message.
    pub fn acknowledge(&mut self, seq: u32) -> StatusCode {
        match self
            .retransmission
            .iter()
            .position(|(m, _)| m.sequence_number == seq)
        {
            Some(pos) => {
                self.retransmission.remove(pos);
                StatusCode::GOOD
            }
            None => StatusCode::BAD_SEQUENCE_NUMBER_UNKNOWN,
        }
    }

    pub fn available_sequence_numbers(&self) -> Vec<u32> {
        self.available()
    }

    pub fn republish(&self, seq: u32) -> Option<NotificationMessage> {
        self.retransmission
            .iter()
            .find(|(m, _)| m.sequence_number == seq)
            .map(|(m, _)| m.clone())
    }

    /// Takes publish requests and builds the messages to send now. `force` sends a
    /// keep-alive even when the counter has not expired (late subscription woken up).
    fn produce(&mut self, queue: &PublishQueue, force: bool) -> Vec<Outgoing> {
        let mut out = Vec::new();
        if self.params.publishing_enabled && self.has_notifications() {
            loop {
                let Some(req) = queue.pop() else {
                    self.late = true;
                    break;
                };
                let (notifications, more) = self.collect();
                // sent anyway: it was accounted for in the queues until now
                let reservation = self
                    .session_memory
                    .try_reserve(notifications.bytes)
                    .unwrap_or_default();
                let message = self.data_message(notifications);
                out.push(Outgoing {
                    request: req,
                    available: self.available(),
                    more,
                    message,
                    reservation,
                });
                self.late = false;
                self.keep_alive_counter = 0;
                self.lifetime_counter = 0;
                if !more {
                    break;
                }
            }
            return out;
        }
        if !force {
            self.keep_alive_counter = self.keep_alive_counter.saturating_add(1);
        }
        if force || self.keep_alive_counter >= self.params.max_keep_alive_count {
            match queue.pop() {
                Some(req) => {
                    out.push(Outgoing {
                        request: req,
                        available: self.available(),
                        more: false,
                        message: self.keep_alive_message(),
                        reservation: MemoryReservation::none(),
                    });
                    self.keep_alive_counter = 0;
                    self.lifetime_counter = 0;
                    self.late = false;
                }
                None => self.late = true,
            }
        }
        out
    }
}

#[derive(Debug)]
struct Outgoing {
    request: PendingPublish,
    available: Vec<u32>,
    more: bool,
    message: NotificationMessage,
    reservation: MemoryReservation,
}

/// A subscription and its task handle.
#[derive(Debug)]
pub(crate) struct Subscription {
    pub id: u32,
    pub state: Mutex<SubState>,
    wake: Notify,
    cancel: CancellationToken,
    owner: Mutex<Weak<SessionSubscriptions>>,
    pub counters: SubscriptionCounters,
    stopped: AtomicBool,
}

static GENERATIONS: AtomicU64 = AtomicU64::new(1);

/// A process-unique generation number for watch registrations.
pub(crate) fn next_generation() -> u64 {
    GENERATIONS.fetch_add(1, Ordering::Relaxed)
}

impl Subscription {
    /// Creates the subscription and starts its task. The caller has counted it with
    /// [`Metrics::try_add_subscription`]; [`stop`](Self::stop) counts it down.
    pub fn start(
        id: u32,
        params: SubscriptionParams,
        access: AccessContext,
        owner: &Arc<SessionSubscriptions>,
        env: &Arc<SubscriptionEnv>,
    ) -> Arc<Subscription> {
        let sub = Arc::new(Subscription {
            id,
            state: Mutex::new(SubState {
                params,
                params_version: 0,
                items: HashMap::new(),
                next_item_id: 1,
                seq: 1,
                retransmission: VecDeque::new(),
                session_memory: env.session_memory.clone(),
                // the first publishing cycle sends a keep-alive when there is no data
                keep_alive_counter: params.max_keep_alive_count.saturating_sub(1),
                lifetime_counter: 0,
                late: false,
                new_watchers: Vec::new(),
                triggered: VecDeque::new(),
                sampling_dirty: false,
                access,
                access_epoch: 0,
                max_retransmission: env.limits.max_retransmission_queue,
                events: None,
                events_dropped: 0,
                events_epoch: 0,
            }),
            wake: Notify::new(),
            cancel: CancellationToken::new(),
            owner: Mutex::new(Arc::downgrade(owner)),
            counters: SubscriptionCounters::default(),
            stopped: AtomicBool::new(false),
        });
        let task_sub = sub.clone();
        let task_env = env.clone();
        let span = tracing::debug_span!("subscription", id = task_sub.id);
        tokio::spawn(tracing::Instrument::instrument(run(task_sub, task_env), span));
        sub
    }

    /// The session registry owning the subscription.
    pub fn owner(&self) -> Option<Arc<SessionSubscriptions>> {
        self.owner.lock().upgrade()
    }

    /// Moves the subscription to another session (TransferSubscriptions).
    pub fn set_owner(&self, owner: &Arc<SessionSubscriptions>) {
        *self.owner.lock() = Arc::downgrade(owner);
        self.wake();
    }

    /// Changes the access context after a new activation of the session or a change of its
    /// roles, and samples the items again: an item that became unreadable reports
    /// `BadUserAccessDenied` (or `BadSecurityModeInsufficient`) at once, one that became
    /// readable its value. With `forget`, the values already queued and those kept for
    /// Republish were read for another user or for a better protected channel: they are
    /// dropped and the current values are sent.
    pub fn set_access(&self, env: &SubscriptionEnv, access: AccessContext, forget: bool) {
        let (targets, epoch): (Vec<(u32, u64, ReadValueId)>, u64) = {
            let mut st = self.state.lock();
            if st.access == access && !forget {
                return;
            }
            st.access = access.clone();
            st.access_epoch = st.access_epoch.wrapping_add(1);
            let epoch = st.access_epoch;
            if forget {
                st.retransmission.clear();
                st.triggered.clear();
                for item in st.items.values_mut() {
                    item.clear_values();
                    item.forget_last();
                    item.forget_samples();
                }
                st.forget_events();
            }
            let targets: Vec<_> = st
                .items
                .values()
                .filter(|i| i.mode != MonitoringMode::Disabled && i.attribute != AttributeId::EventNotifier)
                .map(|i| {
                    let id = ReadValueId {
                        node_id: i.node_id.clone(),
                        attribute_id: i.attribute.as_u32(),
                        index_range: i.index_range.clone(),
                        data_encoding: i.data_encoding.clone(),
                    };
                    (i.id, i.generation, id)
                })
                .collect();
            (targets, epoch)
        };
        events::recheck(self, env, &access, epoch);
        for targets in targets.chunks(READ_BATCH) {
            let values: Vec<(u32, u64, DataValue)> = {
                let space = env.address_space.read();
                let both = TimestampsToReturn::Both;
                targets
                    .iter()
                    .map(|(id, g, r)| (*id, *g, crate::services::read_one(&space, r, both, 0.0, &access)))
                    .collect()
            };
            let mut st = self.state.lock();
            if st.access_epoch != epoch {
                return; // changed again meanwhile: the other call samples the items
            }
            for (id, generation, dv) in values {
                if let Some(item) = st.items.get_mut(&id)
                    && item.generation == generation
                {
                    item.on_sample(dv);
                }
            }
        }
        self.wake();
    }

    /// Wakes the task after a change of the state (items, parameters).
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// `true` once stopped. With the lock of the state held: `false` means that a later
    /// [`stop`](Self::stop) will account for the items added until then.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Stops the task and releases the counters (idempotent).
    pub fn stop(&self, env: &SubscriptionEnv) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        self.cancel.cancel();
        let items = {
            let mut st = self.state.lock();
            let n = st.items.len();
            st.items.clear();
            st.new_watchers.clear();
            st.triggered.clear();
            st.events = None;
            n
        };
        env.metrics.monitored_items_removed(items);
        env.metrics.subscription_deleted();
    }
}

// ------------------------------------------------------------------ task

/// Values read at once, with the lock of the address space, before they are queued.
const READ_BATCH: usize = 64;

struct Group {
    interval: Duration,
    next: Instant,
    items: Vec<u32>,
}

type WatchFuture = BoxFuture<'static, Option<WatchRegistration>>;

/// Waits for a new value; `None` when the item or the node is gone.
fn watch_future(mut w: WatchRegistration) -> WatchFuture {
    Box::pin(async move {
        tokio::select! {
            biased;
            _ = &mut w.item_dropped => None,
            r = w.receiver.changed() => r.is_ok().then_some(w),
        }
    })
}

fn make_interval(period: Duration) -> tokio::time::Interval {
    let period = period.max(Duration::from_millis(1));
    let mut i = tokio::time::interval_at(Instant::now() + period, period);
    i.set_missed_tick_behavior(MissedTickBehavior::Delay);
    i
}

fn rebuild_groups(st: &SubState, old: &BTreeMap<u64, Group>, min_sampling: Duration) -> BTreeMap<u64, Group> {
    let now = Instant::now();
    let mut groups: BTreeMap<u64, Group> = BTreeMap::new();
    let mut ids: Vec<&MonitoredItem> = st
        .items
        .values()
        .filter(|i| i.source == ItemSource::Sampled && i.mode != MonitoringMode::Disabled)
        .collect();
    ids.sort_unstable_by_key(|i| i.id);
    for item in ids {
        let interval = Duration::from_secs_f64((item.sampling_interval.max(0.0)) / 1000.0).max(min_sampling);
        let key = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
        groups
            .entry(key)
            .or_insert_with(|| Group {
                interval,
                next: old.get(&key).map_or(now + interval, |g| g.next),
                items: Vec::new(),
            })
            .items
            .push(item.id);
    }
    groups
}

async fn run(sub: Arc<Subscription>, env: Arc<SubscriptionEnv>) {
    let Some(owner) = sub.owner() else { return };
    let mut publish_signal = owner.queue.subscribe();
    let mut owner_ptr = Arc::as_ptr(&owner) as usize;
    drop(owner);
    let mut watchers: FuturesUnordered<WatchFuture> = FuturesUnordered::new();
    let (mut interval, mut params_version) = {
        let st = sub.state.lock();
        (make_interval(st.params.publishing_interval), st.params_version)
    };
    let mut groups: BTreeMap<u64, Group> = BTreeMap::new();
    let min_sampling = env.limits.min_sampling_interval.max(Duration::from_millis(1));
    loop {
        // transferred to another session: listen to its publish queue
        match sub.owner() {
            Some(o) if Arc::as_ptr(&o) as usize != owner_ptr => {
                owner_ptr = Arc::as_ptr(&o) as usize;
                publish_signal = o.queue.subscribe();
                // its session may already have requests waiting
                publish_signal.mark_changed();
            }
            Some(_) => {}
            None => break,
        }
        let (late, events) = {
            let mut st = sub.state.lock();
            for w in st.new_watchers.drain(..) {
                watchers.push(watch_future(w));
            }
            if st.params_version != params_version {
                params_version = st.params_version;
                interval = make_interval(st.params.publishing_interval);
            }
            if st.sampling_dirty {
                st.sampling_dirty = false;
                groups = rebuild_groups(&st, &groups, min_sampling);
            }
            (st.late, st.events.clone())
        };
        let next_sample = groups.values().map(|g| g.next).min();
        tokio::select! {
            biased;
            _ = sub.cancel.cancelled() => break,
            _ = sub.wake.notified() => {}
            _ = interval.tick() => {
                if !publish_tick(&sub, &env).await {
                    break;
                }
            }
            r = publish_signal.changed(), if late => {
                if r.is_err() {
                    break;
                }
                publish_now(&sub).await;
            }
            _ = sleep_until_opt(next_sample), if next_sample.is_some() => {
                sample_due(&sub, &env, &mut groups);
            }
            _ = events_ready(events.as_deref()), if events.is_some() => events::deliver(&sub, &env).await,
            Some(changed) = watchers.next(), if !watchers.is_empty() => {
                if let Some(w) = changed
                    && on_watch(&sub, &env, &w)
                {
                    watchers.push(watch_future(w));
                }
            }
        }
    }
    // no owner any more: nobody else does it
    sub.stop(&env);
    tracing::debug!(subscription_id = sub.id, "subscription task stopped");
}

async fn events_ready(events: Option<&EventReceiver>) {
    match events {
        Some(rx) => rx.ready().await,
        None => futures::future::pending::<()>().await,
    }
}

async fn sleep_until_opt(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => futures::future::pending::<()>().await,
    }
}

/// Handles a value change of a watched item. `false` when the registration is obsolete.
fn on_watch(
    sub: &Subscription,
    env: &SubscriptionEnv,
    &WatchRegistration {
        item_id,
        generation,
        receiver: ref rx,
        ..
    }: &WatchRegistration,
) -> bool {
    // the value comes from the address space without going through Read: the user may have
    // lost the access to it, or the node may be deleted. The subscription lock is never held
    // while taking the address space lock.
    let target = {
        let st = sub.state.lock();
        st.items
            .get(&item_id)
            .filter(|i| i.generation == generation)
            .map(|i| (i.node_id.clone(), st.access.clone(), st.access_epoch))
    };
    let Some((node_id, access, epoch)) = target else {
        return false;
    };
    let status = env.address_space.read().check_value_readable(&node_id, &access);
    let mut st = sub.state.lock();
    let epoch_now = st.access_epoch;
    let Some(item) = st.items.get_mut(&item_id) else {
        return false;
    };
    if item.generation != generation {
        return false;
    }
    if epoch_now != epoch {
        // checked for the previous user: `set_access` samples the item for the new one
        return true;
    }
    let dv = if status.is_good() {
        item.watch_value(rx.borrow().clone())
    } else {
        DataValue::from_status(status)
    };
    item.on_sample(dv);
    true
}

fn sample_due(sub: &Subscription, env: &SubscriptionEnv, groups: &mut BTreeMap<u64, Group>) {
    let now = Instant::now();
    let mut due: Vec<u32> = Vec::new();
    for g in groups.values_mut() {
        if g.next <= now {
            due.extend(g.items.iter().copied());
            g.next += g.interval;
            if g.next <= now {
                g.next = now + g.interval;
            }
        }
    }
    if due.is_empty() {
        return;
    }
    // what to read, without holding the subscription lock while reading
    let (targets, ctx, epoch) = {
        let st = sub.state.lock();
        let targets: Vec<_> = due
            .iter()
            .filter_map(|id| st.items.get(id))
            .filter(|i| i.mode != MonitoringMode::Disabled)
            .map(|i| {
                (
                    i.id,
                    i.generation,
                    i.node_id.clone(),
                    i.attribute,
                    i.index_range.clone(),
                    i.data_encoding.clone(),
                )
            })
            .collect();
        (targets, st.access.clone(), st.access_epoch)
    };
    for targets in targets.chunks(READ_BATCH) {
        let values: Vec<(u32, u64, DataValue)> = {
            let space = env.address_space.read();
            targets
                .iter()
                .map(|(id, generation, node, attr, range, enc)| {
                    let range = (!range.is_null() && !range.as_str().is_empty()).then_some(range);
                    let both = TimestampsToReturn::Both;
                    let dv = space.read(node, *attr, range, enc, both, 0.0, &ctx);
                    (*id, *generation, dv)
                })
                .collect()
        };
        let mut st = sub.state.lock();
        if st.access_epoch != epoch {
            return; // read for the previous user
        }
        for (id, generation, dv) in values {
            if let Some(item) = st.items.get_mut(&id)
                && item.generation == generation
            {
                item.on_sample(dv);
            }
        }
    }
}

/// Items whose aggregates are computed without interruption (at most 1000 intervals each).
const AGGREGATES_PER_STEP: usize = 32;

/// Queues the aggregates of the intervals that ended, by steps: the other tasks run in between.
async fn close_aggregate_intervals(sub: &Subscription) {
    let now = DateTime::now();
    let ids: Vec<u32> = {
        let st = sub.state.lock();
        let aggregates = st.items.values().filter(|i| i.aggregate.is_some());
        aggregates.map(|i| i.id).collect()
    };
    for ids in ids.chunks(AGGREGATES_PER_STEP) {
        {
            let mut st = sub.state.lock();
            for id in ids {
                if let Some(item) = st.items.get_mut(id) {
                    item.close_intervals(now);
                }
            }
        }
        tokio::task::yield_now().await;
    }
}

/// One publishing cycle. `false` when the subscription expired.
async fn publish_tick(sub: &Arc<Subscription>, env: &SubscriptionEnv) -> bool {
    let Some(owner) = sub.owner() else {
        return false;
    };
    close_aggregate_intervals(sub).await;
    let (outgoing, expired) = {
        let mut st = sub.state.lock();
        if owner.queue.has_requests() {
            st.lifetime_counter = 0;
        } else {
            sub.counters.late_publish_request.add(1);
            st.lifetime_counter = st.lifetime_counter.saturating_add(1);
        }
        if st.lifetime_counter >= st.params.lifetime_count {
            let seq = st.next_seq();
            (Vec::new(), Some(seq))
        } else {
            (st.produce(&owner.queue, false), None)
        }
    };
    if let Some(seq) = expired {
        tracing::info!(subscription_id = sub.id, "subscription lifetime expired");
        let status = StatusChangeNotification {
            status: StatusCode::BAD_TIMEOUT,
            diagnostic_info: DiagnosticInfo::null(),
        };
        owner.queue.push_ready(
            sub.id,
            NotificationMessage {
                sequence_number: seq,
                publish_time: DateTime::now(),
                notification_data: Some(vec![ExtensionObject::from_value(status)]),
            },
        );
        owner.delete(sub.id, env);
        owner.flush_ready().await;
        return false;
    }
    send_all(sub, outgoing).await;
    true
}

/// A late subscription got a publish request.
async fn publish_now(sub: &Arc<Subscription>) {
    let Some(owner) = sub.owner() else { return };
    let outgoing = {
        let mut st = sub.state.lock();
        if !st.late {
            return;
        }
        st.produce(&owner.queue, true)
    };
    send_all(sub, outgoing).await;
}

async fn send_all(sub: &Subscription, outgoing: Vec<Outgoing>) {
    let id = sub.id;
    for o in outgoing {
        sub.counters.count_message(&o.message);
        o.request
            .deliver(id, o.available, o.more, o.message, o.reservation)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Issue 8: the watch of a deleted item ended with the next change of the value only, which may
    /// never come.
    #[tokio::test]
    async fn the_watch_ends_with_the_item() {
        let (tx, receiver) = watch::channel(DataValue::default());
        let (alive, item_dropped) = oneshot::channel();
        let mut watchers = FuturesUnordered::new();
        watchers.push(watch_future(WatchRegistration {
            item_id: 1,
            generation: 1,
            receiver,
            item_dropped,
        }));
        tx.send_replace(DataValue::default());
        let Some(Some(w)) = watchers.next().await else {
            unreachable!("the value changed")
        };
        watchers.push(watch_future(w));
        drop(alive);
        assert!(watchers.next().await.is_some_and(|w| w.is_none()));
        assert_eq!(tx.receiver_count(), 0);
    }

    #[test]
    fn revise_parameters() {
        let limits = ServerLimits::default();
        let p = SubscriptionParams::revise(&limits, 0.0, 0, 0, 0, true, 0);
        assert_eq!(p.publishing_interval, limits.min_publishing_interval);
        assert_eq!(p.max_keep_alive_count, 10);
        assert!(p.lifetime_count >= 30);
        assert_eq!(p.max_notifications, limits.max_notifications_per_publish);
        let p = SubscriptionParams::revise(&limits, 1000.0, 5, 10, 100, true, 0);
        assert_eq!(p.lifetime_count, 30);
        assert_eq!(p.max_notifications, 100);
        let p = SubscriptionParams::revise(&limits, f64::NAN, 10, 3, 0, true, 0);
        assert_eq!(p.publishing_interval, limits.min_publishing_interval);
        let p = SubscriptionParams::revise(&limits, 1e12, 10, 3, 0, true, 0);
        assert_eq!(p.publishing_interval, limits.max_publishing_interval);
        assert!(p.lifetime_count >= 9);
    }
}
