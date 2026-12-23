//! [`MemoryEventHistory`]: a ready event historian, bounded and in memory.

use std::collections::{BTreeMap, HashSet};
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use opcua_rs_address_space::{AddressSpace, AddressSpaceError, Event, EventDelivery, EventReceiver};
use opcua_rs_types::{
    BinaryEncode, ByteString, DateTime, DeleteEventDetails, HistoryEventFieldList, HistoryUpdateResult,
    NodeId, StatusCode, Variant,
};
use parking_lot::Mutex;
use tokio::sync::Notify;

use super::events::{
    EVENT_NOTIFIER_HISTORY_READ, EVENT_NOTIFIER_HISTORY_WRITE, HistoryEventPage, HistoryEventQuery,
    HistoryEventSource,
};
use super::{HistoryManager, shift};

/// Events examined for one page: beyond, the page is returned as it is, with a continuation
/// point.
const MAX_SCAN: usize = 2_000;
/// Events moved at once from the receiver.
const BATCH: usize = 1_000;
/// Longest delay before an event leaves the receiver.
const GROUPING: Duration = Duration::from_millis(50);

/// Bounds of a [`MemoryEventHistory`]. Beyond, the oldest events (by `Time`) are forgotten.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryEventHistoryOptions {
    /// Events kept (default 10 000).
    pub max_events: usize,
    /// Approximate memory of the events (default 32 MiB).
    pub max_bytes: usize,
    /// Events older than this are forgotten (default: none).
    pub max_age: Option<Duration>,
    /// Events raised in a burst and not recorded yet (default 10 000); beyond, the oldest
    /// ones are lost and counted ([`MemoryEventHistory::lost_events`]).
    pub queue: usize,
    /// Accept the deletion of events by the users with the DeleteHistory permission
    /// (default `false`). Without RolePermissions on the notifier, that is every user.
    pub deletable: bool,
}

impl Default for MemoryEventHistoryOptions {
    fn default() -> Self {
        Self {
            max_events: 10_000,
            max_bytes: 32 * 1024 * 1024,
            max_age: None,
            queue: 10_000,
            deletable: false,
        }
    }
}

/// Order of the events: `Time`, then the order in which they were raised.
type Key = (DateTime, u64);

#[derive(Debug, Default)]
struct Stored {
    events: BTreeMap<Key, (Arc<Event>, usize)>,
    bytes: usize,
}

#[derive(Debug)]
struct Shared {
    receiver: Arc<EventReceiver>,
    notifiers: HashSet<NodeId>,
    options: MemoryEventHistoryOptions,
    stored: Mutex<Stored>,
}

#[derive(Debug, Default)]
struct Stop {
    requested: AtomicBool,
    notify: Notify,
}

/// Events of some notifiers, kept in memory: a [`HistoryEventSource`] recording what
/// [`AddressSpace::subscribe_events`] delivers.
///
/// ```no_run
/// # fn f(server: opcua_rs_server::Server) -> Result<(), Box<dyn std::error::Error>> {
/// use opcua_rs_server::history::{MemoryEventHistory, MemoryEventHistoryOptions};
/// use opcua_rs_types::ObjectId;
/// let mut space = server.address_space().write();
/// // the Server object receives every event
/// let notifiers = [ObjectId::Server.into()];
/// server
///     .history()
///     .install_events(&mut space, &notifiers, MemoryEventHistoryOptions::default())?;
/// # Ok(()) }
/// ```
///
/// The events are immutable and shared with the subscriptions. The reader only gets those it
/// could receive with a monitored item: `ReceiveEvents` permission on the source, the type
/// and the condition, audit events for SecurityAdmin over an encrypted channel. The
/// permissions are those at the time of the read; the events of a deleted source are not
/// returned any more.
#[derive(Debug)]
pub struct MemoryEventHistory {
    shared: Arc<Shared>,
    stop: Arc<Stop>,
}

fn size_of(event: &Event) -> usize {
    let fields: usize = event
        .fields()
        .map(|(path, v)| {
            let names: usize = path.iter().map(|n| 32 + n.name.as_str().len()).sum();
            64 + names + v.byte_len()
        })
        .sum();
    256 + 48 * event.notifiers().len() + fields
}

fn time_of(event: &Event) -> DateTime {
    match event.get("Time") {
        Some(Variant::DateTime(t)) => *t,
        _ => DateTime::now(),
    }
}

impl Shared {
    /// Records the events waiting in the receiver.
    fn pump(&self) {
        let mut stored = self.stored.lock();
        loop {
            let batch = self.receiver.drain(BATCH);
            let done = batch.len() < BATCH;
            for d in batch {
                if let EventDelivery::Event(e) = d
                    && self.notifiers.iter().any(|n| e.is_notified_by(n))
                {
                    self.add(&mut stored, e);
                }
            }
            if done {
                break;
            }
        }
        self.forget_old(&mut stored);
    }

    fn add(&self, stored: &mut Stored, event: Arc<Event>) {
        let size = size_of(&event);
        let key = (time_of(&event), event.sequence());
        if let Some((_, old)) = stored.events.insert(key, (event, size)) {
            stored.bytes = stored.bytes.saturating_sub(old);
        }
        stored.bytes = stored.bytes.saturating_add(size);
        while stored.events.len() > self.options.max_events || stored.bytes > self.options.max_bytes {
            let Some((_, (_, size))) = stored.events.pop_first() else {
                break;
            };
            stored.bytes = stored.bytes.saturating_sub(size);
        }
    }

    fn forget_old(&self, stored: &mut Stored) {
        let Some(age) = self.options.max_age else { return };
        let ticks = i64::try_from(age.as_nanos() / 100).unwrap_or(i64::MAX);
        let limit = shift(DateTime::now(), ticks.saturating_neg());
        while let Some(first) = stored.events.first_entry() {
            if first.key().0 >= limit {
                break;
            }
            let (_, size) = first.remove();
            stored.bytes = stored.bytes.saturating_sub(size);
        }
    }
}

/// Where a read stopped, and the events still wanted (`u32::MAX`: no limit).
#[derive(Debug, Clone, Copy, PartialEq)]
struct Position {
    after: Key,
    remaining: u32,
}

impl Position {
    fn encode(self) -> Vec<u8> {
        let mut out = self.after.0.ticks().to_be_bytes().to_vec();
        out.extend_from_slice(&self.after.1.to_be_bytes());
        out.extend_from_slice(&self.remaining.to_be_bytes());
        out
    }

    fn decode(data: &[u8]) -> Option<Self> {
        let (ticks, rest) = data.split_first_chunk()?;
        let (sequence, rest) = rest.split_first_chunk()?;
        Some(Self {
            after: (
                DateTime::from_ticks(i64::from_be_bytes(*ticks)),
                u64::from_be_bytes(*sequence),
            ),
            remaining: u32::from_be_bytes(rest.try_into().ok()?),
        })
    }
}

/// Limits of a read: the start is included and the end excluded, as for values (Part 11
/// §6.5.3).
fn range(start: DateTime, end: DateTime) -> (Bound<Key>, Bound<Key>, bool) {
    let from = |t| Bound::Included((t, 0));
    let through = |t| Bound::Included((t, u64::MAX));
    match (start.is_null(), end.is_null()) {
        (false, true) => (from(start), Bound::Unbounded, false),
        (true, _) => (Bound::Unbounded, through(end), true),
        (false, false) if start == end => (from(start), through(start), false),
        (false, false) if start < end => (from(start), Bound::Excluded((end, 0)), false),
        (false, false) => (Bound::Excluded((end, u64::MAX)), through(start), true),
    }
}

impl MemoryEventHistory {
    /// Records from now on the events of `notifiers`. To be registered with
    /// [`HistoryManager::set_event_source`], or use [`HistoryManager::install_events`].
    pub fn start(
        space: &AddressSpace,
        notifiers: impl IntoIterator<Item = NodeId>,
        options: MemoryEventHistoryOptions,
    ) -> std::io::Result<Self> {
        let receiver = Arc::new(space.subscribe_events(options.queue));
        let shared = Arc::new(Shared {
            receiver: receiver.clone(),
            notifiers: notifiers.into_iter().collect(),
            options,
            stored: Mutex::default(),
        });
        let stop = Arc::new(Stop::default());
        // a thread rather than a task: works before the server starts, without runtime
        let (weak, s) = (Arc::downgrade(&shared), stop.clone());
        std::thread::Builder::new()
            .name("opcua-events".into())
            .spawn(move || {
                loop {
                    futures::executor::block_on(futures::future::select(
                        std::pin::pin!(receiver.ready()),
                        std::pin::pin!(s.notify.notified()),
                    ));
                    if s.requested.load(Ordering::Acquire) {
                        return;
                    }
                    let Some(shared) = weak.upgrade() else { return };
                    shared.pump();
                    drop(shared);
                    std::thread::sleep(GROUPING);
                }
            })?;
        Ok(Self { shared, stop })
    }

    /// Number of events kept.
    pub fn len(&self) -> usize {
        self.shared.pump();
        self.shared.stored.lock().events.len()
    }

    /// `true` without any event.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Events lost because they were raised faster than recorded.
    pub fn lost_events(&self) -> u64 {
        self.shared.receiver.dropped()
    }

    /// Forgets events by EventId, among those of `notifier`. Returns the ids found.
    pub fn delete_events<'a>(
        &self,
        notifier: &NodeId,
        event_ids: impl IntoIterator<Item = &'a ByteString>,
    ) -> HashSet<ByteString> {
        self.shared.pump();
        let wanted: HashSet<&ByteString> = event_ids.into_iter().collect();
        let mut found = HashSet::new();
        let mut stored = self.shared.stored.lock();
        let mut freed = 0usize;
        stored.events.retain(|_, (e, size)| {
            let gone = wanted.contains(e.event_id()) && e.is_notified_by(notifier);
            if gone {
                freed = freed.saturating_add(*size);
                found.insert(e.event_id().clone());
            }
            !gone
        });
        stored.bytes = stored.bytes.saturating_sub(freed);
        found
    }
}

impl Drop for MemoryEventHistory {
    fn drop(&mut self) {
        self.stop.requested.store(true, Ordering::Release);
        self.stop.notify.notify_one();
    }
}

impl HistoryEventSource for MemoryEventHistory {
    fn read(&self, node: &NodeId, q: &HistoryEventQuery<'_>) -> Result<HistoryEventPage, StatusCode> {
        if !self.shared.notifiers.contains(node) {
            return Err(StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED);
        }
        let filter = q.compile_filter()?;
        // the events raised before this request must be visible
        self.shared.pump();
        let one_time = q.start_time.is_null() || q.end_time.is_null();
        let position = match q.continuation {
            Some(c) => Some(Position::decode(c).ok_or(StatusCode::BAD_CONTINUATION_POINT_INVALID)?),
            None => None,
        };
        // NumValuesPerNode is a total when only one time is given, the size of the pages
        // otherwise
        let mut remaining = match position {
            Some(p) => p.remaining,
            None if one_time => q.num_values_per_node,
            None => u32::MAX,
        };
        let (mut low, mut high, descending) = range(q.start_time, q.end_time);
        if let Some(p) = position {
            if descending {
                high = Bound::Excluded(p.after);
            } else {
                low = Bound::Excluded(p.after);
            }
        }
        let empty = match (low, high) {
            (Bound::Included(a), Bound::Included(b)) => a > b,
            (Bound::Included(a) | Bound::Excluded(a), Bound::Included(b) | Bound::Excluded(b)) => a >= b,
            _ => false,
        };
        if empty || remaining == 0 {
            return Ok(HistoryEventPage::default());
        }
        let candidates: Vec<(Key, Arc<Event>)> = {
            let stored = self.shared.stored.lock();
            let copy = |(k, (e, _)): (&Key, &(Arc<Event>, usize))| (*k, e.clone());
            let all = stored.events.range((low, high));
            if descending {
                all.rev().take(MAX_SCAN + 1).map(copy).collect()
            } else {
                all.take(MAX_SCAN + 1).map(copy).collect()
            }
        };
        let accepted = q.receivable(candidates.iter().map(|(_, e)| &**e).take(MAX_SCAN));
        let wanted = q.limit.min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let mut page = HistoryEventPage::default();
        let mut bytes = 0usize;
        let mut last = None;
        for ((key, event), ok) in candidates.iter().zip(accepted) {
            if page.events.len() >= wanted {
                break;
            }
            if ok && event.is_notified_by(node) && filter.matches(&**event) {
                let fields = HistoryEventFieldList {
                    event_fields: Some(filter.select(&**event)),
                };
                let size = fields.byte_len();
                if bytes.saturating_add(size) > q.max_bytes && !page.events.is_empty() {
                    break;
                }
                bytes = bytes.saturating_add(size);
                page.events.push(fields);
            }
            last = Some(*key);
        }
        if remaining != u32::MAX {
            remaining = remaining.saturating_sub(u32::try_from(page.events.len()).unwrap_or(u32::MAX));
        }
        let more = candidates.last().map(|(k, _)| *k) != last;
        if let Some(after) = last.filter(|_| more && remaining > 0) {
            page.continuation = Some(Position { after, remaining }.encode());
        }
        Ok(page)
    }

    fn can_delete(&self) -> bool {
        self.shared.options.deletable
    }

    fn delete(&self, d: &DeleteEventDetails, _user: Option<&str>) -> HistoryUpdateResult {
        if !self.shared.options.deletable {
            return HistoryUpdateResult {
                status_code: StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED,
                ..Default::default()
            };
        }
        let ids = d.event_ids.as_deref().unwrap_or_default();
        let found = self.delete_events(&d.node_id, ids);
        let status = |id| {
            if found.contains(id) {
                StatusCode::GOOD
            } else {
                StatusCode::BAD_NO_ENTRY_EXISTS
            }
        };
        HistoryUpdateResult {
            status_code: StatusCode::GOOD,
            operation_results: Some(ids.iter().map(status).collect()),
            diagnostic_infos: None,
        }
    }
}

impl HistoryManager {
    /// Keeps the events of `notifiers` (objects or views, the Server object for every event)
    /// in memory from now on: starts a [`MemoryEventHistory`], sets the HistoryRead
    /// (HistoryWrite) bit of their EventNotifier and enables the event history capabilities.
    pub fn install_events(
        &self,
        space: &mut AddressSpace,
        notifiers: &[NodeId],
        options: MemoryEventHistoryOptions,
    ) -> Result<Arc<MemoryEventHistory>, AddressSpaceError> {
        if let Some(n) = notifiers.iter().find(|n| !space.contains(n)) {
            return Err(AddressSpaceError::NodeNotFound(n.clone()));
        }
        let mut bits = EVENT_NOTIFIER_HISTORY_READ;
        if options.deletable {
            bits |= EVENT_NOTIFIER_HISTORY_WRITE;
        }
        for n in notifiers {
            space.add_event_notifier_bits(n, bits)?;
        }
        let history = MemoryEventHistory::start(space, notifiers.iter().cloned(), options)
            .map_err(|e| AddressSpaceError::InvalidArgument(format!("event history thread: {e}")))?;
        let history = Arc::new(history);
        for n in notifiers {
            self.set_event_source(space, n, history.clone())?;
        }
        Ok(history)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn position_round_trip() {
        let p = Position {
            after: (DateTime::from_ticks(123_456_789), 42),
            remaining: 7,
        };
        assert_eq!(Position::decode(&p.encode()), Some(p));
        assert_eq!(Position::decode(&p.encode()[..19]), None);
        assert_eq!(Position::decode(&[0; 21]), None);
        assert_eq!(Position::decode(&[]), None);
    }
}
