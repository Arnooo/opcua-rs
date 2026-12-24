//! Monitored items: data change filters, deadbands and the bounded notification queue.

use std::collections::VecDeque;

use opcua_rs_address_space::IndexRange;
use opcua_rs_types::{
    ArrayValues, AttributeId, BinaryEncode, DataChangeFilter, DataChangeTrigger, DataValue, DateTime,
    DecodingOptions, EventFieldList, ExtensionObject, MemoryReservation, MonitoredItemNotification,
    MonitoringMode, NodeId, QualifiedName, Range, StatusCode, TimestampsToReturn, UaString, UaStructure,
    Variant,
};

use super::aggregate::AggregateItem;
use super::events::{EventItem, MAX_FIELDS_PER_MESSAGE};

/// Info bits of a queued value that replaced a discarded one: InfoType = DataValue (0x400)
/// + Overflow (0x80) (OPC 10000-4 §7.39.1 / §5.12.1.5).
const OVERFLOW_BITS: u32 = 0x0000_0480;

/// How the value of an item is obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ItemSource {
    /// Change-driven through `AddressSpace::watch_value` (stored values).
    Watch,
    /// Periodic read at the sampling interval (bound getters, non-Value attributes).
    Sampled,
    /// Events of an EventNotifier attribute (`MonitoredItem::event`).
    Events,
}

/// Effective data change filter.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct ItemFilter {
    pub trigger: DataChangeTrigger,
    /// Absolute deadband (percent deadbands are converted with the EURange).
    pub deadband: Option<f64>,
}

impl Default for ItemFilter {
    fn default() -> Self {
        Self {
            trigger: DataChangeTrigger::StatusValue,
            deadband: None,
        }
    }
}

/// Parses the filter of a monitored item.
///
/// * null → default (StatusValue, no deadband);
/// * `DataChangeFilter` on the Value attribute: Absolute deadband (≥ 0, numeric data types),
///   Percent deadband (0..=100, needs an `EURange`, else `BadMonitoredItemFilterUnsupported`);
/// * `DataChangeFilter` on another attribute → `BadFilterNotAllowed`;
/// * `AggregateFilter`: see [`aggregate`](super::aggregate);
/// * EventFilter, anything else → `BadMonitoredItemFilterUnsupported`.
pub(crate) fn parse_filter(
    filter: &ExtensionObject,
    attribute: AttributeId,
    is_numeric: bool,
    eu_range: Option<Range>,
    options: &DecodingOptions,
) -> Result<ItemFilter, StatusCode> {
    if filter.is_null() {
        return Ok(ItemFilter::default());
    }
    if filter.type_id != DataChangeFilter::binary_encoding_id() {
        return Err(StatusCode::BAD_MONITORED_ITEM_FILTER_UNSUPPORTED);
    }
    let f: DataChangeFilter = filter
        .decode_inner(options)
        .map_err(|_| StatusCode::BAD_MONITORED_ITEM_FILTER_INVALID)?;
    if attribute != AttributeId::Value {
        return Err(StatusCode::BAD_FILTER_NOT_ALLOWED);
    }
    let deadband = match f.deadband_type {
        0 => None,
        1 => {
            if !is_numeric {
                return Err(StatusCode::BAD_FILTER_NOT_ALLOWED);
            }
            if !(f.deadband_value >= 0.0 && f.deadband_value.is_finite()) {
                return Err(StatusCode::BAD_DEADBAND_FILTER_INVALID);
            }
            Some(f.deadband_value)
        }
        2 => {
            if !is_numeric {
                return Err(StatusCode::BAD_FILTER_NOT_ALLOWED);
            }
            if !(0.0..=100.0).contains(&f.deadband_value) {
                return Err(StatusCode::BAD_DEADBAND_FILTER_INVALID);
            }
            let range = eu_range.ok_or(StatusCode::BAD_MONITORED_ITEM_FILTER_UNSUPPORTED)?;
            let span = (range.high - range.low).abs();
            if !span.is_finite() {
                return Err(StatusCode::BAD_DEADBAND_FILTER_INVALID);
            }
            Some(f.deadband_value / 100.0 * span)
        }
        _ => return Err(StatusCode::BAD_DEADBAND_FILTER_INVALID),
    };
    Ok(ItemFilter {
        trigger: f.trigger,
        deadband,
    })
}

/// Numeric value of a scalar variant.
pub(crate) fn as_f64(v: &Variant) -> Option<f64> {
    Some(match v {
        Variant::SByte(x) => f64::from(*x),
        Variant::Byte(x) => f64::from(*x),
        Variant::Int16(x) => f64::from(*x),
        Variant::UInt16(x) => f64::from(*x),
        Variant::Int32(x) => f64::from(*x),
        Variant::UInt32(x) => f64::from(*x),
        #[allow(clippy::cast_precision_loss)]
        Variant::Int64(x) => *x as f64,
        #[allow(clippy::cast_precision_loss)]
        Variant::UInt64(x) => *x as f64,
        Variant::Float(x) => f64::from(*x),
        Variant::Double(x) => *x,
        _ => return None,
    })
}

#[allow(clippy::cast_precision_loss)]
fn array_f64(a: &ArrayValues) -> Option<Vec<f64>> {
    Some(match a {
        ArrayValues::SByte(v) => v.iter().map(|x| f64::from(*x)).collect(),
        ArrayValues::Byte(v) => v.iter().map(|x| f64::from(*x)).collect(),
        ArrayValues::Int16(v) => v.iter().map(|x| f64::from(*x)).collect(),
        ArrayValues::UInt16(v) => v.iter().map(|x| f64::from(*x)).collect(),
        ArrayValues::Int32(v) => v.iter().map(|x| f64::from(*x)).collect(),
        ArrayValues::UInt32(v) => v.iter().map(|x| f64::from(*x)).collect(),
        ArrayValues::Int64(v) => v.iter().map(|x| *x as f64).collect(),
        ArrayValues::UInt64(v) => v.iter().map(|x| *x as f64).collect(),
        ArrayValues::Float(v) => v.iter().map(|x| f64::from(*x)).collect(),
        ArrayValues::Double(v) => v.clone(),
        _ => return None,
    })
}

/// `true` when `new` differs from `old` by more than the deadband (any element for arrays).
fn exceeds_deadband(old: Option<&Variant>, new: Option<&Variant>, deadband: f64) -> bool {
    match (old, new) {
        (Some(Variant::Array(a)), Some(Variant::Array(b))) => {
            match (array_f64(&a.values), array_f64(&b.values)) {
                (Some(x), Some(y)) => {
                    a.dimensions != b.dimensions
                        || x.len() != y.len()
                        || x.iter()
                            .zip(&y)
                            .any(|(p, q)| (p - q).abs() > deadband || p.is_nan() != q.is_nan())
                }
                _ => a != b,
            }
        }
        (Some(a), Some(b)) => match (as_f64(a), as_f64(b)) {
            (Some(x), Some(y)) => (x - y).abs() > deadband || x.is_nan() != y.is_nan(),
            _ => a != b,
        },
        (a, b) => a != b,
    }
}

/// Removes the timestamps not requested by the client.
pub(crate) fn filter_timestamps(mut dv: DataValue, ttr: TimestampsToReturn) -> DataValue {
    match ttr {
        TimestampsToReturn::Source => {
            dv.server_timestamp = None;
            dv.server_picoseconds = None;
        }
        TimestampsToReturn::Server => {
            dv.source_timestamp = None;
            dv.source_picoseconds = None;
        }
        TimestampsToReturn::Neither | TimestampsToReturn::Invalid => {
            dv.server_timestamp = None;
            dv.server_picoseconds = None;
            dv.source_timestamp = None;
            dv.source_picoseconds = None;
        }
        TimestampsToReturn::Both => {}
    }
    dv
}

/// A monitored item of a subscription.
#[derive(Debug)]
pub(crate) struct MonitoredItem {
    pub id: u32,
    pub client_handle: u32,
    pub node_id: NodeId,
    pub attribute: AttributeId,
    pub index_range: UaString,
    pub range: Option<IndexRange>,
    pub data_encoding: QualifiedName,
    pub timestamps: TimestampsToReturn,
    pub mode: MonitoringMode,
    /// Revised sampling interval (ms).
    pub sampling_interval: f64,
    pub source: ItemSource,
    pub filter: ItemFilter,
    /// Values, and what each one takes of `memory`.
    pub queue: VecDeque<(DataValue, usize)>,
    pub queue_size: usize,
    pub discard_oldest: bool,
    /// Last sampled value (range applied, both timestamps), compared by the filter.
    pub last_value: Option<(DataValue, usize)>,
    /// Memory of `queue` and `last_value`.
    pub memory: MemoryReservation,
    /// Changes when the watch registration must be dropped (deleted / re-created).
    pub generation: u64,
    /// Items reported when this item reports (SetTriggering).
    pub links: Vec<u32>,
    /// Filter and queue of an event item.
    pub event: Option<Box<EventItem>>,
    /// State of an item with an aggregate filter: the samples go there, `queue` and `last_value`
    /// hold the results.
    pub aggregate: Option<Box<AggregateItem>>,
    /// Dropped with the item: ends its watch (see [`WatchRegistration`](super::WatchRegistration)).
    pub watch_alive: Option<tokio::sync::oneshot::Sender<()>>,
}

/// Notifications of one message.
#[derive(Debug, Default)]
pub(crate) struct Notifications {
    pub data: Vec<MonitoredItemNotification>,
    pub events: Vec<EventFieldList>,
    /// Number of event fields.
    fields: usize,
    /// Approximate size.
    pub bytes: usize,
}

/// Size of the values from which a message is considered full: the others go in the next one.
const MAX_BYTES_PER_MESSAGE: usize = 8 * 1024 * 1024;
/// Values up to this size are kept even when the memory for the sessions is exhausted, one per item
/// for the comparisons and one to report.
const SMALL_VALUE: usize = 256;

fn size_of(dv: &DataValue) -> usize {
    std::mem::size_of::<DataValue>().saturating_add(dv.byte_len())
}

/// What replaces a value that cannot be kept.
fn without_value(dv: &DataValue) -> DataValue {
    DataValue {
        value: None,
        status: Some(StatusCode::BAD_OUT_OF_MEMORY),
        source_timestamp: dv.source_timestamp,
        source_picoseconds: dv.source_picoseconds,
        server_timestamp: dv.server_timestamp,
        server_picoseconds: dv.server_picoseconds,
    }
}

impl Notifications {
    /// `true` when nothing can be added to a message of `max` notifications.
    pub fn is_full(&self, max: usize) -> bool {
        self.data.len() + self.events.len() >= max
            || self.fields >= MAX_FIELDS_PER_MESSAGE
            || self.bytes >= MAX_BYTES_PER_MESSAGE
    }
}

impl MonitoredItem {
    /// Handles a new sample: filter, then queue. Disabled items ignore samples.
    pub fn on_sample(&mut self, dv: DataValue) {
        if self.mode == MonitoringMode::Disabled {
            return;
        }
        if let Some(a) = &mut self.aggregate {
            a.push(dv);
            return;
        }
        if let Some((last, _)) = &self.last_value
            && !self.passes(last, &dv)
        {
            return;
        }
        self.report(dv);
    }

    /// Remembers a value and queues it.
    fn report(&mut self, dv: DataValue) {
        self.forget_last();
        let size = size_of(&dv);
        let (dv, charged) = if size <= SMALL_VALUE {
            (dv, 0)
        } else if self.memory.grow(size).is_ok() {
            (dv, size)
        } else {
            (without_value(&dv), 0)
        };
        self.last_value = Some((dv.clone(), charged));
        let ttr = self.timestamps;
        self.enqueue(filter_timestamps(dv, ttr));
    }

    /// Forgets the last value: the next sample is reported whatever its value.
    pub fn forget_last(&mut self) {
        if let Some((_, charged)) = self.last_value.take() {
            self.memory.shrink(charged);
        }
    }

    /// Drops the queued values.
    pub fn clear_values(&mut self) {
        while self.discard(true).is_some() {}
    }

    /// Takes the first (or last) queued value out.
    fn discard(&mut self, first: bool) -> Option<(DataValue, usize)> {
        let removed = if first {
            self.queue.pop_front()
        } else {
            self.queue.pop_back()
        };
        if let Some((_, charged)) = &removed {
            self.memory.shrink(*charged);
        }
        removed
    }

    /// Queues the aggregates of the intervals that ended before `now`.
    pub fn close_intervals(&mut self, now: DateTime) {
        let Some(a) = &mut self.aggregate else { return };
        for dv in a.close(now, self.queue_size) {
            self.report(dv);
        }
    }

    /// Replaces the filter. The samples of an aggregate are kept when it is only reconfigured.
    pub fn set_filter(&mut self, filter: ItemFilter, aggregate: Option<Box<AggregateItem>>) {
        self.filter = filter;
        if self.aggregate.is_some() != aggregate.is_some() {
            // a sample is not comparable to a result
            self.forget_last();
        }
        let old = std::mem::replace(&mut self.aggregate, aggregate);
        if let (Some(old), Some(new)) = (old, &mut self.aggregate) {
            new.adopt(*old);
        }
    }

    /// Drops the raw samples of an aggregate.
    pub fn forget_samples(&mut self) {
        if let Some(a) = &mut self.aggregate {
            a.clear();
        }
    }

    /// Queues the last value again (ResendData, transfer with initial values): for the reporting
    /// items only (OPC 10000-5 §9.2).
    pub fn resend_last(&mut self) {
        if self.mode != MonitoringMode::Reporting {
            return;
        }
        if let Some((dv, _)) = self.last_value.clone() {
            let ttr = self.timestamps;
            self.enqueue(filter_timestamps(dv, ttr));
        }
    }

    fn passes(&self, last: &DataValue, new: &DataValue) -> bool {
        let status_changed = last.status() != new.status();
        if self.attribute != AttributeId::Value {
            return status_changed || last.value != new.value;
        }
        let value_changed = || match self.filter.deadband {
            Some(d) => exceeds_deadband(last.value.as_ref(), new.value.as_ref(), d),
            None => last.value != new.value,
        };
        match self.filter.trigger {
            DataChangeTrigger::Status => status_changed,
            DataChangeTrigger::StatusValue => status_changed || value_changed(),
            DataChangeTrigger::StatusValueTimestamp => {
                status_changed || value_changed() || last.source_timestamp != new.source_timestamp
            }
        }
    }

    fn enqueue(&mut self, mut dv: DataValue) {
        if self.queue_size <= 1 {
            self.clear_values();
        } else if self.queue.len() >= self.queue_size {
            self.overflow(&mut dv);
        }
        // the memory for the sessions is exhausted: as when the queue is full
        let size = size_of(&dv);
        let mut charged = size;
        while self.memory.grow(size).is_err() {
            if self.queue.is_empty() {
                charged = 0;
                if size > SMALL_VALUE {
                    dv = without_value(&dv);
                }
                break;
            }
            self.overflow(&mut dv);
        }
        self.queue.push_back((dv, charged));
    }

    /// Discards a queued value to make room for `dv`.
    fn overflow(&mut self, dv: &mut DataValue) {
        self.discard(self.discard_oldest);
        match self.queue.front_mut() {
            Some((front, _)) if self.discard_oldest => set_overflow(front),
            _ => set_overflow(dv),
        }
    }

    /// Changes the queue size, keeping the newest (discardOldest) or oldest values.
    pub fn resize_queue(&mut self, size: usize) {
        self.queue_size = size.max(1);
        if let Some(e) = &mut self.event {
            e.truncate(self.queue_size, self.discard_oldest);
        }
        while self.queue.len() > self.queue_size {
            self.discard(self.discard_oldest);
        }
    }

    /// `true` when values or events are waiting.
    pub fn has_queued(&self) -> bool {
        !self.queue.is_empty() || self.event.as_ref().is_some_and(|e| !e.is_empty())
    }

    /// Number of values and events in the queue.
    pub fn queued(&self) -> usize {
        self.queue.len() + self.event.as_ref().map_or(0, |e| e.len())
    }

    /// Drops the queued values and events (disabled item).
    pub fn clear_queue(&mut self) {
        self.clear_values();
        self.forget_samples();
        if let Some(e) = &mut self.event {
            e.clear();
        }
    }

    /// Moves queued values or events into `out`, up to `max` notifications per message.
    pub fn drain_into(&mut self, out: &mut Notifications, max: usize) -> usize {
        let mut n = 0;
        while let Some(e) = &mut self.event
            && !out.is_full(max)
        {
            let Some(fields) = e.next_fields(self.client_handle) else {
                break;
            };
            out.fields += fields.event_fields.as_ref().map_or(0, Vec::len);
            out.bytes = out.bytes.saturating_add(fields.byte_len());
            out.events.push(fields);
            n += 1;
        }
        while !out.is_full(max) {
            let Some((value, _)) = self.discard(true) else {
                break;
            };
            out.bytes = out.bytes.saturating_add(size_of(&value));
            out.data.push(MonitoredItemNotification {
                client_handle: self.client_handle,
                value,
            });
            n += 1;
        }
        n
    }

    /// Value of a watch notification: index range applied, server timestamp now.
    pub fn watch_value(&self, mut dv: DataValue) -> DataValue {
        if let Some(r) = &self.range
            && let Some(v) = &dv.value
        {
            match r.read(v) {
                Ok(v) => dv.value = Some(v),
                Err(s) => {
                    dv.value = None;
                    dv.status = Some(s);
                }
            }
        }
        dv.server_timestamp = Some(DateTime::now());
        dv.server_picoseconds = None;
        dv
    }
}

fn set_overflow(dv: &mut DataValue) {
    let status = dv.status();
    dv.status = Some(StatusCode::from_u32(status.bits() | OVERFLOW_BITS));
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn item(queue_size: usize, discard_oldest: bool) -> MonitoredItem {
        MonitoredItem {
            id: 1,
            client_handle: 7,
            node_id: NodeId::numeric(2, 1),
            attribute: AttributeId::Value,
            index_range: UaString::null(),
            range: None,
            data_encoding: QualifiedName::default(),
            timestamps: TimestampsToReturn::Both,
            mode: MonitoringMode::Reporting,
            sampling_interval: 100.0,
            source: ItemSource::Watch,
            filter: ItemFilter::default(),
            queue: VecDeque::new(),
            memory: MemoryReservation::none(),
            queue_size,
            discard_oldest,
            last_value: None,
            generation: 0,
            links: Vec::new(),
            event: None,
            aggregate: None,
            watch_alive: None,
        }
    }

    #[test]
    fn queue_overflow_discard_oldest() {
        let mut it = item(3, true);
        for i in 0..5 {
            it.on_sample(DataValue::new(f64::from(i)));
        }
        let v: Vec<_> = it.queue.iter().map(|(d, _)| d.value.clone()).collect();
        assert_eq!(
            v,
            vec![
                Some(Variant::Double(2.0)),
                Some(Variant::Double(3.0)),
                Some(Variant::Double(4.0))
            ]
        );
        assert_eq!(it.queue[0].0.status().bits() & OVERFLOW_BITS, OVERFLOW_BITS);
        assert_eq!(it.queue[1].0.status().bits(), 0);
    }

    #[test]
    fn queue_overflow_discard_newest() {
        let mut it = item(2, false);
        for i in 0..4 {
            it.on_sample(DataValue::new(f64::from(i)));
        }
        assert_eq!(it.queue[0].0.value, Some(Variant::Double(0.0)));
        assert_eq!(it.queue[1].0.value, Some(Variant::Double(3.0)));
        assert_eq!(it.queue[1].0.status().bits() & OVERFLOW_BITS, OVERFLOW_BITS);
    }

    #[test]
    fn deadband_absolute() {
        let mut it = item(10, true);
        it.filter.deadband = Some(1.0);
        for v in [0.0, 0.5, 1.0, 1.5, 2.1, -5.0] {
            it.on_sample(DataValue::new(v));
        }
        let v: Vec<_> = it.queue.iter().map(|(d, _)| d.value.clone()).collect();
        assert_eq!(
            v,
            vec![
                Some(Variant::Double(0.0)),
                Some(Variant::Double(1.5)),
                Some(Variant::Double(-5.0))
            ]
        );
    }

    #[test]
    fn trigger_status_only() {
        let mut it = item(10, true);
        it.filter.trigger = DataChangeTrigger::Status;
        it.on_sample(DataValue::new(1.0));
        it.on_sample(DataValue::new(2.0));
        it.on_sample(DataValue::new(2.0).with_status(StatusCode::UNCERTAIN_INITIAL_VALUE));
        assert_eq!(it.queue.len(), 2);
    }

    #[test]
    fn same_value_not_reported() {
        let mut it = item(10, true);
        it.on_sample(DataValue::new(1i32));
        it.on_sample(DataValue::new(1i32));
        assert_eq!(it.queue.len(), 1);
    }

    fn budgeted(limit: usize) -> (MonitoredItem, std::sync::Arc<opcua_rs_types::MemoryBudget>) {
        let budget = opcua_rs_types::MemoryBudget::new(limit);
        let mut it = item(1000, true);
        it.memory = budget.try_reserve(0).unwrap();
        (it, budget)
    }

    /// Without memory left, the queue is shortened: the newest values stay.
    #[test]
    fn queue_within_the_memory_budget() {
        let (mut it, budget) = budgeted(2_000);
        for i in 0..1000 {
            it.on_sample(DataValue::new(f64::from(i)));
        }
        assert!(it.queue.len() < 25, "{}", it.queue.len());
        assert_eq!(it.queue.back().unwrap().0.value, Some(Variant::Double(999.0)));
        assert_eq!(it.queue[0].0.status().bits() & OVERFLOW_BITS, OVERFLOW_BITS);
        assert!(budget.used() <= budget.limit());
        let mut out = Notifications::default();
        it.drain_into(&mut out, usize::MAX);
        assert_eq!(budget.used(), 0);
        it.on_sample(DataValue::new(1.0));
        drop(it);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn large_value_without_memory() {
        let (mut it, budget) = budgeted(2_000);
        let large = |b: u8| DataValue::new(Variant::ByteString(vec![b; 5_000].into()));
        for i in 0..5 {
            it.on_sample(large(i));
        }
        let refused = |d: &DataValue| d.value.is_none() && d.status().code() == StatusCode::BAD_OUT_OF_MEMORY;
        assert!(!it.queue.is_empty() && it.queue.iter().all(|(d, _)| refused(d)));
        assert!(budget.used() < 1_000);
        // small values are still reported when others use all the memory
        it.clear_values();
        let _others = budget.try_reserve(budget.available()).unwrap();
        it.on_sample(DataValue::new(3.0));
        it.on_sample(DataValue::new(4.0));
        assert_eq!(it.queue.len(), 1);
        assert_eq!(it.queue[0].0.value, Some(Variant::Double(4.0)));
    }

    #[test]
    fn large_messages_are_split() {
        let mut it = item(10, true);
        for i in 0..4 {
            it.on_sample(DataValue::new(Variant::ByteString(vec![i; 5 << 20].into())));
        }
        let mut out = Notifications::default();
        assert_eq!(it.drain_into(&mut out, usize::MAX), 2);
        assert!(it.has_queued());
    }
}
