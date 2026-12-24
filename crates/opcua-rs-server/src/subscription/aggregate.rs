//! `AggregateFilter` of the monitored items (OPC 10000-4 §7.22.4): the samples of an item are
//! kept for the interval in progress, and the aggregate engine of `opcua-rs-history` computes one
//! value per interval, queued when the interval has ended at a publishing cycle.
//!
//! The results are those HistoryRead would give for the same intervals: the samples are placed at
//! their source timestamp, and the last known value holds until the next one.
//!
//! State per item: the samples of the intervals not computed yet, and at most three older ones
//! that give the values at the start of the interval. It is bounded by
//! `ServerLimits::max_aggregate_values_per_item` and, for the whole server, by
//! `max_aggregate_memory`: beyond, the newest sample replaces the previous one and the results are
//! marked `UncertainDataSubNormal` + Partial.

use std::sync::Arc;

use opcua_rs_history::aggregate::{
    AggregateOptions, AggregateType, HISTORIAN_PARTIAL, INFO_TYPE_DATA_VALUE, Interval, Series,
    compute_interval,
};
use opcua_rs_types::{
    AggregateConfiguration, AggregateFilter, AggregateFilterResult, BinaryEncode, DataValue, DateTime,
    DecodingOptions, ExtensionObject, MemoryBudget, MemoryReservation, NodeId, StatusCode, UaStructure,
};

use crate::history::check_aggregate;

/// Longest processing interval: one year, in ms.
const MAX_PROCESSING_INTERVAL: f64 = 366.0 * 86_400_000.0;
/// Samples accepted whatever the memory budget: an item always knows its current value.
const FREE_SAMPLES: usize = 1;

/// Size of this sample; a larger one is replaced by a status.
const MAX_FREE_SIZE: usize = 256;

/// `true` when the filter of a monitored item is an `AggregateFilter`.
pub(crate) fn is_aggregate_filter(filter: &ExtensionObject) -> bool {
    filter.type_id == AggregateFilter::binary_encoding_id()
}

/// Aggregate state of a monitored item.
#[derive(Debug)]
pub(crate) struct AggregateItem {
    aggregate: AggregateType,
    options: AggregateOptions,
    /// Length of the intervals, in ticks (> 0).
    step: i64,
    /// Start of the first interval not computed yet.
    next: i64,
    /// Samples, by increasing source timestamp.
    samples: Vec<DataValue>,
    /// Time of the first sample received.
    first: i64,
    /// Samples were dropped since the last interval computed.
    lossy: bool,
    max_samples: usize,
    memory: MemoryReservation,
}

/// What `prepare` needs to know about the item and the server.
#[derive(Debug)]
pub(crate) struct AggregateContext<'a> {
    pub space: &'a opcua_rs_address_space::AddressSpace,
    pub node: &'a NodeId,
    /// Configuration of the variable, when it is historised.
    pub defaults: Option<AggregateOptions>,
    /// Revised sampling interval (ms).
    pub sampling: f64,
    pub publishing: f64,
    pub decoding: &'a DecodingOptions,
    pub max_samples: usize,
    pub memory: &'a Arc<MemoryBudget>,
}

fn ticks(ms: f64) -> i64 {
    #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
    let t = (ms * DateTime::TICKS_PER_MILLISECOND as f64).round() as i64;
    t.max(1)
}

fn time_of(dv: &DataValue) -> i64 {
    dv.source_timestamp.unwrap_or(DateTime::MIN).ticks()
}

fn size_of(dv: &DataValue) -> usize {
    std::mem::size_of::<DataValue>().saturating_add(dv.byte_len())
}

/// Start of the interval holding `now`, on the grid of `start`; `start` itself when it is later.
fn align(start: i64, step: i64, now: i64) -> i64 {
    if start >= now {
        return start;
    }
    // no overflow: the times are in 0..=i64::MAX
    let elapsed = now - start;
    start + elapsed - elapsed % step
}

impl AggregateItem {
    /// Validates and revises an `AggregateFilter` on a Value attribute.
    ///
    /// * `processingInterval`: at least twice the sampling interval, at most one year; 0 or
    ///   invalid: the publishing interval;
    /// * `startTime` in the past: moved to the interval in progress, on the same boundaries (the
    ///   values of the past are for HistoryRead); null: now;
    /// * configuration: the one of the filter, or the defaults of the variable.
    pub fn prepare(
        filter: &ExtensionObject,
        ctx: &AggregateContext<'_>,
        now: DateTime,
    ) -> Result<(Box<Self>, AggregateFilterResult), StatusCode> {
        let f: AggregateFilter = filter
            .decode_inner(ctx.decoding)
            .map_err(|_| StatusCode::BAD_MONITORED_ITEM_FILTER_INVALID)?;
        let aggregate = AggregateType::from_node_id(&f.aggregate_type)
            .filter(|a| *a != AggregateType::AnnotationCount)
            .ok_or(StatusCode::BAD_AGGREGATE_NOT_SUPPORTED)?;
        check_aggregate(ctx.space, ctx.node, aggregate)?;
        let options = ctx
            .defaults
            .unwrap_or_default()
            .with_configuration(&f.aggregate_configuration);
        options.validate()?;
        let requested = f.processing_interval;
        let interval = if requested.is_finite() && requested > 0.0 {
            requested
        } else {
            ctx.publishing
        };
        let interval = interval
            .min(MAX_PROCESSING_INTERVAL)
            .max(2.0 * ctx.sampling)
            .max(1.0);
        let step = ticks(interval);
        let now = now.ticks();
        let start = f.start_time.ticks();
        let next = if start <= 0 { now } else { align(start, step, now) };
        let result = AggregateFilterResult {
            revised_start_time: DateTime::from_ticks(next),
            revised_processing_interval: interval,
            revised_aggregate_configuration: AggregateConfiguration {
                use_server_capabilities_defaults: f.aggregate_configuration.use_server_capabilities_defaults,
                treat_uncertain_as_bad: options.treat_uncertain_as_bad,
                percent_data_bad: options.percent_data_bad,
                percent_data_good: options.percent_data_good,
                use_sloped_extrapolation: options.use_sloped_extrapolation,
            },
        };
        let memory = ctx.memory.try_reserve(0).unwrap_or_default();
        Ok((
            Box::new(Self {
                aggregate,
                options,
                step,
                next,
                samples: Vec::new(),
                first: 0,
                lossy: false,
                max_samples: ctx.max_samples.max(1),
                memory,
            }),
            result,
        ))
    }

    /// Takes the samples of the state it replaces (ModifyMonitoredItems).
    pub fn adopt(&mut self, old: Self) {
        // same intervals: also those that ended but are not reported yet
        if old.step == self.step && old.next <= self.next && (self.next - old.next) % self.step == 0 {
            self.next = old.next;
        }
        self.samples = old.samples;
        self.first = old.first;
        self.lossy = old.lossy;
        self.memory = old.memory;
    }

    /// Forgets the samples: the item starts again with the next one.
    pub fn clear(&mut self) {
        self.samples = Vec::new();
        self.lossy = false;
        self.memory.shrink(usize::MAX);
    }

    /// Adds a sample. Samples older than the last one are ignored; with the same timestamp, the
    /// newest replaces the other.
    pub fn push(&mut self, mut dv: DataValue) {
        let time = dv
            .source_timestamp
            .or(dv.server_timestamp)
            .unwrap_or_else(DateTime::now);
        dv.source_timestamp = Some(time);
        let size = size_of(&dv);
        match self.samples.last().map(time_of) {
            None => self.first = time.ticks(),
            Some(last) if time.ticks() < last => return,
            Some(last) if time.ticks() == last => self.drop_last(),
            Some(_) => {}
        }
        if self.samples.len() >= self.max_samples || self.memory.grow(size).is_err() {
            if self.samples.len() >= FREE_SAMPLES {
                self.lossy = true;
                self.drop_last();
            }
            // not accounted when the budget is exhausted: a single value, if it is small
            if self.memory.grow(size).is_err() && size > MAX_FREE_SIZE {
                dv.value = None;
                dv.status = Some(StatusCode::BAD_OUT_OF_MEMORY);
            }
        }
        self.samples.push(dv);
    }

    fn drop_last(&mut self) {
        if let Some(dv) = self.samples.pop() {
            self.memory.shrink(size_of(&dv));
        }
    }

    /// The results of the intervals that ended before `now`, at most the `max` latest ones.
    pub fn close(&mut self, now: DateTime, max: usize) -> Vec<DataValue> {
        let time = now.ticks();
        let Some(last) = self.samples.last() else {
            // nothing known yet (new user, item enabled again)
            self.next = align(self.next, self.step, time);
            return Vec::new();
        };
        let ended = time.saturating_sub(self.next) / self.step;
        if ended <= 0 {
            return Vec::new();
        }
        let ended = u64::try_from(ended).unwrap_or(0);
        let max = u64::try_from(max.max(1)).unwrap_or(u64::MAX);
        let skipped = i64::try_from(ended.saturating_sub(max)).unwrap_or(0);
        // the results beyond the queue size would be discarded at once
        self.next = self.next.saturating_add(self.step.saturating_mul(skipped));

        // the last value holds until now
        let held = (time_of(last) < time).then(|| DataValue {
            source_timestamp: Some(now),
            ..last.clone()
        });
        let end = time.max(time_of(last));
        let is_held = held.is_some();
        self.samples.extend(held);
        let mut out = Vec::new();
        while let Some(stop) = self.next.checked_add(self.step).filter(|s| *s <= time) {
            let series = Series::with_extent(
                &self.samples,
                DateTime::from_ticks(self.first),
                DateTime::from_ticks(end),
            );
            let interval = Interval {
                start: DateTime::from_ticks(self.next),
                end: DateTime::from_ticks(stop),
                truncated: false,
            };
            let mut dv = compute_interval(self.aggregate, &series, &interval, &self.options);
            dv.server_timestamp = Some(now);
            if self.lossy {
                mark_lossy(&mut dv);
            }
            out.push(dv);
            self.next = stop;
        }
        if is_held {
            self.samples.pop();
        }
        self.lossy = false;
        self.prune();
        out
    }

    /// Drops the samples before the next interval, except those giving the value at its start:
    /// the last two that are not bad, and the last one.
    fn prune(&mut self) {
        let before = self.samples.partition_point(|dv| time_of(dv) < self.next);
        let o = &self.options;
        let usable = |dv: &DataValue| {
            let s = dv.status();
            !(s.is_bad() || o.treat_uncertain_as_bad && s.is_uncertain())
        };
        let mut keep: Vec<usize> = self
            .samples
            .iter()
            .enumerate()
            .take(before)
            .rev()
            .filter(|(_, dv)| usable(dv))
            .take(2)
            .map(|(i, _)| i)
            .collect();
        keep.extend(before.checked_sub(1));
        let mut freed = 0;
        let mut index = 0;
        self.samples.retain(|dv| {
            let i = index;
            index += 1;
            let kept = i >= before || keep.contains(&i);
            if !kept {
                freed += size_of(dv);
            }
            kept
        });
        self.memory.shrink(freed);
    }
}

/// Some samples of the interval were dropped.
fn mark_lossy(dv: &mut DataValue) {
    let s = dv.status();
    if s.is_bad() {
        return;
    }
    let code = if s.is_good() {
        StatusCode::UNCERTAIN_DATA_SUB_NORMAL
    } else {
        s.code()
    };
    let bits = u16::try_from(s.bits() & 0xFFFF).unwrap_or(0);
    dv.status = Some(code.with_info_bits(bits | HISTORIAN_PARTIAL | INFO_TYPE_DATA_VALUE));
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use opcua_rs_address_space::AddressSpace;
    use opcua_rs_types::{VariableId, Variant};

    fn t(ms: i64) -> DateTime {
        DateTime::from_unix_millis(1_700_000_000_000 + ms)
    }

    fn at(ms: i64, v: f64) -> DataValue {
        DataValue::new(v).with_source_timestamp(t(ms))
    }

    fn prepare(
        f: AggregateFilter,
        max_samples: usize,
        memory: &Arc<MemoryBudget>,
        now: DateTime,
    ) -> Result<(Box<AggregateItem>, AggregateFilterResult), StatusCode> {
        let space = AddressSpace::new_standard().unwrap();
        AggregateItem::prepare(
            &ExtensionObject::from_value(f),
            &AggregateContext {
                space: &space,
                // a Double
                node: &VariableId::Server_ServerCapabilities_MinSupportedSampleRate.into(),
                defaults: None,
                sampling: 100.0,
                publishing: 1000.0,
                decoding: &DecodingOptions::default(),
                max_samples,
                memory,
            },
            now,
        )
    }

    fn filter(a: AggregateType, start: DateTime, interval: f64) -> AggregateFilter {
        AggregateFilter {
            start_time: start,
            aggregate_type: a.node_id(),
            processing_interval: interval,
            aggregate_configuration: AggregateConfiguration {
                use_server_capabilities_defaults: true,
                ..Default::default()
            },
        }
    }

    fn item(a: AggregateType) -> Box<AggregateItem> {
        prepare(filter(a, t(0), 1000.0), 100, &MemoryBudget::new(100_000), t(0))
            .unwrap()
            .0
    }

    fn doubles(v: &[DataValue]) -> Vec<Option<f64>> {
        v.iter()
            .map(|d| match d.value {
                Some(Variant::Double(x)) => Some(x),
                Some(Variant::Int32(x)) => Some(f64::from(x)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn revision() {
        let b = MemoryBudget::new(1000);
        let r = |f| prepare(f, 10, &b, t(10_300)).map(|(_, r)| r);
        let avg = AggregateType::Average;
        // in the past: the interval in progress, same boundaries
        let x = r(filter(avg, t(0), 1000.0)).unwrap();
        assert_eq!(x.revised_start_time, t(10_000));
        assert_eq!(x.revised_processing_interval, 1000.0);
        assert!(x.revised_aggregate_configuration.treat_uncertain_as_bad);
        assert_eq!(x.revised_aggregate_configuration.percent_data_good, 100);
        // in the future: unchanged; null: now
        assert_eq!(
            r(filter(avg, t(20_000), 1000.0)).unwrap().revised_start_time,
            t(20_000)
        );
        assert_eq!(
            r(filter(avg, DateTime::MIN, 1000.0)).unwrap().revised_start_time,
            t(10_300)
        );
        // at least twice the sampling interval
        for (asked, revised) in [(10.0, 200.0), (0.0, 1000.0), (f64::NAN, 1000.0), (-5.0, 1000.0)] {
            assert_eq!(
                r(filter(avg, t(0), asked)).unwrap().revised_processing_interval,
                revised
            );
        }
        assert!(r(filter(avg, t(0), 1e300)).unwrap().revised_processing_interval <= MAX_PROCESSING_INTERVAL);
        assert_eq!(
            r(filter(AggregateType::AnnotationCount, t(0), 1000.0)).unwrap_err(),
            StatusCode::BAD_AGGREGATE_NOT_SUPPORTED
        );
        let mut f = filter(avg, t(0), 1000.0);
        f.aggregate_configuration = AggregateConfiguration::default();
        f.aggregate_configuration.percent_data_bad = 10;
        assert_eq!(r(f).unwrap_err(), StatusCode::BAD_AGGREGATE_INVALID_INPUTS);
        let mut f = filter(avg, t(0), 1000.0);
        f.aggregate_type = NodeId::numeric(1, 1);
        assert_eq!(r(f).unwrap_err(), StatusCode::BAD_AGGREGATE_NOT_SUPPORTED);
    }

    #[test]
    fn intervals() {
        let mut i = item(AggregateType::Average);
        for (ms, v) in [(0, 1.0), (400, 2.0), (900, 6.0), (1000, 10.0), (1500, 20.0)] {
            i.push(at(ms, v));
        }
        assert!(i.close(t(999), 10).is_empty());
        let r = i.close(t(2100), 10);
        assert_eq!(doubles(&r), [Some(3.0), Some(15.0)]);
        assert_eq!(r[0].source_timestamp, Some(t(0)));
        assert_eq!(r[1].source_timestamp, Some(t(1000)));
        assert!(r[0].status().is_good());
        // nothing is reported twice
        assert!(i.close(t(2200), 10).is_empty());
        // no raw value in the interval: no data for Average
        assert_eq!(i.close(t(3000), 10)[0].status().code(), StatusCode::BAD_NO_DATA);
    }

    #[test]
    fn last_value_holds() {
        // a value set long ago and never changed since
        let mut i = item(AggregateType::TimeAverage2);
        i.push(at(-50_000, 7.0));
        let r = i.close(t(3000), 10);
        assert_eq!(doubles(&r), [Some(7.0); 3]);
        assert!(r.iter().all(|d| d.status().is_good()), "{r:?}");
        i.push(at(3500, 9.0));
        let r = i.close(t(5000), 10);
        assert_eq!(doubles(&r)[1], Some(9.0));
    }

    #[test]
    fn late_calls_give_the_latest_intervals() {
        let mut i = item(AggregateType::Count);
        i.push(at(0, 1.0));
        i.push(at(98_500, 1.0));
        let r = i.close(t(100_000), 3);
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].source_timestamp, Some(t(97_000)));
        assert_eq!(doubles(&r)[1], Some(1.0));
    }

    #[test]
    fn bounded_state() {
        let budget = MemoryBudget::new(3_000);
        let f = filter(AggregateType::Maximum, t(0), 1000.0);
        // by the number of samples
        let (mut i, _) = prepare(f.clone(), 5, &budget, t(0)).unwrap();
        for n in 0..100 {
            i.push(at(n, n as f64));
        }
        assert_eq!(i.samples.len(), 5);
        let r = i.close(t(1000), 10);
        assert_eq!(doubles(&r), [Some(99.0)]);
        assert_eq!(r[0].status().code(), StatusCode::UNCERTAIN_DATA_SUB_NORMAL);
        assert!(i.samples.len() <= 3);
        i.push(at(1500, 1.0));
        assert!(i.close(t(2000), 10)[0].status().is_good());
        // by the memory
        let (mut i, _) = prepare(f, 1_000_000, &budget, t(0)).unwrap();
        for n in 0..1000 {
            i.push(at(n, n as f64));
        }
        assert!(i.samples.len() < 40, "{}", i.samples.len());
        assert!(budget.used() <= budget.limit());
        i.clear();
        drop(i);
        assert!(budget.used() < 1_000);
    }

    #[test]
    fn out_of_order_and_replaced() {
        let mut i = item(AggregateType::Total);
        i.push(at(100, 1.0));
        i.push(at(100, 2.0));
        i.push(at(50, 3.0));
        assert_eq!(doubles(&i.samples), [Some(2.0)]);
        // cleared: starts again with the interval in progress
        i.clear();
        assert!(i.close(t(10_500), 10).is_empty());
        i.push(at(10_600, 1.0));
        assert_eq!(i.close(t(11_000), 10)[0].source_timestamp, Some(t(10_000)));
        assert_eq!(i.memory.bytes(), size_of(&at(0, 1.0)));
    }
}
