//! Bounded in-memory back end (node-opcua `InMemoryHistoryStore`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use opcua_rs_types::{
    BinaryEncode, DataValue, DateTime, HistoryUpdateType, ModificationInfo, NodeId, StatusCode,
};
use parking_lot::{Mutex, RwLock};

use crate::error::HistoryError;
use crate::storage::{
    HistoryStorage, ModificationContext, ModifiedPage, ModifiedPosition, ModifiedQuery, ModifiedValue,
    RawPage, RawQuery, UpdateMode, mark_extra, normalize_value, value_time,
};

/// Limits of a [`MemoryHistory`], per node. The oldest values are dropped first.
#[derive(Debug, Clone, PartialEq)]
pub struct MemoryHistoryOptions {
    /// Values kept per node (default 10 000).
    pub max_values: usize,
    /// Approximate size of the values kept per node, in encoded bytes (default 16 MiB).
    pub max_bytes: usize,
    /// Modified values kept per node (default 1 000).
    pub max_modified: usize,
    /// Drop values older than this (default: no limit).
    pub max_age: Option<Duration>,
}

impl Default for MemoryHistoryOptions {
    fn default() -> Self {
        Self {
            max_values: 10_000,
            max_bytes: 16 * 1024 * 1024,
            max_modified: 1_000,
            max_age: None,
        }
    }
}

#[derive(Debug)]
struct Stored {
    value: DataValue,
    /// Modified values exist at this timestamp.
    extra: bool,
    size: usize,
}

#[derive(Debug, Default)]
struct NodeHistory {
    values: BTreeMap<i64, Stored>,
    bytes: usize,
    modified: BTreeMap<(i64, i64), ModifiedValue>,
    /// Keys of `modified`, oldest modification first (may hold keys already deleted).
    modified_order: VecDeque<(i64, i64)>,
    sequence: i64,
}

impl NodeHistory {
    fn insert(&mut self, time: i64, value: DataValue, extra: bool) {
        let size = value.byte_len();
        self.bytes = self.bytes.saturating_add(size);
        if let Some(old) = self.values.insert(time, Stored { value, extra, size }) {
            self.bytes = self.bytes.saturating_sub(old.size);
        }
    }

    fn remove(&mut self, time: i64) -> Option<DataValue> {
        let old = self.values.remove(&time)?;
        self.bytes = self.bytes.saturating_sub(old.size);
        Some(old.value)
    }

    fn evict(&mut self, o: &MemoryHistoryOptions, cutoff: i64) {
        while self.values.len() > o.max_values
            || self.bytes > o.max_bytes
            || self.values.first_key_value().is_some_and(|(t, _)| *t < cutoff)
        {
            let Some((_, old)) = self.values.pop_first() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(old.size);
        }
    }

    fn record(&mut self, time: i64, value: DataValue, info: ModificationInfo, max: usize) {
        if max == 0 {
            return;
        }
        self.sequence = self.sequence.saturating_add(1);
        let key = (time, self.sequence);
        self.modified.insert(key, ModifiedValue { value, info });
        self.modified_order.push_back(key);
        while self.modified_order.len() > max {
            if let Some(k) = self.modified_order.pop_front() {
                self.modified.remove(&k);
            }
        }
    }
}

type Shared = Arc<Mutex<NodeHistory>>;

/// History kept in memory, bounded per node by count, size and age. Lost on restart.
#[derive(Debug, Default)]
pub struct MemoryHistory {
    options: MemoryHistoryOptions,
    nodes: RwLock<HashMap<NodeId, Shared>>,
}

impl MemoryHistory {
    /// A store with the given limits.
    pub fn new(options: MemoryHistoryOptions) -> Self {
        Self {
            options,
            nodes: RwLock::default(),
        }
    }

    /// A store keeping at most `max_values` values per node.
    pub fn with_capacity(max_values: usize) -> Self {
        Self::new(MemoryHistoryOptions {
            max_values,
            max_bytes: usize::MAX,
            ..Default::default()
        })
    }

    /// Number of values stored for a node.
    pub fn len(&self, node: &NodeId) -> usize {
        self.get(node).map_or(0, |n| n.lock().values.len())
    }

    /// `true` when nothing is stored for a node.
    pub fn is_empty(&self, node: &NodeId) -> bool {
        self.len(node) == 0
    }

    fn get(&self, node: &NodeId) -> Option<Shared> {
        self.nodes.read().get(node).cloned()
    }

    fn get_or_create(&self, node: &NodeId) -> Shared {
        if let Some(n) = self.get(node) {
            return n;
        }
        self.nodes.write().entry(node.clone()).or_default().clone()
    }

    /// Oldest timestamp accepted now, in ticks.
    fn cutoff(&self) -> i64 {
        match self.options.max_age {
            Some(age) => {
                let ticks = i64::try_from(age.as_nanos() / 100).unwrap_or(i64::MAX);
                DateTime::now().ticks().saturating_sub(ticks)
            }
            None => i64::MIN,
        }
    }
}

impl HistoryStorage for MemoryHistory {
    fn append(&self, values: &[(NodeId, DataValue)]) -> Result<(), HistoryError> {
        let now = DateTime::now();
        let cutoff = self.cutoff();
        // consecutive values of a node share one lock
        for group in values.chunk_by(|a, b| a.0 == b.0) {
            let Some((node, _)) = group.first() else {
                continue;
            };
            let shared = self.get_or_create(node);
            let mut n = shared.lock();
            for (_, v) in group {
                let v = normalize_value(v.clone(), now);
                let time = value_time(&v).unwrap_or(now).ticks();
                let extra = n.values.get(&time).is_some_and(|s| s.extra);
                n.insert(time, v, extra);
                n.evict(&self.options, cutoff);
            }
        }
        Ok(())
    }

    fn read_raw(&self, node: &NodeId, q: &RawQuery) -> Result<RawPage, HistoryError> {
        let mut page = RawPage::default();
        let (from, to) = (q.from.ticks(), q.to.ticks());
        let Some(shared) = self.get(node).filter(|_| from <= to) else {
            return Ok(page);
        };
        let n = shared.lock();
        let mut range = n.values.range(from..=to);
        let mut bytes = 0usize;
        while let Some((_, s)) = if q.descending {
            range.next_back()
        } else {
            range.next()
        } {
            bytes = bytes.saturating_add(s.size);
            if page.values.len() >= q.limit || (bytes > q.max_bytes && !page.values.is_empty()) {
                page.more = true;
                break;
            }
            let mut v = s.value.clone();
            if s.extra {
                mark_extra(&mut v);
            }
            page.values.push(v);
        }
        Ok(page)
    }

    fn read_modified(&self, node: &NodeId, q: &ModifiedQuery) -> Result<ModifiedPage, HistoryError> {
        let mut page = ModifiedPage::default();
        let r = &q.range;
        let (from, to) = (r.from.ticks(), r.to.ticks());
        let Some(shared) = self.get(node).filter(|_| from <= to) else {
            return Ok(page);
        };
        let n = shared.lock();
        // (time ascending, sequence descending), or the reverse
        let mut keys: Vec<(i64, i64)> = n
            .modified
            .range((from, i64::MIN)..=(to, i64::MAX))
            .map(|(k, _)| *k)
            .collect();
        let order = |k: &(i64, i64)| (k.0, k.1.saturating_neg());
        keys.sort_unstable_by_key(order);
        if r.descending {
            keys.reverse();
        }
        if let Some(p) = q.after {
            let after = order(&(p.time.ticks(), p.sequence));
            keys.retain(|k| {
                if r.descending {
                    order(k) < after
                } else {
                    order(k) > after
                }
            });
        }
        let mut bytes = 0usize;
        let mut last = None;
        for k in keys {
            let Some(m) = n.modified.get(&k) else {
                continue;
            };
            bytes = bytes.saturating_add(m.value.byte_len());
            if page.values.len() >= r.limit || (bytes > r.max_bytes && !page.values.is_empty()) {
                page.next = last;
                break;
            }
            page.values.push(m.clone());
            last = Some(ModifiedPosition {
                time: DateTime::from_ticks(k.0),
                sequence: k.1,
            });
        }
        Ok(page)
    }

    fn update(
        &self,
        node: &NodeId,
        mode: UpdateMode,
        values: &[DataValue],
        context: &ModificationContext,
    ) -> Result<Vec<StatusCode>, HistoryError> {
        let o = &self.options;
        let cutoff = self.cutoff();
        let shared = self.get_or_create(node);
        let mut n = shared.lock();
        let mut results = Vec::with_capacity(values.len());
        for v in values {
            let v = normalize_value(v.clone(), context.time);
            let time = value_time(&v).unwrap_or(context.time).ticks();
            let exists = n.values.contains_key(&time);
            results.push(match (mode, exists) {
                (UpdateMode::Insert, true) => StatusCode::BAD_ENTRY_EXISTS,
                (UpdateMode::Replace, false) => StatusCode::BAD_NO_ENTRY_EXISTS,
                (_, true) => {
                    if let Some(old) = n.remove(time) {
                        n.record(time, old, context.info(mode.update_type()), o.max_modified);
                    }
                    n.insert(time, v, o.max_modified > 0);
                    n.evict(o, cutoff);
                    StatusCode::GOOD_ENTRY_REPLACED
                }
                (_, false) => {
                    let size = v.byte_len();
                    let full = n.values.len() >= o.max_values || n.bytes.saturating_add(size) > o.max_bytes;
                    let oldest = n.values.first_key_value().is_none_or(|(t, _)| time < *t);
                    if time < cutoff || size > o.max_bytes || (full && oldest) {
                        StatusCode::BAD_OUT_OF_RANGE
                    } else {
                        let info = context.info(HistoryUpdateType::Insert);
                        n.record(time, v.clone(), info, o.max_modified);
                        n.insert(time, v, false);
                        n.evict(o, cutoff);
                        StatusCode::GOOD_ENTRY_INSERTED
                    }
                }
            });
        }
        Ok(results)
    }

    fn delete_range(
        &self,
        node: &NodeId,
        from: DateTime,
        to: DateTime,
        modified: bool,
        context: &ModificationContext,
    ) -> Result<u64, HistoryError> {
        let (from, to) = (from.ticks(), to.ticks());
        let Some(shared) = self.get(node).filter(|_| from <= to) else {
            return Ok(0);
        };
        let mut n = shared.lock();
        if modified {
            let before = n.modified.len();
            n.modified.retain(|(t, _), _| !(from..=to).contains(t));
            n.modified_order.retain(|(t, _)| !(from..=to).contains(t));
            for (_, s) in n.values.range_mut(from..=to) {
                s.extra = false;
            }
            return Ok(u64::try_from(before - n.modified.len()).unwrap_or(u64::MAX));
        }
        let times: Vec<i64> = n.values.range(from..=to).map(|(t, _)| *t).collect();
        for t in &times {
            if let Some(old) = n.remove(*t) {
                n.record(
                    *t,
                    old,
                    context.info(HistoryUpdateType::Delete),
                    self.options.max_modified,
                );
            }
        }
        Ok(u64::try_from(times.len()).unwrap_or(u64::MAX))
    }

    fn delete_at(
        &self,
        node: &NodeId,
        times: &[DateTime],
        context: &ModificationContext,
    ) -> Result<Vec<StatusCode>, HistoryError> {
        let Some(shared) = self.get(node) else {
            return Ok(vec![StatusCode::BAD_NO_ENTRY_EXISTS; times.len()]);
        };
        let mut n = shared.lock();
        Ok(times
            .iter()
            .map(|t| match n.remove(t.ticks()) {
                Some(old) => {
                    let info = context.info(HistoryUpdateType::Delete);
                    n.record(t.ticks(), old, info, self.options.max_modified);
                    StatusCode::GOOD
                }
                None => StatusCode::BAD_NO_ENTRY_EXISTS,
            })
            .collect())
    }

    fn is_fast(&self) -> bool {
        true
    }
}
