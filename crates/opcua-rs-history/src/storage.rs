//! The storage back end trait.

use std::fmt;

use opcua_rs_types::{DataValue, DateTime, HistoryUpdateType, ModificationInfo, NodeId, StatusCode};

use crate::aggregate::{HISTORIAN_EXTRA_DATA, INFO_TYPE_DATA_VALUE};
use crate::error::HistoryError;

/// A read of raw values: a time range (both limits **included**), an order and size limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawQuery {
    /// Earliest source timestamp.
    pub from: DateTime,
    /// Latest source timestamp.
    pub to: DateTime,
    /// Latest values first.
    pub descending: bool,
    /// Maximum number of values.
    pub limit: usize,
    /// Approximate maximum size of the values (encoded bytes); at least one value is returned.
    pub max_bytes: usize,
}

impl RawQuery {
    /// Ascending values of `[from, to]`, at most `limit`.
    pub fn new(from: DateTime, to: DateTime, limit: usize) -> Self {
        Self {
            from,
            to,
            descending: false,
            limit,
            max_bytes: usize::MAX,
        }
    }

    /// Latest values first.
    pub fn descending(mut self) -> Self {
        self.descending = true;
        self
    }

    /// With a size limit.
    pub fn max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }
}

/// Values returned by [`HistoryStorage::read_raw`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RawPage {
    /// The values, in the requested order.
    pub values: Vec<DataValue>,
    /// More values exist in the range (a limit was reached).
    pub more: bool,
}

/// A modified (inserted, replaced, deleted) value.
#[derive(Debug, Clone, PartialEq)]
pub struct ModifiedValue {
    /// The new value for an insertion, else the old value.
    pub value: DataValue,
    /// When, how and by whom.
    pub info: ModificationInfo,
}

/// Position in the modified values: several modifications may share a source timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModifiedPosition {
    /// Source timestamp.
    pub time: DateTime,
    /// Sequence number of the modification (increasing).
    pub sequence: i64,
}

/// A read of modified values. At the same timestamp the most recent modification comes first
/// (last when `range.descending`), as required by Part 11 §6.5.3.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModifiedQuery {
    /// Range, order and limits.
    pub range: RawQuery,
    /// Resume after this position ([`ModifiedPage::next`] of the previous page).
    pub after: Option<ModifiedPosition>,
}

/// Values returned by [`HistoryStorage::read_modified`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ModifiedPage {
    /// The values, in the requested order.
    pub values: Vec<ModifiedValue>,
    /// Position of the last value when more values exist.
    pub next: Option<ModifiedPosition>,
}

/// How [`HistoryStorage::update`] treats existing values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateMode {
    /// Only insert: `BadEntryExists` when a value exists at the timestamp.
    Insert,
    /// Only replace: `BadNoEntryExists` when there is none.
    Replace,
    /// Insert or replace.
    Update,
}

impl UpdateMode {
    /// The type recorded in the modification information.
    pub fn update_type(self) -> HistoryUpdateType {
        match self {
            Self::Insert => HistoryUpdateType::Insert,
            Self::Replace => HistoryUpdateType::Replace,
            Self::Update => HistoryUpdateType::Update,
        }
    }
}

/// Author and time of a modification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModificationContext {
    /// Modification time.
    pub time: DateTime,
    /// User name (empty for anonymous users).
    pub user_name: String,
}

impl ModificationContext {
    /// A modification made now.
    pub fn now(user_name: impl Into<String>) -> Self {
        Self {
            time: DateTime::now(),
            user_name: user_name.into(),
        }
    }

    pub(crate) fn info(&self, update_type: HistoryUpdateType) -> ModificationInfo {
        ModificationInfo {
            modification_time: self.time,
            update_type,
            user_name: self.user_name.as_str().into(),
        }
    }
}

/// A history back end (node-opcua `IHistoryStore`).
///
/// Values are identified by their node and **source timestamp** (100 ns resolution): one value
/// per timestamp. The methods are synchronous; the server calls them on the blocking thread
/// pool, so a back end may do I/O. Implementations are shared between threads.
///
/// Implementations must honour the limits of the queries (they bound the memory used by a
/// request) and must never panic on stored data.
pub trait HistoryStorage: Send + Sync + fmt::Debug {
    /// Stores collected values (not recorded as modifications). A value at an existing
    /// timestamp replaces it.
    fn append(&self, values: &[(NodeId, DataValue)]) -> Result<(), HistoryError>;

    /// Reads raw values.
    fn read_raw(&self, node: &NodeId, query: &RawQuery) -> Result<RawPage, HistoryError>;

    /// Reads modified values. Default: not supported.
    fn read_modified(&self, node: &NodeId, query: &ModifiedQuery) -> Result<ModifiedPage, HistoryError> {
        let _ = (node, query);
        Err(HistoryError::Unsupported)
    }

    /// Inserts or replaces values; one status per value (`GoodEntryInserted`,
    /// `GoodEntryReplaced`, `BadEntryExists`, `BadNoEntryExists`, `BadOutOfRange` when the
    /// retention does not allow the timestamp). Default: not supported.
    fn update(
        &self,
        node: &NodeId,
        mode: UpdateMode,
        values: &[DataValue],
        context: &ModificationContext,
    ) -> Result<Vec<StatusCode>, HistoryError> {
        let _ = (node, mode, values, context);
        Err(HistoryError::Unsupported)
    }

    /// Deletes the raw values (or, with `modified`, the modified values) with a source
    /// timestamp in `[from, to]` (both included). Returns the number of deleted values.
    /// Default: not supported.
    fn delete_range(
        &self,
        node: &NodeId,
        from: DateTime,
        to: DateTime,
        modified: bool,
        context: &ModificationContext,
    ) -> Result<u64, HistoryError> {
        let _ = (node, from, to, modified, context);
        Err(HistoryError::Unsupported)
    }

    /// Deletes the raw values at the given timestamps; one status per timestamp (`Good` or
    /// `BadNoEntryExists`). Default: not supported.
    fn delete_at(
        &self,
        node: &NodeId,
        times: &[DateTime],
        context: &ModificationContext,
    ) -> Result<Vec<StatusCode>, HistoryError> {
        let _ = (node, times, context);
        Err(HistoryError::Unsupported)
    }

    /// `true` when [`append`](Self::append) does no I/O: the server then stores each new
    /// value directly instead of queuing it for a writer thread. Default `false`.
    fn is_fast(&self) -> bool {
        false
    }
}

/// The time a value is stored at: its source timestamp, else its server timestamp.
pub fn value_time(v: &DataValue) -> Option<DateTime> {
    v.source_timestamp.or(v.server_timestamp).filter(|t| !t.is_null())
}

/// A value ready to be stored: source timestamp set (server timestamp or `now`), `Good` status
/// omitted.
pub fn normalize_value(mut v: DataValue, now: DateTime) -> DataValue {
    let time = value_time(&v).unwrap_or(now);
    v.source_timestamp = Some(time);
    if v.status == Some(StatusCode::GOOD) {
        v.status = None;
    }
    v
}

/// Sets the ExtraData bit: other values exist at this timestamp in the modified history.
pub(crate) fn mark_extra(v: &mut DataValue) {
    let s = v.status();
    v.status = Some(s.with_info_bits(s.info_bits() | HISTORIAN_EXTRA_DATA | INFO_TYPE_DATA_VALUE));
}
