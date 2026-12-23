//! Integration point of the event history.
//!
//! The history services do the generic work (limits, permissions, continuation points,
//! encoding of the results); a [`HistoryEventSource`] stores the events and applies the
//! [`EventFilter`].

use std::fmt;

use opcua_rs_types::{
    AccessLevelType, DateTime, DeleteEventDetails, EventFilter, HistoryEventFieldList, HistoryUpdateResult,
    NodeId, StatusCode, UpdateEventDetails,
};

/// `EventNotifier` bit telling that the event history of an object can be read.
pub const EVENT_NOTIFIER_HISTORY_READ: u8 = AccessLevelType::HISTORY_READ.0;
/// `EventNotifier` bit telling that the event history of an object can be updated.
pub const EVENT_NOTIFIER_HISTORY_WRITE: u8 = AccessLevelType::HISTORY_WRITE.0;

/// A read of historical events (`ReadEventDetails`), one page.
#[derive(Debug, Clone, Copy)]
pub struct HistoryEventQuery<'a> {
    /// Start time ([`DateTime::MIN`] when not specified). Later than `end_time` for a
    /// descending order.
    pub start_time: DateTime,
    /// End time ([`DateTime::MIN`] when not specified).
    pub end_time: DateTime,
    /// `NumValuesPerNode` of the request (0: no limit).
    pub num_values_per_node: u32,
    /// Select and where clauses.
    pub filter: &'a EventFilter,
    /// Maximum number of events to return in this page.
    pub limit: usize,
    /// Position returned with the previous page.
    pub continuation: Option<&'a [u8]>,
}

/// One page of historical events.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HistoryEventPage {
    /// The selected fields of the events, in time order.
    pub events: Vec<HistoryEventFieldList>,
    /// Position of the next page (opaque for the server, at most 1 KiB), when there are more
    /// events.
    pub continuation: Option<Vec<u8>>,
}

/// History of the events of a notifier (register it with
/// [`HistoryManager::set_event_source`](super::HistoryManager::set_event_source)). Called on
/// the blocking thread pool, without any lock held.
pub trait HistoryEventSource: Send + Sync + fmt::Debug {
    /// Reads one page of events.
    fn read(&self, node: &NodeId, query: &HistoryEventQuery<'_>) -> Result<HistoryEventPage, StatusCode>;

    /// Inserts or replaces events. Default: `BadHistoryOperationUnsupported`.
    fn update(&self, details: &UpdateEventDetails, user: Option<&str>) -> HistoryUpdateResult {
        let _ = (details, user);
        unsupported()
    }

    /// Deletes events. Default: `BadHistoryOperationUnsupported`.
    fn delete(&self, details: &DeleteEventDetails, user: Option<&str>) -> HistoryUpdateResult {
        let _ = (details, user);
        unsupported()
    }
}

fn unsupported() -> HistoryUpdateResult {
    HistoryUpdateResult {
        status_code: StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED,
        ..Default::default()
    }
}
