//! History of events: HistoryRead with `ReadEventDetails`, and their deletion.

use opcua_rs_types::{
    ByteString, DateTime, DeleteEventDetails, EventFilter, ExtensionObject, HistoryEvent, NodeId,
    ReadEventDetails, StatusCode, TimestampsToReturn,
};

use crate::error::ClientResult;
use crate::events::{EventData, field_names};
use crate::history::{HistoryRange, HistoryValues, Reader, content, expect_len};
use crate::session::Session;

impl Session {
    /// Reads the events a notifier (often the Server object) kept, in time order or, when
    /// `range.start` is after `range.end`, the latest first. The continuation points are
    /// followed up to `limit` events. `return_bounds` and `index_range` do not apply.
    ///
    /// ```no_run
    /// # async fn f(session: opcua_rs_client::Session) -> opcua_rs_client::ClientResult<()> {
    /// use opcua_rs_client::events::field;
    /// use opcua_rs_client::{EventFilterBuilder, HistoryRange, ObjectId};
    /// let filter = EventFilterBuilder::basic().filter(field("Severity").ge(500u16)).build();
    /// let last = HistoryRange::last_before(opcua_rs_types::DateTime::now(), 20);
    /// let events = session
    ///     .history_read_events(&ObjectId::Server.into(), &last, &filter, 20)
    ///     .await?;
    /// for e in events.values {
    ///     println!("{:?} {} {}", e.time(), e.severity(), e.message().text);
    /// }
    /// # Ok(()) }
    /// ```
    pub async fn history_read_events(
        &self,
        notifier: &NodeId,
        range: &HistoryRange,
        filter: &EventFilter,
        limit: usize,
    ) -> ClientResult<HistoryValues<EventData>> {
        let names = field_names(filter);
        let details = ExtensionObject::from_value(ReadEventDetails {
            num_values_per_node: range.num_values,
            start_time: range.start.unwrap_or(DateTime::MIN),
            end_time: range.end.unwrap_or(DateTime::MIN),
            filter: filter.clone(),
        });
        let mut range = range.clone();
        range.index_range.clear();
        if range.timestamps == TimestampsToReturn::Neither {
            range.timestamps = TimestampsToReturn::Source;
        }
        Reader::new(self, notifier, details, &range)
            .collect(limit, |data| {
                let events = content::<HistoryEvent>(data)?.and_then(|h| h.events);
                Ok(events
                    .unwrap_or_default()
                    .into_iter()
                    .map(|e| EventData::new(names.clone(), e.event_fields.unwrap_or_default()))
                    .collect())
            })
            .await
    }

    /// Deletes events of the history of a notifier, by `EventId`. One status per event.
    pub async fn history_delete_events(
        &self,
        notifier: &NodeId,
        event_ids: &[ByteString],
    ) -> ClientResult<Vec<StatusCode>> {
        let r = self
            .history_update_one(ExtensionObject::from_value(DeleteEventDetails {
                node_id: notifier.clone(),
                event_ids: Some(event_ids.to_vec()),
            }))
            .await?;
        expect_len(r.operation_results.unwrap_or_default(), event_ids.len())
    }
}
