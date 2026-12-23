//! Historical access: HistoryRead and HistoryUpdate helpers of [`Session`] (node-opcua
//! `session.readHistoryValue`, `readAggregateValue`, `historyRead`...).

use std::collections::VecDeque;

use futures::Stream;
use opcua_rs_types::{
    AggregateConfiguration, ByteString, DataValue, DateTime, DeleteAtTimeDetails, DeleteRawModifiedDetails,
    ExtensionObject, HistoryData, HistoryModifiedData, HistoryReadRequest, HistoryReadResult,
    HistoryReadValueId, HistoryUpdateRequest, HistoryUpdateResult, ModificationInfo, NodeId,
    PerformUpdateType, ReadAtTimeDetails, ReadProcessedDetails, ReadRawModifiedDetails, ServiceResponse,
    StatusCode, TimestampsToReturn, UaString, UaStructure, UpdateDataDetails, UpdateStructureDataDetails,
};

use crate::error::{ClientError, ClientResult};
use crate::session::Session;

/// Successive empty pages accepted from a server before giving up (a server may answer without
/// value while it computes, but not for ever).
const MAX_EMPTY_PAGES: usize = 1_000;

/// What to read from the raw or modified history. At least two of `start`, `end` and
/// `num_values` must be given (Part 11 §6.5.3).
#[derive(Debug, Clone, PartialEq)]
pub struct HistoryRange {
    /// Start time, included. After `end`: the latest values come first.
    pub start: Option<DateTime>,
    /// End time, excluded.
    pub end: Option<DateTime>,
    /// With `start` and `end`: values per response (0: chosen by the server), the
    /// continuation points are followed to the end of the range. With only one of them:
    /// number of values wanted.
    pub num_values: u32,
    /// Also return the values at (or just outside of) the limits; `BadBoundNotFound` when
    /// there is none. Not for modified values.
    pub return_bounds: bool,
    /// Sub-range of array values, e.g. `"0:3"` (empty: whole value).
    pub index_range: String,
    /// Timestamps to return (default `Both`).
    pub timestamps: TimestampsToReturn,
}

impl HistoryRange {
    /// Values of `[start, end)`; `start > end` for the latest first.
    pub fn between(start: DateTime, end: DateTime) -> Self {
        Self {
            start: Some(start),
            end: Some(end),
            num_values: 0,
            return_bounds: false,
            index_range: String::new(),
            timestamps: TimestampsToReturn::Both,
        }
    }

    /// The first `n` values from `start`.
    pub fn first_from(start: DateTime, n: u32) -> Self {
        Self {
            end: None,
            num_values: n,
            ..Self::between(start, start)
        }
    }

    /// The last `n` values before `end` (included), latest first.
    pub fn last_before(end: DateTime, n: u32) -> Self {
        Self {
            start: None,
            num_values: n,
            ..Self::between(end, end)
        }
    }

    /// Values per response.
    pub fn page_size(mut self, n: u32) -> Self {
        self.num_values = n;
        self
    }

    /// With the bounding values.
    pub fn with_bounds(mut self) -> Self {
        self.return_bounds = true;
        self
    }

    fn details(&self, is_read_modified: bool) -> ExtensionObject {
        ExtensionObject::from_value(ReadRawModifiedDetails {
            is_read_modified,
            start_time: self.start.unwrap_or(DateTime::MIN),
            end_time: self.end.unwrap_or(DateTime::MIN),
            num_values_per_node: self.num_values,
            return_bounds: self.return_bounds,
        })
    }
}

/// A processed (aggregated) read.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessedRead {
    /// Start of the first interval.
    pub start: DateTime,
    /// End of the last interval; before `start` to go backwards.
    pub end: DateTime,
    /// Length of the intervals in ms; 0 for a single interval.
    pub processing_interval: f64,
    /// Aggregate function, e.g. `ObjectId::AggregateFunction_Average.into()`.
    pub aggregate: NodeId,
    /// Aggregate configuration (`None`: the one of the server for the variable).
    pub configuration: Option<AggregateConfiguration>,
}

/// Values collected from the history.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HistoryValues<T> {
    /// The values, in the requested order.
    pub values: Vec<T>,
    /// The limit was reached and more values exist.
    pub truncated: bool,
}

/// A value of the modified history.
#[derive(Debug, Clone, PartialEq)]
pub struct ModifiedHistoryValue {
    /// The inserted value, or the old value for the other modifications.
    pub value: DataValue,
    /// When, how and by whom.
    pub info: ModificationInfo,
}

/// A read in progress: releases its continuation point when it is dropped before the end.
#[derive(Debug)]
pub(crate) struct Reader {
    session: Session,
    details: ExtensionObject,
    timestamps: TimestampsToReturn,
    node: HistoryReadValueId,
    started: bool,
    empty_pages: usize,
}

impl Reader {
    pub(crate) fn new(
        session: &Session,
        node: &NodeId,
        details: ExtensionObject,
        range: &HistoryRange,
    ) -> Self {
        Self {
            session: session.clone(),
            details,
            timestamps: range.timestamps,
            node: HistoryReadValueId {
                node_id: node.clone(),
                index_range: if range.index_range.is_empty() {
                    UaString::null()
                } else {
                    range.index_range.as_str().into()
                },
                ..Default::default()
            },
            started: false,
            empty_pages: 0,
        }
    }

    fn has_more(&self) -> bool {
        !self.started || !self.node.continuation_point.as_bytes().is_empty()
    }

    /// The next page, `None` at the end.
    async fn page(&mut self) -> ClientResult<Option<ExtensionObject>> {
        if !self.has_more() {
            return Ok(None);
        }
        self.started = true;
        let request = self.node.clone();
        // used once: not to be released if this request fails
        self.node.continuation_point = ByteString::null();
        let r = self
            .session
            .history_read(self.details.clone(), self.timestamps, false, vec![request])
            .await?
            .pop()
            .ok_or(ClientError::Status(StatusCode::BAD_UNEXPECTED_ERROR))?;
        if r.status_code.is_bad() {
            return Err(ClientError::Status(r.status_code));
        }
        self.node.continuation_point = r.continuation_point;
        Ok(Some(r.history_data))
    }

    /// Refuses a server sending empty pages for ever.
    fn check_progress(&mut self, values: usize) -> ClientResult<()> {
        self.empty_pages = if values == 0 { self.empty_pages + 1 } else { 0 };
        if self.empty_pages > MAX_EMPTY_PAGES {
            return Err(ClientError::Status(StatusCode::BAD_UNEXPECTED_ERROR));
        }
        Ok(())
    }

    /// Releases the continuation point, if any.
    async fn release(&mut self) {
        if self.started && self.has_more() {
            let node = self.node.clone();
            self.node.continuation_point = ByteString::null();
            let r = self
                .session
                .history_read(self.details.clone(), self.timestamps, true, vec![node])
                .await;
            if let Err(error) = r {
                tracing::debug!(%error, "history continuation point not released");
            }
        }
    }

    /// Collects at most `limit` items.
    pub(crate) async fn collect<T>(
        mut self,
        limit: usize,
        extract: impl Fn(ExtensionObject) -> ClientResult<Vec<T>>,
    ) -> ClientResult<HistoryValues<T>> {
        let mut out = HistoryValues {
            values: Vec::new(),
            truncated: false,
        };
        while let Some(data) = self.page().await? {
            let page = extract(data)?;
            self.check_progress(page.len())?;
            let room = limit - out.values.len();
            out.truncated = page.len() > room;
            out.values.extend(page.into_iter().take(room));
            if out.values.len() >= limit {
                out.truncated |= self.has_more();
                break;
            }
        }
        self.release().await;
        Ok(out)
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        if self.started && self.has_more() && !self.session.is_closed() {
            let mut rest = Reader {
                session: self.session.clone(),
                details: std::mem::take(&mut self.details),
                timestamps: self.timestamps,
                node: std::mem::take(&mut self.node),
                started: true,
                empty_pages: 0,
            };
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move { rest.release().await });
            } else {
                rest.node.continuation_point = ByteString::null();
            }
        }
    }
}

pub(crate) fn content<T: UaStructure>(data: ExtensionObject) -> ClientResult<Option<T>> {
    if data.is_null() {
        return Ok(None);
    }
    data.into_inner::<T>()
        .map(Some)
        .map_err(|_| ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE))
}

fn data_values(data: ExtensionObject) -> ClientResult<Vec<DataValue>> {
    Ok(content::<HistoryData>(data)?
        .and_then(|d| d.data_values)
        .unwrap_or_default())
}

fn modified_values(data: ExtensionObject) -> ClientResult<Vec<ModifiedHistoryValue>> {
    let Some(d) = content::<HistoryModifiedData>(data)? else {
        return Ok(Vec::new());
    };
    let (values, infos) = (
        d.data_values.unwrap_or_default(),
        d.modification_infos.unwrap_or_default(),
    );
    if values.len() != infos.len() {
        return Err(ClientError::Status(StatusCode::BAD_UNEXPECTED_ERROR));
    }
    Ok(values
        .into_iter()
        .zip(infos)
        .map(|(value, info)| ModifiedHistoryValue { value, info })
        .collect())
}

impl Session {
    /// HistoryRead service, without any continuation handling. One result per node, in order.
    pub async fn history_read(
        &self,
        details: ExtensionObject,
        timestamps: TimestampsToReturn,
        release_continuation_points: bool,
        nodes: Vec<HistoryReadValueId>,
    ) -> ClientResult<Vec<HistoryReadResult>> {
        if nodes.is_empty() {
            return Ok(Vec::new());
        }
        let n = nodes.len();
        let r = self
            .send_request(
                HistoryReadRequest {
                    history_read_details: details,
                    timestamps_to_return: timestamps,
                    release_continuation_points,
                    nodes_to_read: Some(nodes),
                    ..Default::default()
                }
                .into(),
            )
            .await?;
        let ServiceResponse::HistoryRead(r) = r else {
            return Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE));
        };
        expect_len(r.results.unwrap_or_default(), n)
    }

    /// Reads raw values (node-opcua `session.readHistoryValue`), following the continuation
    /// points up to `limit` values.
    pub async fn history_read_raw(
        &self,
        node: &NodeId,
        range: &HistoryRange,
        limit: usize,
    ) -> ClientResult<HistoryValues<DataValue>> {
        Reader::new(self, node, range.details(false), range)
            .collect(limit, data_values)
            .await
    }

    /// Raw values as a stream: the pages are requested as the values are consumed. Dropping
    /// the stream releases its continuation point.
    pub fn history_stream_raw(
        &self,
        node: &NodeId,
        range: &HistoryRange,
    ) -> impl Stream<Item = ClientResult<DataValue>> + Send + 'static {
        let reader = Reader::new(self, node, range.details(false), range);
        futures::stream::try_unfold(
            (reader, VecDeque::new()),
            |(mut reader, mut values): (Reader, VecDeque<DataValue>)| async move {
                loop {
                    if let Some(v) = values.pop_front() {
                        return Ok(Some((v, (reader, values))));
                    }
                    let Some(data) = reader.page().await? else {
                        return Ok(None);
                    };
                    values = data_values(data)?.into();
                    reader.check_progress(values.len())?;
                }
            },
        )
    }

    /// Reads the modified values: inserted values, old values of the replaced and deleted
    /// ones, at most `limit`.
    pub async fn history_read_modified(
        &self,
        node: &NodeId,
        range: &HistoryRange,
        limit: usize,
    ) -> ClientResult<HistoryValues<ModifiedHistoryValue>> {
        Reader::new(self, node, range.details(true), range)
            .collect(limit, modified_values)
            .await
    }

    /// Reads the values at given times, interpolated by the server where no value exists. One
    /// value per time, in order.
    pub async fn history_read_at_time(
        &self,
        node: &NodeId,
        times: &[DateTime],
        use_simple_bounds: bool,
    ) -> ClientResult<Vec<DataValue>> {
        if times.is_empty() {
            return Ok(Vec::new());
        }
        let details = ExtensionObject::from_value(ReadAtTimeDetails {
            req_times: Some(times.to_vec()),
            use_simple_bounds,
        });
        let range = HistoryRange::between(DateTime::MIN, DateTime::MIN);
        let r = Reader::new(self, node, details, &range)
            .collect(times.len(), data_values)
            .await?;
        expect_len(r.values, times.len())
    }

    /// Reads aggregates (node-opcua `session.readAggregateValue`): one value per interval, at
    /// most `limit`.
    pub async fn history_read_processed(
        &self,
        node: &NodeId,
        read: &ProcessedRead,
        limit: usize,
    ) -> ClientResult<HistoryValues<DataValue>> {
        let details = ExtensionObject::from_value(ReadProcessedDetails {
            start_time: read.start,
            end_time: read.end,
            processing_interval: read.processing_interval,
            aggregate_type: Some(vec![read.aggregate.clone()]),
            aggregate_configuration: read.configuration.clone().unwrap_or(AggregateConfiguration {
                use_server_capabilities_defaults: true,
                ..Default::default()
            }),
        });
        let mut range = HistoryRange::between(read.start, read.end);
        // the only timestamp of an aggregate (Part 13 §5.4.3.1)
        range.timestamps = TimestampsToReturn::Source;
        Reader::new(self, node, details, &range)
            .collect(limit, data_values)
            .await
    }

    /// HistoryUpdate service. One result per detail, in order.
    pub async fn history_update(
        &self,
        details: Vec<ExtensionObject>,
    ) -> ClientResult<Vec<HistoryUpdateResult>> {
        if details.is_empty() {
            return Ok(Vec::new());
        }
        let n = details.len();
        let r = self
            .send_request(
                HistoryUpdateRequest {
                    history_update_details: Some(details),
                    ..Default::default()
                }
                .into(),
            )
            .await?;
        let ServiceResponse::HistoryUpdate(r) = r else {
            return Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE));
        };
        expect_len(r.results.unwrap_or_default(), n)
    }

    /// One update; a bad status of the operation is an error.
    pub(crate) async fn history_update_one(
        &self,
        details: ExtensionObject,
    ) -> ClientResult<HistoryUpdateResult> {
        let r = self
            .history_update(vec![details])
            .await?
            .pop()
            .ok_or(ClientError::Status(StatusCode::BAD_UNEXPECTED_ERROR))?;
        if r.status_code.is_bad() {
            return Err(ClientError::Status(r.status_code));
        }
        Ok(r)
    }

    /// Inserts, replaces or updates (inserts or replaces) values, identified by their source
    /// timestamp. One status per value: `GoodEntryInserted`, `GoodEntryReplaced`,
    /// `BadEntryExists`, `BadNoEntryExists`...
    pub async fn history_update_data(
        &self,
        node: &NodeId,
        operation: PerformUpdateType,
        values: Vec<DataValue>,
    ) -> ClientResult<Vec<StatusCode>> {
        let n = values.len();
        let r = self
            .history_update_one(ExtensionObject::from_value(UpdateDataDetails {
                node_id: node.clone(),
                perform_insert_replace: operation,
                update_values: Some(values),
            }))
            .await?;
        expect_len(r.operation_results.unwrap_or_default(), n)
    }

    /// [`history_update_data`](Self::history_update_data) for structured data (annotations),
    /// which also accepts `Remove`.
    pub async fn history_update_structure_data(
        &self,
        node: &NodeId,
        operation: PerformUpdateType,
        values: Vec<DataValue>,
    ) -> ClientResult<Vec<StatusCode>> {
        let n = values.len();
        let r = self
            .history_update_one(ExtensionObject::from_value(UpdateStructureDataDetails {
                node_id: node.clone(),
                perform_insert_replace: operation,
                update_values: Some(values),
            }))
            .await?;
        expect_len(r.operation_results.unwrap_or_default(), n)
    }

    /// Deletes the raw values (or the modified values) of `[start, end)`. Returns
    /// `GoodNoData` when there was none.
    pub async fn history_delete_range(
        &self,
        node: &NodeId,
        start: DateTime,
        end: DateTime,
        modified: bool,
    ) -> ClientResult<StatusCode> {
        let r = self
            .history_update_one(ExtensionObject::from_value(DeleteRawModifiedDetails {
                node_id: node.clone(),
                is_delete_modified: modified,
                start_time: start,
                end_time: end,
            }))
            .await?;
        Ok(r.status_code)
    }

    /// Deletes the values at given times. One status per time.
    pub async fn history_delete_at_time(
        &self,
        node: &NodeId,
        times: &[DateTime],
    ) -> ClientResult<Vec<StatusCode>> {
        let r = self
            .history_update_one(ExtensionObject::from_value(DeleteAtTimeDetails {
                node_id: node.clone(),
                req_times: Some(times.to_vec()),
            }))
            .await?;
        expect_len(r.operation_results.unwrap_or_default(), times.len())
    }
}

pub(crate) fn expect_len<T>(v: Vec<T>, n: usize) -> ClientResult<Vec<T>> {
    if v.len() == n {
        Ok(v)
    } else {
        Err(ClientError::Status(StatusCode::BAD_UNEXPECTED_ERROR))
    }
}
