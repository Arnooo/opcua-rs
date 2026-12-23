//! HistoryRead (Part 11 §6.5): raw, modified, processed, at time, annotations, events.

use opcua_rs_address_space::{AccessContext, AddressSpace, IndexRange};
use opcua_rs_history::aggregate::{
    AggregateOptions, AggregateType, IntervalGrid, Series, compute_annotation_count, compute_interval,
    value_at,
};
use opcua_rs_history::{HistoryError, ModifiedPosition, ModifiedQuery, RawPage, RawQuery};
use opcua_rs_types::{
    BinaryEncode, ByteString, DataValue, DateTime, ExtensionObject, HistoryData, HistoryEvent,
    HistoryModifiedData, HistoryReadRequest, HistoryReadResult, HistoryReadValueId, NodeId, PermissionType,
    ReadAnnotationDataDetails, ReadAtTimeDetails, ReadEventDetails, ReadProcessedDetails,
    ReadRawModifiedDetails, StatusCode, TimestampsToReturn, VariantTypeId,
};
use parking_lot::RwLock;

use super::events::HistoryEventQuery;
use super::{HistoryContinuationPoints, HistoryLimits, HistoryManager, HistoryNode, shift};

/// Values examined on each side of an interval to find the usable values around it (Part 13
/// §3.1.8 leaves the searched period to the server).
const CONTEXT_SCAN: usize = 1_024;
const CONTEXT_PAGE: usize = 32;
/// Largest event continuation kept for a [`HistoryEventSource`](super::HistoryEventSource).
const MAX_EVENT_POSITION: usize = 1_024;

/// Where a read stopped.
#[derive(Debug, Clone)]
pub(super) enum Cursor {
    Raw(RawCursor),
    Modified {
        cursor: RawCursor,
        after: Option<ModifiedPosition>,
    },
    /// Next interval.
    Processed(ProcessedCursor),
    /// Index of the next requested time.
    Times(usize),
    Events(Vec<u8>),
}

#[derive(Debug, Clone)]
pub(super) struct RawCursor {
    /// Remaining range, both limits included; `None` when finished.
    range: Option<(DateTime, DateTime)>,
    descending: bool,
    /// NumValuesPerNode when both times are given (values per response).
    per_page: Option<usize>,
    /// Values still wanted when only one time is given.
    remaining: Option<usize>,
    start_bound: Option<DateTime>,
    /// The end time, and whether it is also the start time.
    end_bound: Option<(DateTime, bool)>,
    /// Bounds were asked without the other time: `BadBoundNotFound` closes the values when there
    /// are less than wanted.
    open_bound: bool,
    /// Time of the last value returned.
    last: Option<DateTime>,
}

#[derive(Debug, Clone)]
pub(super) struct ProcessedCursor {
    grid: IntervalGrid,
    next: u64,
    aggregate: AggregateType,
    options: AggregateOptions,
}

/// Room left in the response.
struct Budget {
    bytes: usize,
    /// Times still answered by ReadAtTime (each one may search the values around).
    times: usize,
}

impl Budget {
    fn take(&mut self, values: &[DataValue]) {
        let size: usize = values.iter().map(BinaryEncode::byte_len).sum();
        self.bytes = self.bytes.saturating_sub(size);
    }
}

/// Result of one page: the data and where to continue.
struct Page {
    data: ExtensionObject,
    next: Option<Cursor>,
    empty: bool,
}

fn exact(h: &HistoryNode, node: &NodeId, t: DateTime) -> Result<Option<DataValue>, HistoryError> {
    Ok(h.storage().read_raw(node, &RawQuery::new(t, t, 1))?.values.pop())
}

/// The nearest value strictly before (or after) `t`.
fn nearest(h: &HistoryNode, node: &NodeId, t: DateTime, before: bool) -> Result<DataValue, HistoryError> {
    let q = if before {
        if t.is_null() {
            return Ok(bound_not_found(t));
        }
        RawQuery::new(DateTime::MIN, shift(t, -1), 1).descending()
    } else {
        RawQuery::new(shift(t, 1), DateTime::MAX, 1)
    };
    let found = h.storage().read_raw(node, &q)?.values.pop();
    Ok(found.unwrap_or_else(|| bound_not_found(t)))
}

fn bound_not_found(t: DateTime) -> DataValue {
    DataValue::from_status(StatusCode::BAD_BOUND_NOT_FOUND).with_source_timestamp(t)
}

/// Up to `wanted` usable values, and the values between them, on one side of a time (ascending
/// order).
fn context(
    h: &HistoryNode,
    node: &NodeId,
    from: DateTime,
    before: bool,
    wanted: usize,
    max_bytes: usize,
    o: &AggregateOptions,
) -> Result<Vec<DataValue>, HistoryError> {
    let usable = |v: &DataValue| {
        let s = v.status();
        s.is_good() || (s.is_uncertain() && !o.treat_uncertain_as_bad)
    };
    let mut out: Vec<DataValue> = Vec::new();
    let mut found = 0;
    let (mut lo, mut hi) = if before {
        (DateTime::MIN, from)
    } else {
        (from, DateTime::MAX)
    };
    'pages: while out.len() < CONTEXT_SCAN && lo <= hi {
        let q = RawQuery {
            descending: before,
            ..RawQuery::new(lo, hi, CONTEXT_PAGE).max_bytes(max_bytes)
        };
        let page = h.storage().read_raw(node, &q)?;
        let last = page.values.last().and_then(|v| v.source_timestamp);
        for v in page.values {
            let ok = usable(&v);
            out.push(v);
            if ok {
                found += 1;
                if found == wanted {
                    break 'pages;
                }
            }
        }
        match last {
            Some(t) if page.more && before && !t.is_null() => hi = shift(t, -1),
            Some(t) if page.more && !before => lo = shift(t, 1),
            _ => break,
        }
    }
    if before {
        out.reverse();
    }
    Ok(out)
}

/// First and last times holding data (`BadNoData` markers skipped).
fn extent(h: &HistoryNode, node: &NodeId) -> Result<Option<(DateTime, DateTime)>, HistoryError> {
    let edge = |descending| -> Result<Option<DateTime>, HistoryError> {
        let q = RawQuery {
            descending,
            ..RawQuery::new(DateTime::MIN, DateTime::MAX, CONTEXT_PAGE)
        };
        let values = h.storage().read_raw(node, &q)?.values;
        let v = values
            .iter()
            .find(|v| v.status().code() != StatusCode::BAD_NO_DATA)
            .or(values.last());
        Ok(v.and_then(|v| v.source_timestamp))
    };
    Ok(edge(false)?.zip(edge(true)?))
}

fn data(values: Vec<DataValue>, next: Option<Cursor>) -> Page {
    Page {
        empty: values.is_empty(),
        data: ExtensionObject::from_value(HistoryData {
            data_values: Some(values),
        }),
        next,
    }
}

/// Applies TimestampsToReturn and the index range.
fn shape(v: &mut DataValue, ttr: TimestampsToReturn, range: Option<&IndexRange>) {
    match ttr {
        TimestampsToReturn::Source => {
            v.server_timestamp = None;
            v.server_picoseconds = None;
        }
        TimestampsToReturn::Server => {
            v.source_timestamp = None;
            v.source_picoseconds = None;
        }
        _ => {}
    }
    if let Some(r) = range
        && !v.status().is_bad()
    {
        match v.value.as_ref().map(|x| r.read(x)) {
            Some(Ok(x)) => v.value = Some(x),
            Some(Err(s)) => {
                v.value = None;
                v.status = Some(s);
            }
            None => v.status = Some(StatusCode::BAD_INDEX_RANGE_NO_DATA),
        }
    }
}

impl RawCursor {
    fn new(d: &ReadRawModifiedDetails) -> Result<Self, StatusCode> {
        let (s, e) = (d.start_time, d.end_time);
        let n = usize::try_from(d.num_values_per_node).unwrap_or(usize::MAX);
        let bounds = |t| d.return_bounds.then_some(t);
        // at least two of the three parameters
        let mut c = Self {
            range: None,
            descending: false,
            per_page: None,
            remaining: None,
            start_bound: None,
            end_bound: None,
            open_bound: false,
            last: None,
        };
        match (s.is_null(), e.is_null()) {
            (false, false) => {
                c.per_page = (n > 0).then_some(n);
                c.descending = s > e;
                c.range = Some(match s.cmp(&e) {
                    std::cmp::Ordering::Less => (s, shift(e, -1)),
                    std::cmp::Ordering::Equal => (s, s),
                    std::cmp::Ordering::Greater => (shift(e, 1), s),
                });
                c.start_bound = bounds(s);
                c.end_bound = bounds(e).map(|t| (t, s == e));
            }
            (false, true) if n > 0 => {
                c.remaining = Some(n);
                c.range = Some((s, DateTime::MAX));
                c.start_bound = bounds(s);
                c.open_bound = d.return_bounds;
            }
            (true, false) if n > 0 => {
                c.remaining = Some(n);
                c.descending = true;
                c.range = Some((DateTime::MIN, e));
                c.start_bound = bounds(e);
                c.open_bound = d.return_bounds;
            }
            _ => return Err(StatusCode::BAD_HISTORY_OPERATION_INVALID),
        }
        Ok(c)
    }

    fn room(&self, limits: &HistoryLimits) -> usize {
        limits
            .max_return_values
            .max(1)
            .min(self.per_page.unwrap_or(usize::MAX))
            .min(self.remaining.unwrap_or(usize::MAX))
    }

    /// Accounts for `n` returned values; `true` when the read is finished.
    fn returned(&mut self, n: usize) -> bool {
        if let Some(r) = &mut self.remaining {
            *r = r.saturating_sub(n);
        }
        self.remaining == Some(0) || (self.range.is_none() && self.end_bound.is_none() && !self.open_bound)
    }

    fn page(
        &mut self,
        h: &HistoryNode,
        node: &NodeId,
        limits: &HistoryLimits,
        budget: &Budget,
    ) -> Result<Vec<DataValue>, HistoryError> {
        let room = self.room(limits);
        let mut out = Vec::new();
        if let Some(t) = self.start_bound.take()
            && exact(h, node, t)?.is_none()
        {
            out.push(nearest(h, node, t, !self.descending)?);
        }
        if let Some((from, to)) = self.range
            && out.len() < room
        {
            let q = RawQuery {
                descending: self.descending,
                ..RawQuery::new(from, to, room - out.len()).max_bytes(budget.bytes)
            };
            let RawPage { values, more } = h.storage().read_raw(node, &q)?;
            self.range = match values.last().and_then(|v| v.source_timestamp) {
                Some(t) if more && self.descending => Some((from, shift(t, -1))),
                Some(t) if more => Some((shift(t, 1), to)),
                _ => None,
            };
            out.extend(values);
        }
        self.last = out.last().and_then(|v| v.source_timestamp).or(self.last);
        if self.range.is_none() && out.len() < room {
            if let Some((t, instant)) = self.end_bound.take() {
                // the end is excluded from the range: a value at this time is the bound (except
                // when start = end, the value was returned then)
                let at_end = if instant { None } else { exact(h, node, t)? };
                out.push(match at_end {
                    Some(v) => v,
                    None => nearest(h, node, t, self.descending)?,
                });
            } else if self.open_bound {
                // Part 11 Table 1: one second after (before) the last value
                self.open_bound = false;
                let t = self.last.unwrap_or(DateTime::MIN);
                let second = DateTime::TICKS_PER_SECOND;
                out.push(bound_not_found(shift(
                    t,
                    if self.descending { -second } else { second },
                )));
            }
        }
        Ok(out)
    }
}

/// One HistoryRead request being processed.
struct Request<'a> {
    manager: &'a HistoryManager,
    limits: HistoryLimits,
    space: &'a RwLock<AddressSpace>,
    ctx: &'a AccessContext,
    points: &'a HistoryContinuationPoints,
    ttr: TimestampsToReturn,
    budget: Budget,
}

impl HistoryManager {
    /// Executes a HistoryRead request (blocking: storage accesses). The access rights are
    /// those of `ctx`; `points` holds the continuation points of the session.
    ///
    /// The server calls it for each HistoryRead request; public for embedding and tests.
    pub fn handle_read(
        &self,
        space: &RwLock<AddressSpace>,
        ctx: &AccessContext,
        points: &HistoryContinuationPoints,
        request: &HistoryReadRequest,
    ) -> Result<Vec<HistoryReadResult>, StatusCode> {
        let limits = self.limits();
        let nodes = request.nodes_to_read.as_deref().unwrap_or(&[]);
        if nodes.is_empty() {
            return Err(StatusCode::BAD_NOTHING_TO_DO);
        }
        if nodes.len() > limits.max_nodes_per_read {
            return Err(StatusCode::BAD_TOO_MANY_OPERATIONS);
        }
        points.expire(limits.continuation_point_lifetime);
        if request.release_continuation_points {
            return Ok(nodes
                .iter()
                .map(|n| {
                    let ok = points.release(&n.continuation_point);
                    HistoryReadResult {
                        status_code: if ok {
                            StatusCode::GOOD
                        } else {
                            StatusCode::BAD_CONTINUATION_POINT_INVALID
                        },
                        ..Default::default()
                    }
                })
                .collect());
        }
        if !matches!(
            request.timestamps_to_return,
            TimestampsToReturn::Source | TimestampsToReturn::Server | TimestampsToReturn::Both
        ) {
            return Err(StatusCode::BAD_TIMESTAMPS_TO_RETURN_INVALID);
        }
        let details = &request.history_read_details;
        let processed = details.inner_as::<ReadProcessedDetails>();
        if let Some(p) = processed
            && p.aggregate_type.as_ref().map_or(0, Vec::len) != nodes.len()
        {
            return Err(StatusCode::BAD_AGGREGATE_LIST_MISMATCH);
        }
        let mut r = Request {
            manager: self,
            space,
            ctx,
            points,
            ttr: request.timestamps_to_return,
            budget: Budget {
                bytes: limits.max_response_bytes,
                times: limits.max_times_per_read,
            },
            limits,
        };
        Ok(nodes
            .iter()
            .enumerate()
            .map(|(i, n)| {
                r.node(details, i, n)
                    .unwrap_or_else(|status_code| HistoryReadResult {
                        status_code,
                        ..Default::default()
                    })
            })
            .collect())
    }
}

impl Request<'_> {
    fn node(
        &mut self,
        details: &ExtensionObject,
        index: usize,
        n: &HistoryReadValueId,
    ) -> Result<HistoryReadResult, StatusCode> {
        let encoding = &n.data_encoding;
        if !encoding.is_null()
            && !(encoding.namespace_index == 0 && encoding.name.as_str() == "Default Binary")
        {
            return Err(StatusCode::BAD_DATA_ENCODING_UNSUPPORTED);
        }
        let range = if n.index_range.as_str().is_empty() {
            None
        } else {
            IndexRange::from_option(Some(&n.index_range))?
        };
        let resumed = !n.continuation_point.is_null() && !n.continuation_point.as_bytes().is_empty();
        let cursor = if resumed {
            Some(self.points.take(&n.node_id, self.ctx, &n.continuation_point)?)
        } else {
            None
        };
        let page = if let Some(d) = details.inner_as::<ReadEventDetails>() {
            self.events(&n.node_id, d, cursor)?
        } else {
            let h = self
                .manager
                .check(&self.space.read(), self.ctx, &n.node_id, None)?;
            // the values set before this request must be visible
            h.recorder.flush();
            let range = range.as_ref();
            if let Some(d) = details.inner_as::<ReadRawModifiedDetails>() {
                self.raw_or_modified(&h, &n.node_id, d, cursor, range)?
            } else if let Some(d) = details.inner_as::<ReadProcessedDetails>() {
                let aggregate = d.aggregate_type.as_ref().and_then(|a| a.get(index));
                self.processed(&h, &n.node_id, d, aggregate, cursor, range)?
            } else if let Some(d) = details.inner_as::<ReadAtTimeDetails>() {
                self.at_time(&h, &n.node_id, d, cursor, range)?
            } else if let Some(d) = details.inner_as::<ReadAnnotationDataDetails>() {
                self.annotations(&h, d, cursor)?
            } else {
                return Err(StatusCode::BAD_HISTORY_OPERATION_INVALID);
            }
        };
        let continuation_point = match page.next {
            Some(c) => self
                .points
                .add(&n.node_id, self.ctx, c, self.limits.max_continuation_points)?,
            None => ByteString::null(),
        };
        Ok(HistoryReadResult {
            status_code: if page.empty && !resumed && continuation_point.is_null() {
                StatusCode::GOOD_NO_DATA
            } else {
                StatusCode::GOOD
            },
            continuation_point,
            history_data: page.data,
        })
    }

    fn finish(&mut self, values: &mut [DataValue], range: Option<&IndexRange>) {
        self.budget.take(values);
        for v in values {
            shape(v, self.ttr, range);
        }
    }

    fn raw_or_modified(
        &mut self,
        h: &HistoryNode,
        node: &NodeId,
        d: &ReadRawModifiedDetails,
        cursor: Option<Cursor>,
        range: Option<&IndexRange>,
    ) -> Result<Page, StatusCode> {
        if d.is_read_modified {
            if d.return_bounds {
                return Err(StatusCode::BAD_INVALID_ARGUMENT);
            }
            let (mut cursor, after) = match cursor {
                None => (RawCursor::new(d)?, None),
                Some(Cursor::Modified { cursor, after }) => (cursor, after),
                Some(_) => return Err(StatusCode::BAD_CONTINUATION_POINT_INVALID),
            };
            let Some((from, to)) = cursor.range else {
                return Err(StatusCode::BAD_CONTINUATION_POINT_INVALID);
            };
            let q = ModifiedQuery {
                range: RawQuery {
                    descending: cursor.descending,
                    ..RawQuery::new(from, to, cursor.room(&self.limits)).max_bytes(self.budget.bytes)
                },
                after,
            };
            let page = h
                .storage()
                .read_modified(node, &q)
                .map_err(|e| failed(node, &e))?;
            let done = cursor.returned(page.values.len());
            let (mut values, infos): (Vec<_>, Vec<_>) =
                page.values.into_iter().map(|m| (m.value, m.info)).unzip();
            self.finish(&mut values, range);
            return Ok(Page {
                empty: values.is_empty(),
                next: page.next.filter(|_| !done).map(|p| Cursor::Modified {
                    cursor,
                    after: Some(p),
                }),
                data: ExtensionObject::from_value(HistoryModifiedData {
                    data_values: Some(values),
                    modification_infos: Some(infos),
                }),
            });
        }
        let mut cursor = match cursor {
            None => RawCursor::new(d)?,
            Some(Cursor::Raw(c)) => c,
            Some(_) => return Err(StatusCode::BAD_CONTINUATION_POINT_INVALID),
        };
        let mut values = cursor
            .page(h, node, &self.limits, &self.budget)
            .map_err(|e| failed(node, &e))?;
        let done = cursor.returned(values.len());
        self.finish(&mut values, range);
        Ok(data(values, (!done).then_some(Cursor::Raw(cursor))))
    }

    /// Checks that an aggregate makes sense for a variable (Part 13 Table 50).
    fn check_aggregate(&self, node: &NodeId, aggregate: AggregateType) -> Result<(), StatusCode> {
        if !aggregate.needs_numeric() {
            return Ok(());
        }
        let space = self.space.read();
        let v = space.find_node(node).and_then(|n| n.as_variable());
        let Some(v) = v else {
            return Err(StatusCode::BAD_NODE_ID_UNKNOWN);
        };
        if v.value_rank >= 0 {
            return Err(StatusCode::BAD_NOT_SUPPORTED);
        }
        use VariantTypeId as T;
        match space.builtin_type_of(&v.data_type) {
            // abstract types (Number, BaseDataType): checked on the values
            None
            | Some(
                T::Boolean
                | T::SByte
                | T::Byte
                | T::Int16
                | T::UInt16
                | T::Int32
                | T::UInt32
                | T::Int64
                | T::UInt64
                | T::Float
                | T::Double,
            ) => Ok(()),
            Some(_) => Err(StatusCode::BAD_AGGREGATE_NOT_SUPPORTED),
        }
    }

    fn processed(
        &mut self,
        h: &HistoryNode,
        node: &NodeId,
        d: &ReadProcessedDetails,
        aggregate: Option<&NodeId>,
        cursor: Option<Cursor>,
        range: Option<&IndexRange>,
    ) -> Result<Page, StatusCode> {
        let mut c = match cursor {
            Some(Cursor::Processed(c)) => c,
            Some(_) => return Err(StatusCode::BAD_CONTINUATION_POINT_INVALID),
            None => {
                let aggregate = aggregate
                    .and_then(AggregateType::from_node_id)
                    .filter(|a| h.aggregates.contains(a))
                    .ok_or(StatusCode::BAD_AGGREGATE_NOT_SUPPORTED)?;
                self.check_aggregate(node, aggregate)?;
                if let Some(a) = &h.annotations
                    && aggregate == AggregateType::AnnotationCount
                {
                    self.space.read().check_history_access(a, self.ctx, None)?;
                }
                if d.start_time.is_null() || d.end_time.is_null() {
                    return Err(StatusCode::BAD_INVALID_ARGUMENT);
                }
                let options = h.aggregate_options.with_configuration(&d.aggregate_configuration);
                options.validate()?;
                ProcessedCursor {
                    grid: IntervalGrid::new(d.start_time, d.end_time, d.processing_interval)?,
                    next: 0,
                    aggregate,
                    options,
                }
            }
        };
        let mut values = self.intervals(h, node, &mut c)?;
        self.finish(&mut values, range);
        let next = (c.next < c.grid.count()).then_some(Cursor::Processed(c));
        Ok(data(values, next))
    }

    /// Computes the next intervals.
    fn intervals(
        &self,
        h: &HistoryNode,
        node: &NodeId,
        c: &mut ProcessedCursor,
    ) -> Result<Vec<DataValue>, StatusCode> {
        let fail = |e: HistoryError| failed(node, &e);
        let invalid = StatusCode::BAD_CONTINUATION_POINT_INVALID;
        let limits = &self.limits;
        let per_page = u64::try_from(limits.max_return_values.max(1)).unwrap_or(u64::MAX);
        let mut end = c.grid.count().min(c.next.saturating_add(per_page));
        let first = c.grid.get(c.next).ok_or(invalid)?;
        let last = c.grid.get(end.saturating_sub(1)).ok_or(invalid)?;
        let forward = first.start <= first.end;
        // the values of the intervals, both limits included
        let (from, to) = if forward {
            (first.start, last.end)
        } else {
            (last.end, first.start)
        };
        let q = RawQuery {
            descending: !forward,
            ..RawQuery::new(from, to, limits.max_aggregate_values.max(1))
                .max_bytes(limits.max_aggregate_values.saturating_mul(100))
        };
        let RawPage { mut values, more } = if c.aggregate == AggregateType::AnnotationCount {
            // only needs the extent of the data
            RawPage::default()
        } else {
            h.storage().read_raw(node, &q).map_err(fail)?
        };
        let reached = values.last().and_then(|v| v.source_timestamp);
        if !forward {
            values.reverse();
        }
        // range actually loaded
        let (mut low, mut high) = (from, to);
        if more && let Some(t) = reached {
            if forward {
                high = t;
            } else {
                low = t;
            }
            // keep the intervals completely loaded
            let mut n = c.next;
            while n < end
                && c.grid
                    .get(n)
                    .is_some_and(|i| if forward { i.end <= t } else { i.end >= t })
            {
                n += 1;
            }
            end = n;
            if end == c.next {
                // too many values in a single interval
                return Err(StatusCode::BAD_RESOURCE_UNAVAILABLE);
            }
        }
        // the values around: two before (extrapolation), one after
        let budget = limits.max_response_bytes;
        let mut points = if low.is_null() {
            Vec::new()
        } else {
            context(h, node, shift(low, -1), true, 2, budget, &c.options).map_err(fail)?
        };
        points.append(&mut values);
        if high < DateTime::MAX {
            points.extend(context(h, node, shift(high, 1), false, 1, budget, &c.options).map_err(fail)?);
        }
        let series = match extent(h, node).map_err(fail)? {
            Some((a, b)) => Series::with_extent(&points, a, b),
            None => Series::new(&[]),
        };
        let annotations = if c.aggregate == AggregateType::AnnotationCount {
            let id = h
                .annotations
                .as_ref()
                .ok_or(StatusCode::BAD_AGGREGATE_NOT_SUPPORTED)?;
            let q = RawQuery::new(from, to, limits.max_aggregate_values.max(1))
                .max_bytes(limits.max_aggregate_values.saturating_mul(100));
            let p = h.storage().read_raw(id, &q).map_err(fail)?;
            if p.more {
                return Err(StatusCode::BAD_RESOURCE_UNAVAILABLE);
            }
            p.values.iter().filter_map(|v| v.source_timestamp).collect()
        } else {
            Vec::new()
        };
        let mut out = Vec::new();
        let mut size = 0usize;
        while c.next < end && (size < self.budget.bytes || out.is_empty()) {
            let i = c.grid.get(c.next).ok_or(invalid)?;
            let mut v = if c.aggregate == AggregateType::AnnotationCount {
                compute_annotation_count(&series, &annotations, &i, &c.options)
            } else {
                compute_interval(c.aggregate, &series, &i, &c.options)
            };
            v.server_timestamp = v.source_timestamp;
            size = size.saturating_add(v.byte_len());
            out.push(v);
            c.next += 1;
        }
        Ok(out)
    }

    /// The requested times and the index of the first one not answered yet.
    fn times<'t>(
        &self,
        times: Option<&'t Vec<DateTime>>,
        cursor: Option<Cursor>,
    ) -> Result<(&'t [DateTime], usize), StatusCode> {
        let times = times.map_or(&[][..], Vec::as_slice);
        if times.is_empty() {
            return Err(StatusCode::BAD_INVALID_ARGUMENT);
        }
        if times.len() > self.limits.max_times_per_read {
            return Err(StatusCode::BAD_TOO_MANY_OPERATIONS);
        }
        match cursor {
            None => Ok((times, 0)),
            Some(Cursor::Times(i)) if i < times.len() => Ok((times, i)),
            Some(_) => Err(StatusCode::BAD_CONTINUATION_POINT_INVALID),
        }
    }

    fn at_time(
        &mut self,
        h: &HistoryNode,
        node: &NodeId,
        d: &ReadAtTimeDetails,
        cursor: Option<Cursor>,
        range: Option<&IndexRange>,
    ) -> Result<Page, StatusCode> {
        let fail = |e: HistoryError| failed(node, &e);
        let (times, mut next) = self.times(d.req_times.as_ref(), cursor)?;
        let o = h.aggregate_options;
        let extent = extent(h, node).map_err(fail)?;
        let bytes = self.budget.bytes;
        let mut values = Vec::new();
        let mut size = 0usize;
        for t in times.get(next..).unwrap_or(&[]) {
            if (size >= bytes || self.budget.times == 0) && !values.is_empty() {
                break;
            }
            self.budget.times = self.budget.times.saturating_sub(1);
            next += 1;
            let v = match exact(h, node, *t).map_err(fail)? {
                Some(v) => v,
                None => {
                    let mut points = context(h, node, *t, true, 2, bytes, &o).map_err(fail)?;
                    points.extend(context(h, node, *t, false, 1, bytes, &o).map_err(fail)?);
                    let series = match extent {
                        Some((a, b)) => Series::with_extent(&points, a, b),
                        None => Series::new(&[]),
                    };
                    let mut v = value_at(&series, *t, d.use_simple_bounds, &o);
                    v.server_timestamp = Some(*t);
                    v
                }
            };
            size = size.saturating_add(v.byte_len());
            values.push(v);
        }
        self.finish(&mut values, range);
        Ok(data(values, (next < times.len()).then_some(Cursor::Times(next))))
    }

    fn annotations(
        &mut self,
        h: &HistoryNode,
        d: &ReadAnnotationDataDetails,
        cursor: Option<Cursor>,
    ) -> Result<Page, StatusCode> {
        let id = h
            .annotations
            .as_ref()
            .ok_or(StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED)?;
        self.space.read().check_history_access(id, self.ctx, None)?;
        let (times, mut next) = self.times(d.req_times.as_ref(), cursor)?;
        let mut values = Vec::new();
        let mut size = 0usize;
        for t in times.get(next..).unwrap_or(&[]) {
            if (size >= self.budget.bytes || self.budget.times == 0) && !values.is_empty() {
                break;
            }
            self.budget.times = self.budget.times.saturating_sub(1);
            next += 1;
            let v = exact(h, id, *t)
                .map_err(|e| failed(id, &e))?
                .unwrap_or_else(|| DataValue::from_status(StatusCode::BAD_NO_DATA).with_source_timestamp(*t));
            size = size.saturating_add(v.byte_len());
            values.push(v);
        }
        self.finish(&mut values, None);
        Ok(data(values, (next < times.len()).then_some(Cursor::Times(next))))
    }

    fn events(
        &mut self,
        node: &NodeId,
        d: &ReadEventDetails,
        cursor: Option<Cursor>,
    ) -> Result<Page, StatusCode> {
        {
            let space = self.space.read();
            space.check_channel_access(node, self.ctx, false)?;
            space.check_permission(node, self.ctx, PermissionType::READ_HISTORY)?;
        }
        let source = self
            .manager
            .event_sources
            .read()
            .get(node)
            .cloned()
            .ok_or(StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED)?;
        let position = match cursor {
            None => None,
            Some(Cursor::Events(p)) => Some(p),
            Some(_) => return Err(StatusCode::BAD_CONTINUATION_POINT_INVALID),
        };
        let specified = [
            !d.start_time.is_null(),
            !d.end_time.is_null(),
            d.num_values_per_node > 0,
        ];
        if specified.iter().filter(|s| **s).count() < 2 {
            return Err(StatusCode::BAD_HISTORY_OPERATION_INVALID);
        }
        let wanted = match usize::try_from(d.num_values_per_node) {
            Ok(n) if n > 0 => n,
            _ => usize::MAX,
        };
        let mut page = source.read(
            node,
            &HistoryEventQuery {
                start_time: d.start_time,
                end_time: d.end_time,
                num_values_per_node: d.num_values_per_node,
                filter: &d.filter,
                limit: self.limits.max_return_events.max(1).min(wanted),
                continuation: position.as_deref(),
                max_bytes: self.budget.bytes,
                space: self.space,
                access: self.ctx,
            },
        )?;
        page.continuation = page.continuation.filter(|c| {
            let ok = c.len() <= MAX_EVENT_POSITION;
            if !ok {
                tracing::warn!(%node, "event history position too long: continuation dropped");
            }
            ok
        });
        let size: usize = page.events.iter().map(BinaryEncode::byte_len).sum();
        self.budget.bytes = self.budget.bytes.saturating_sub(size);
        Ok(Page {
            empty: page.events.is_empty(),
            data: ExtensionObject::from_value(HistoryEvent {
                events: Some(page.events),
            }),
            next: page.continuation.map(Cursor::Events),
        })
    }
}

/// Logs a storage error and gives the status for the client.
pub(super) fn failed(node: &NodeId, error: &HistoryError) -> StatusCode {
    tracing::warn!(%node, %error, "history storage error");
    error.status_code()
}
