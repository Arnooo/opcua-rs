//! Event subscriptions: fluent [`EventFilterBuilder`] (node-opcua `constructEventFilter`), and
//! typed event stream (node-opcua `monitoredItem.on("changed", eventFields => ...)`).
//!
//! ```no_run
//! # async fn example(sub: opcua_rs_client::Subscription) -> Result<(), opcua_rs_client::ClientError> {
//! use opcua_rs_client::{EventFilterBuilder, MonitoredItemRequest, events::field};
//!
//! let filter = EventFilterBuilder::conditions()
//!     .select("ActiveState.EffectiveDisplayName")
//!     .filter(field("Severity").ge(500u16) & field("SourceName").like("Tank%"));
//! let mut events = sub.monitor_events(vec![MonitoredItemRequest::events(filter)]).await?;
//! sub.condition_refresh().await?;
//! while let Some(n) = events.recv().await {
//!     println!("{} {} {:?}", n.event.severity(), n.event.message().text, n.event.get("ActiveState.Id"));
//! }
//! # Ok(())
//! # }
//! ```

use std::collections::VecDeque;
use std::ops::{BitAnd, BitOr, Not};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use futures::Stream;
use futures::task::AtomicWaker;
use opcua_rs_types::{
    AttributeId, BinaryEncode, ByteString, ContentFilter, ContentFilterElement, DateTime, ElementOperand,
    EventFilter, EventFilterResult, ExtensionObject, FilterOperator, LiteralOperand, LocalizedText, NodeId,
    ObjectTypeId, QualifiedName, SimpleAttributeOperand, UaString, Variant, VariantTypeId,
};
use parking_lot::Mutex;

use crate::stream::{MAX_QUEUED_BYTES, MonitoredItemHandle};
use crate::subscription::MonitoredItem;

const BASE_EVENT_TYPE: NodeId = ObjectTypeId::BaseEventType.node_id();
const CONDITION_ID: &str = "ConditionId";

// ------------------------------------------------------------------ filter

fn operand(type_definition_id: NodeId, path: &str) -> SimpleAttributeOperand {
    if path == CONDITION_ID {
        // the ConditionId is the NodeId of the condition itself (Part 9 §5.5.2.13)
        return SimpleAttributeOperand {
            type_definition_id: ObjectTypeId::ConditionType.into(),
            browse_path: None,
            attribute_id: AttributeId::NodeId.as_u32(),
            index_range: UaString::null(),
        };
    }
    SimpleAttributeOperand {
        type_definition_id,
        browse_path: Some(path.split('.').map(QualifiedName::from).collect()),
        attribute_id: AttributeId::Value.as_u32(),
        index_range: UaString::null(),
    }
}

/// Name of a select clause: the browse path joined with `.`, `ConditionId` for an empty one.
fn field_name(o: &SimpleAttributeOperand) -> String {
    match o.browse_path.as_deref() {
        None | Some([]) => CONDITION_ID.to_owned(),
        Some(path) => {
            let names: Vec<String> = path.iter().map(ToString::to_string).collect();
            names.join(".")
        }
    }
}

/// Builder of an [`EventFilter`].
///
/// Fields are given by browse path (`"Message"`, `"2:PumpId"`, `"ActiveState.Id"`), evaluated on
/// any event type; `"ConditionId"` is the NodeId of the condition instance.
#[derive(Debug, Clone, Default)]
pub struct EventFilterBuilder {
    select: Vec<SimpleAttributeOperand>,
    condition: Option<Condition>,
}

impl EventFilterBuilder {
    /// No field selected.
    pub fn new() -> Self {
        Self::default()
    }

    /// The fields of BaseEventType: EventId, EventType, SourceNode, SourceName, Time,
    /// ReceiveTime, Message, Severity.
    pub fn basic() -> Self {
        Self::new().select_all([
            "EventId",
            "EventType",
            "SourceNode",
            "SourceName",
            "Time",
            "ReceiveTime",
            "Message",
            "Severity",
        ])
    }

    /// [`basic`](Self::basic) plus the fields needed to follow and acknowledge conditions:
    /// ConditionId, ConditionName, BranchId, Retain, EnabledState.Id, ActiveState.Id,
    /// AckedState.Id, ConfirmedState.Id, SuppressedOrShelved, Comment, Quality.
    pub fn conditions() -> Self {
        Self::basic().select_all([
            CONDITION_ID,
            "ConditionName",
            "BranchId",
            "Retain",
            "EnabledState.Id",
            "ActiveState.Id",
            "AckedState.Id",
            "ConfirmedState.Id",
            "SuppressedOrShelved",
            "Comment",
            "Quality",
        ])
    }

    /// Adds a field.
    pub fn select(self, path: &str) -> Self {
        self.select_of(BASE_EVENT_TYPE, path)
    }

    /// Adds several fields.
    pub fn select_all<'a>(self, paths: impl IntoIterator<Item = &'a str>) -> Self {
        paths.into_iter().fold(self, Self::select)
    }

    /// Adds a field that is only reported for events of `event_type` (and subtypes).
    pub fn select_of(mut self, event_type: impl Into<NodeId>, path: &str) -> Self {
        self.select.push(operand(event_type.into(), path));
        self
    }

    /// Adds any select clause (other attributes, index range...).
    pub fn select_operand(mut self, operand: SimpleAttributeOperand) -> Self {
        self.select.push(operand);
        self
    }

    /// Where clause; combined with `And` when called several times.
    pub fn filter(mut self, condition: Condition) -> Self {
        self.condition = Some(match self.condition.take() {
            Some(c) => c & condition,
            None => condition,
        });
        self
    }

    /// Only the events of this type and its subtypes.
    pub fn of_type(self, event_type: impl Into<NodeId>) -> Self {
        self.filter(of_type(event_type))
    }

    /// The filter to send to the server.
    pub fn build(&self) -> EventFilter {
        EventFilter {
            select_clauses: Some(self.select.clone()),
            where_clause: self.condition.as_ref().map(Condition::build).unwrap_or_default(),
        }
    }
}

impl From<EventFilterBuilder> for EventFilter {
    fn from(b: EventFilterBuilder) -> Self {
        b.build()
    }
}

/// Operand of a where clause: [`field`], [`literal`], or a computed value.
#[derive(Debug, Clone, PartialEq)]
pub struct Operand(OperandKind);

#[derive(Debug, Clone, PartialEq)]
enum OperandKind {
    Field(SimpleAttributeOperand),
    Literal(Variant),
    Computed(Box<Condition>),
}

/// A field of the event (`"Severity"`, `"2:PumpId"`, `"ActiveState.Id"`, `"ConditionId"`).
pub fn field(path: &str) -> Operand {
    Operand(OperandKind::Field(operand(BASE_EVENT_TYPE, path)))
}

/// A constant. Plain values convert to operands: `field("Severity").ge(500u16)`.
pub fn literal(value: impl Into<Variant>) -> Operand {
    Operand(OperandKind::Literal(value.into()))
}

/// `OfType`: the event type is `event_type` or a subtype.
pub fn of_type(event_type: impl Into<NodeId>) -> Condition {
    Condition {
        operator: FilterOperator::OfType,
        operands: vec![literal(event_type.into())],
    }
}

impl<T: Into<Variant>> From<T> for Operand {
    fn from(v: T) -> Self {
        literal(v)
    }
}

impl From<Condition> for Operand {
    fn from(c: Condition) -> Self {
        Operand(OperandKind::Computed(Box::new(c)))
    }
}

impl Operand {
    fn with(self, operator: FilterOperator, others: Vec<Operand>) -> Condition {
        let mut operands = vec![self];
        operands.extend(others);
        Condition { operator, operands }
    }

    /// `Equals`.
    #[allow(clippy::should_implement_trait)]
    pub fn eq(self, other: impl Into<Operand>) -> Condition {
        self.with(FilterOperator::Equals, vec![other.into()])
    }

    /// `Not(Equals)`.
    #[allow(clippy::should_implement_trait)]
    pub fn ne(self, other: impl Into<Operand>) -> Condition {
        !self.eq(other)
    }

    /// `GreaterThan`.
    pub fn gt(self, other: impl Into<Operand>) -> Condition {
        self.with(FilterOperator::GreaterThan, vec![other.into()])
    }

    /// `GreaterThanOrEqual`.
    pub fn ge(self, other: impl Into<Operand>) -> Condition {
        self.with(FilterOperator::GreaterThanOrEqual, vec![other.into()])
    }

    /// `LessThan`.
    pub fn lt(self, other: impl Into<Operand>) -> Condition {
        self.with(FilterOperator::LessThan, vec![other.into()])
    }

    /// `LessThanOrEqual`.
    pub fn le(self, other: impl Into<Operand>) -> Condition {
        self.with(FilterOperator::LessThanOrEqual, vec![other.into()])
    }

    /// `Between` (bounds included).
    pub fn between(self, low: impl Into<Operand>, high: impl Into<Operand>) -> Condition {
        self.with(FilterOperator::Between, vec![low.into(), high.into()])
    }

    /// `Like`: `%` any text, `_` one character, `[a-z]` / `[^a-z]` lists, `\` escape.
    pub fn like(self, pattern: &str) -> Condition {
        self.with(FilterOperator::Like, vec![literal(pattern)])
    }

    /// `InList`.
    pub fn in_list<T: Into<Operand>>(self, values: impl IntoIterator<Item = T>) -> Condition {
        self.with(
            FilterOperator::InList,
            values.into_iter().map(Into::into).collect(),
        )
    }

    /// `IsNull`: the event does not have this field.
    pub fn is_null(self) -> Condition {
        self.with(FilterOperator::IsNull, Vec::new())
    }

    /// `Equals(true)`, for boolean fields: `field("ActiveState.Id").is_true()`.
    pub fn is_true(self) -> Condition {
        self.eq(true)
    }

    /// `Cast` to a built-in type.
    pub fn cast(self, to: VariantTypeId) -> Operand {
        self.with(FilterOperator::Cast, vec![literal(to.data_type_id())])
            .into()
    }

    /// `BitwiseAnd`.
    pub fn bit_and(self, other: impl Into<Operand>) -> Operand {
        self.with(FilterOperator::BitwiseAnd, vec![other.into()]).into()
    }

    /// `BitwiseOr`.
    pub fn bit_or(self, other: impl Into<Operand>) -> Operand {
        self.with(FilterOperator::BitwiseOr, vec![other.into()]).into()
    }
}

/// A condition of a where clause; combine with `&`, `|` and `!`.
#[derive(Debug, Clone, PartialEq)]
pub struct Condition {
    operator: FilterOperator,
    operands: Vec<Operand>,
}

impl BitAnd for Condition {
    type Output = Condition;
    fn bitand(self, other: Condition) -> Condition {
        Operand::from(self).with(FilterOperator::And, vec![other.into()])
    }
}

impl BitOr for Condition {
    type Output = Condition;
    fn bitor(self, other: Condition) -> Condition {
        Operand::from(self).with(FilterOperator::Or, vec![other.into()])
    }
}

impl Not for Condition {
    type Output = Condition;
    fn not(self) -> Condition {
        Operand::from(self).with(FilterOperator::Not, Vec::new())
    }
}

impl Condition {
    /// The ContentFilter: elements numbered breadth first, so that an ElementOperand always
    /// refers to a later element.
    pub fn build(&self) -> ContentFilter {
        let mut elements = Vec::new();
        let mut queue: VecDeque<&Condition> = VecDeque::from([self]);
        let mut next_index = 1u32;
        while let Some(c) = queue.pop_front() {
            let operands = c
                .operands
                .iter()
                .map(|o| match &o.0 {
                    OperandKind::Field(f) => ExtensionObject::from_message(f),
                    OperandKind::Literal(v) => {
                        ExtensionObject::from_value(LiteralOperand { value: v.clone() })
                    }
                    OperandKind::Computed(inner) => {
                        queue.push_back(inner);
                        let index = next_index;
                        next_index = next_index.saturating_add(1);
                        ExtensionObject::from_value(ElementOperand { index })
                    }
                })
                .collect();
            elements.push(ContentFilterElement {
                filter_operator: c.operator,
                filter_operands: Some(operands),
            });
        }
        ContentFilter {
            elements: Some(elements),
        }
    }
}

// ------------------------------------------------------------------ events

/// The selected fields of a received event.
#[derive(Debug, Clone, PartialEq)]
pub struct EventData {
    names: Arc<[String]>,
    values: Vec<Variant>,
}

impl EventData {
    /// The selected fields `values` of an event, for the select clauses `names`.
    pub(crate) fn new(names: Arc<[String]>, mut values: Vec<Variant>) -> Self {
        // a server must return one value per select clause
        values.resize(names.len(), Variant::Empty);
        Self { names, values }
    }

    /// The value of a selected field, by browse path (`"Message"`, `"ActiveState.Id"`,
    /// `"ConditionId"`). `None` when it was not selected; [`Variant::Empty`] when the event
    /// does not have it.
    pub fn get(&self, path: &str) -> Option<&Variant> {
        let i = self.names.iter().position(|n| n == path)?;
        self.values.get(i)
    }

    /// The fields, in the order of the select clauses.
    pub fn fields(&self) -> impl Iterator<Item = (&str, &Variant)> {
        self.names.iter().map(String::as_str).zip(&self.values)
    }

    /// The values, in the order of the select clauses.
    pub fn values(&self) -> &[Variant] {
        &self.values
    }

    /// `EventId` (null when not selected), needed by
    /// [`Session::acknowledge`](crate::Session::acknowledge).
    pub fn event_id(&self) -> ByteString {
        match self.get("EventId") {
            Some(Variant::ByteString(b)) => b.clone(),
            _ => ByteString::null(),
        }
    }

    /// `EventType` (null when not selected).
    pub fn event_type(&self) -> NodeId {
        self.node_id("EventType").unwrap_or_default()
    }

    /// `SourceName`.
    pub fn source_name(&self) -> &str {
        match self.get("SourceName") {
            Some(Variant::String(s)) => s.as_str(),
            _ => "",
        }
    }

    /// `Message`.
    pub fn message(&self) -> LocalizedText {
        match self.get("Message") {
            Some(Variant::LocalizedText(t)) => (**t).clone(),
            _ => LocalizedText::null(),
        }
    }

    /// `Severity` (0 when not selected).
    pub fn severity(&self) -> u16 {
        match self.get("Severity") {
            Some(Variant::UInt16(s)) => *s,
            _ => 0,
        }
    }

    /// `Time`.
    pub fn time(&self) -> Option<DateTime> {
        match self.get("Time") {
            Some(Variant::DateTime(t)) => Some(*t),
            _ => None,
        }
    }

    /// A NodeId field.
    pub fn node_id(&self, path: &str) -> Option<NodeId> {
        match self.get(path) {
            Some(Variant::NodeId(n)) if !n.is_null() => Some((**n).clone()),
            _ => None,
        }
    }

    /// A Boolean field (`"ActiveState.Id"`).
    pub fn boolean(&self, path: &str) -> Option<bool> {
        match self.get(path) {
            Some(Variant::Boolean(b)) => Some(*b),
            _ => None,
        }
    }

    /// The condition instance that raised the event, when `ConditionId` is selected.
    pub fn condition_id(&self) -> Option<NodeId> {
        self.node_id(CONDITION_ID)
    }

    /// The event starts a ConditionRefresh: the conditions known so far are suspect until
    /// [`is_refresh_end`](Self::is_refresh_end).
    pub fn is_refresh_start(&self) -> bool {
        self.event_type() == ObjectTypeId::RefreshStartEventType
    }

    /// The event ends a ConditionRefresh.
    pub fn is_refresh_end(&self) -> bool {
        self.event_type() == ObjectTypeId::RefreshEndEventType
    }

    /// The server asks for a ConditionRefresh.
    pub fn is_refresh_required(&self) -> bool {
        self.event_type() == ObjectTypeId::RefreshRequiredEventType
    }

    /// The server lost events: the queue of the monitored item was full.
    pub fn is_queue_overflow(&self) -> bool {
        self.event_type() == ObjectTypeId::EventQueueOverflowEventType
    }
}

/// An event received by a monitored item.
#[derive(Debug, Clone, PartialEq)]
pub struct EventNotification {
    /// The monitored item.
    pub item: MonitoredItemHandle,
    /// The event.
    pub event: EventData,
    /// `true` when events older than this one were dropped because the consumer lagged.
    pub overflow: bool,
}

#[derive(Debug, Default)]
struct Inner {
    /// The events and the encoded sizes of their fields.
    items: VecDeque<(usize, EventNotification)>,
    bytes: usize,
    closed: bool,
}

impl Inner {
    fn pop(&mut self) -> Option<EventNotification> {
        let (size, event) = self.items.pop_front()?;
        self.bytes = self.bytes.saturating_sub(size);
        Some(event)
    }
}

/// Shared queue between the publish engine and an [`EventStream`].
#[derive(Debug)]
pub(crate) struct EventQueue {
    inner: Mutex<Inner>,
    waker: AtomicWaker,
    capacity: usize,
    dropped: AtomicU64,
}

impl EventQueue {
    pub(crate) fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Inner::default()),
            waker: AtomicWaker::new(),
            capacity: capacity.max(1),
            dropped: AtomicU64::new(0),
        })
    }

    /// Pushes an event, dropping the oldest when full. Never blocks.
    pub(crate) fn push(&self, item: MonitoredItemHandle, names: &Arc<[String]>, values: Vec<Variant>) {
        {
            let mut inner = self.inner.lock();
            if inner.closed {
                return;
            }
            let size = values.iter().map(BinaryEncode::byte_len).sum::<usize>();
            let mut overflow = false;
            while inner.items.len() >= self.capacity
                || inner.bytes.saturating_add(size) > MAX_QUEUED_BYTES && !inner.items.is_empty()
            {
                let lost = inner.pop();
                self.dropped.fetch_add(1, Ordering::Relaxed);
                match inner.items.front_mut() {
                    Some((_, front)) => front.overflow = true,
                    None => overflow = lost.is_some(),
                }
            }
            inner.bytes += size;
            inner.items.push_back((
                size,
                EventNotification {
                    item,
                    event: EventData::new(names.clone(), values),
                    overflow,
                },
            ));
        }
        self.waker.wake();
    }

    pub(crate) fn close(&self) {
        self.inner.lock().closed = true;
        self.waker.wake();
    }

    fn try_pop(&self) -> Option<Poll<Option<EventNotification>>> {
        let mut inner = self.inner.lock();
        match inner.pop() {
            Some(v) => Some(Poll::Ready(Some(v))),
            None if inner.closed => Some(Poll::Ready(None)),
            None => None,
        }
    }
}

/// Field names of a filter.
pub(crate) fn field_names(filter: &EventFilter) -> Arc<[String]> {
    filter
        .select_clauses
        .iter()
        .flatten()
        .map(field_name)
        .collect::<Vec<_>>()
        .into()
}

/// Result of [`Subscription::monitor_events`](crate::Subscription::monitor_events): the items
/// and the stream of their events (`EventItems` is itself a `Stream`).
///
/// Bounded like [`DataChangeStream`](crate::DataChangeStream): a lagging consumer loses the
/// oldest events, the publish loop never waits. The stream keeps working across
/// reconnections; when [`SessionEvent::Reconnected`](crate::SessionEvent::Reconnected) says that
/// the subscriptions were not kept, events were missed: call
/// [`Subscription::condition_refresh`](crate::Subscription::condition_refresh) to get the
/// current state of the conditions.
#[derive(Debug)]
pub struct EventItems {
    /// The items, in request order.
    pub items: Vec<MonitoredItem>,
    /// Validation of each filter by the server (per select clause, per where element).
    pub filter_results: Vec<Option<EventFilterResult>>,
    pub(crate) queue: Arc<EventQueue>,
}

impl EventItems {
    /// Client handles of the items, in request order.
    pub fn handles(&self) -> Vec<MonitoredItemHandle> {
        self.items.iter().map(|i| i.handle).collect()
    }

    /// Next event (`None` once the items are removed, the subscription deleted or the
    /// session closed).
    pub async fn recv(&mut self) -> Option<EventNotification> {
        futures::StreamExt::next(self).await
    }

    /// Number of events dropped so far because the consumer lagged.
    pub fn dropped(&self) -> u64 {
        self.queue.dropped.load(Ordering::Relaxed)
    }
}

impl Stream for EventItems {
    type Item = EventNotification;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<EventNotification>> {
        if let Some(v) = self.queue.try_pop() {
            return v;
        }
        self.queue.waker.register(cx.waker());
        self.queue.try_pop().unwrap_or(Poll::Pending)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn indexes(e: &ContentFilterElement) -> Vec<u32> {
        e.filter_operands
            .iter()
            .flatten()
            .filter_map(|o| o.inner_as::<ElementOperand>().map(|e| e.index))
            .collect()
    }

    #[test]
    fn where_clause_layout() {
        let c = (field("Severity").ge(500u16) & !field("Message").like("test%"))
            | of_type(ObjectTypeId::AlarmConditionType);
        let e = c.build().elements.unwrap();
        let ops: Vec<_> = e.iter().map(|e| e.filter_operator).collect();
        assert_eq!(
            ops,
            [
                FilterOperator::Or,
                FilterOperator::And,
                FilterOperator::OfType,
                FilterOperator::GreaterThanOrEqual,
                FilterOperator::Not,
                FilterOperator::Like
            ]
        );
        assert_eq!(indexes(&e[0]), [1, 2]);
        assert_eq!(indexes(&e[1]), [3, 4]);
        assert_eq!(indexes(&e[4]), [5]);
        for (i, e) in e.iter().enumerate() {
            assert!(indexes(e).iter().all(|x| *x as usize > i));
        }
    }

    #[test]
    fn select_clauses_and_names() {
        let f = EventFilterBuilder::new()
            .select_all(["Message", "2:PumpId", "ActiveState.Id"])
            .select("ConditionId")
            .filter(field("Severity").gt(1u16))
            .filter(field("Severity").lt(9u16))
            .build();
        let names = field_names(&f);
        assert_eq!(&*names, ["Message", "2:PumpId", "ActiveState.Id", "ConditionId"]);
        let clauses = f.select_clauses.unwrap();
        assert_eq!(clauses[3].attribute_id, AttributeId::NodeId.as_u32());
        assert_eq!(clauses[3].type_definition_id, ObjectTypeId::ConditionType);
        assert_eq!(clauses[1].browse_path.as_ref().unwrap()[0].namespace_index, 2);
        let e = f.where_clause.elements.unwrap();
        assert_eq!((e.len(), e[0].filter_operator), (3, FilterOperator::And));
    }

    #[tokio::test]
    async fn stream_is_bounded() {
        let queue = EventQueue::new(2);
        let mut s = EventItems {
            items: Vec::new(),
            filter_results: Vec::new(),
            queue: queue.clone(),
        };
        let names: Arc<[String]> = vec!["Severity".to_owned(), "Message".to_owned()].into();
        for i in 0..4u16 {
            queue.push(MonitoredItemHandle(1), &names, vec![Variant::UInt16(i)]);
        }
        queue.close();
        let first = s.recv().await.unwrap();
        assert_eq!((first.event.severity(), first.overflow), (2, true));
        assert_eq!(first.event.get("Message"), Some(&Variant::Empty));
        assert_eq!(first.event.get("Time"), None);
        assert!(!s.recv().await.unwrap().overflow);
        assert!(s.recv().await.is_none());
        assert_eq!(s.dropped(), 2);
    }
}
