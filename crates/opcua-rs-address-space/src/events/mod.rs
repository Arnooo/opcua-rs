//! Events (port of node-opcua `raiseEvent`, `EventData` and the event propagation of
//! `UAObject`).
//!
//! [`AddressSpace::raise_event`] builds an immutable [`Event`] and pushes it into the bounded
//! queue of every [`EventReceiver`] ([`AddressSpace::subscribe_events`]). The emitter never
//! blocks and no user code runs: a receiver that lags loses its oldest events
//! ([`EventReceiver::dropped`]). Raising only needs the read lock of a shared address space.
//!
//! An event is attributed to its source node and propagates to the notifiers of the source: the
//! nodes reached by following `HasEventSource` / `HasNotifier` (and subtypes) backwards,
//! and always the `Server` object ([`Event::notifiers`]).

mod convert;
pub(crate) use convert::to_f64 as convert_to_f64;
pub(crate) use convert::{Budget as MatchBudget, LikePattern};
pub mod filter;

use std::borrow::Cow;
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use opcua_rs_types::{
    AttributeId, ByteString, DateTime, LocalizedText, NodeClass, NodeId, ObjectId, ObjectTypeId,
    QualifiedName, ReferenceTypeId, StatusCode, UaString, Variant,
};
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::address_space::AddressSpace;
use crate::error::AddressSpaceError;
use crate::ids;
use crate::node::NodeKind;

pub use filter::{CompiledEventFilter, EventFilterLimits, FilterCompilation, FilterTarget};

const BASE_EVENT_TYPE: NodeId = ObjectTypeId::BaseEventType.node_id();
const SERVER: NodeId = ObjectId::Server.node_id();
/// `SubscribeToEvents` bit of the EventNotifier attribute.
pub(crate) const SUBSCRIBE_TO_EVENTS: u8 = 1;
/// Largest number of notifiers an event propagates to.
const MAX_NOTIFIERS: usize = 10_000;
/// Depth of the fields declared by event types (`ShelvingState.CurrentState.Id` = 3).
const MAX_FIELD_DEPTH: usize = 5;
/// Largest number of (type, field) pairs indexed.
const MAX_INDEXED_FIELDS: usize = 200_000;

/// Field values of an event to raise (node-opcua `raiseEvent(eventType, { message: ..., ... })`).
///
/// ```
/// use opcua_rs_address_space::EventFields;
/// let fields = EventFields::new()
///     .message("Pump stopped")
///     .severity(700)
///     .set("2:PumpId", 12u32);
/// ```
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EventFields {
    values: HashMap<Vec<QualifiedName>, Variant>,
}

impl EventFields {
    /// No field: the defaults apply.
    pub fn new() -> Self {
        Self::default()
    }

    /// `Message` (default: the display name of the event type).
    pub fn message(self, message: impl Into<LocalizedText>) -> Self {
        self.set("Message", message.into())
    }

    /// `Severity`, clamped to 1..=1000 (default 1).
    pub fn severity(self, severity: u16) -> Self {
        self.set("Severity", severity.clamp(1, 1000))
    }

    /// `Time` (default: now).
    pub fn time(self, time: DateTime) -> Self {
        self.set("Time", time)
    }

    /// `SourceName` (default: the browse name of the source).
    pub fn source_name(self, name: &str) -> Self {
        self.set("SourceName", name)
    }

    /// Any field, by browse path: names separated by `.`, with a namespace prefix when not
    /// 0 (`"2:PumpId"`, `"EnabledState.Id"`). Use [`set_path`](Self::set_path) for names
    /// containing a dot.
    pub fn set(self, path: &str, value: impl Into<Variant>) -> Self {
        self.set_path(parse_field_path(path), value)
    }

    /// Any field, by browse path.
    pub fn set_path(mut self, path: Vec<QualifiedName>, value: impl Into<Variant>) -> Self {
        self.values.insert(path, value.into());
        self
    }

    /// The value of a field set so far.
    pub fn get(&self, path: &str) -> Option<&Variant> {
        self.values.get(parse_field_path(path).as_slice())
    }

    fn default_to(&mut self, name: &str, value: impl FnOnce() -> Variant) {
        self.values
            .entry(vec![QualifiedName::new(0, name)])
            .or_insert_with(value);
    }

    fn force(&mut self, name: &str, value: impl Into<Variant>) {
        self.values
            .insert(vec![QualifiedName::new(0, name)], value.into());
    }
}

/// `"EnabledState.Id"`, `"2:PumpId"` → browse path.
pub fn parse_field_path(path: &str) -> Vec<QualifiedName> {
    path.split('.').map(QualifiedName::from).collect()
}

/// An event instance: immutable, shared by all the receivers.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    sequence: u64,
    event_id: ByteString,
    /// The event type, then its supertypes.
    types: Vec<NodeId>,
    source_node: NodeId,
    condition_id: Option<NodeId>,
    notifiers: Vec<NodeId>,
    fields: HashMap<Vec<QualifiedName>, Variant>,
    mandatory: bool,
}

impl Event {
    /// `EventId`.
    pub fn event_id(&self) -> &ByteString {
        &self.event_id
    }

    /// `EventType`.
    pub fn event_type(&self) -> &NodeId {
        static NULL: NodeId = NodeId::NULL;
        self.types.first().unwrap_or(&NULL)
    }

    /// `SourceNode`.
    pub fn source_node(&self) -> &NodeId {
        &self.source_node
    }

    /// The condition instance, for the events of conditions and alarms.
    pub fn condition_id(&self) -> Option<&NodeId> {
        self.condition_id.as_ref()
    }

    /// The nodes an event monitored item can monitor to receive this event: the source, its
    /// notifiers and the Server object.
    pub fn notifiers(&self) -> &[NodeId] {
        &self.notifiers
    }

    /// `true` when a subscription to `node` receives this event.
    pub fn is_notified_by(&self, node: &NodeId) -> bool {
        *node == SERVER || self.notifiers.contains(node)
    }

    /// Position in the event history of the address space (increasing; the same event keeps
    /// its number when it is repeated by ConditionRefresh).
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Events that are reported whatever the where clause says (RefreshStart, RefreshEnd,
    /// EventQueueOverflow).
    pub fn bypasses_where_clause(&self) -> bool {
        self.mandatory
    }

    /// A field, by browse path (`"Message"`, `"ActiveState.Id"`).
    pub fn get(&self, path: &str) -> Option<&Variant> {
        self.fields.get(parse_field_path(path).as_slice())
    }

    /// All the fields.
    pub fn fields(&self) -> impl Iterator<Item = (&[QualifiedName], &Variant)> {
        self.fields.iter().map(|(k, v)| (k.as_slice(), v))
    }

    /// `Severity`.
    pub fn severity(&self) -> u16 {
        match self.get("Severity") {
            Some(Variant::UInt16(s)) => *s,
            _ => 1,
        }
    }

    /// `Message`.
    pub fn message(&self) -> LocalizedText {
        match self.get("Message") {
            Some(Variant::LocalizedText(t)) => (**t).clone(),
            _ => LocalizedText::null(),
        }
    }
}

impl FilterTarget for Event {
    fn is_of_type(&self, type_definition: &NodeId) -> bool {
        self.types.contains(type_definition)
    }

    fn field(&self, browse_path: &[QualifiedName], attribute: AttributeId) -> Option<Cow<'_, Variant>> {
        match attribute {
            AttributeId::Value => self.fields.get(browse_path).map(Cow::Borrowed),
            AttributeId::NodeId if browse_path.is_empty() => {
                self.condition_id.clone().map(|c| Cow::Owned(Variant::from(c)))
            }
            _ => None,
        }
    }
}

// ------------------------------------------------------------------ receivers

/// What an [`EventReceiver`] delivers.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum EventDelivery {
    /// A new event.
    Event(Arc<Event>),
    /// Answer to [`AddressSpace::condition_refresh`]: RefreshStart, the retained conditions,
    /// RefreshEnd.
    Refresh {
        /// Tag given to `condition_refresh` (monitored item of ConditionRefresh2).
        tag: Option<u32>,
        /// The events, in order.
        events: Vec<Arc<Event>>,
    },
}

#[derive(Debug)]
struct ReceiverQueue {
    items: Mutex<VecDeque<EventDelivery>>,
    capacity: usize,
    dropped: AtomicU64,
    notify: Notify,
}

impl ReceiverQueue {
    fn push(&self, d: EventDelivery) {
        {
            let mut q = self.items.lock();
            if q.len() >= self.capacity {
                // the oldest event, not a pending refresh
                let oldest = q.iter().position(|d| matches!(d, EventDelivery::Event(_)));
                q.remove(oldest.unwrap_or(0));
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            q.push_back(d);
        }
        self.notify.notify_one();
    }

    fn refreshing(&self) -> bool {
        self.items
            .lock()
            .iter()
            .any(|d| matches!(d, EventDelivery::Refresh { .. }))
    }
}

/// Bounded queue of the events raised in an address space, see
/// [`AddressSpace::subscribe_events`]. Dropping it unsubscribes.
#[derive(Debug)]
pub struct EventReceiver {
    queue: Arc<ReceiverQueue>,
}

impl EventReceiver {
    /// The next delivery, if any.
    pub fn try_recv(&self) -> Option<EventDelivery> {
        self.queue.items.lock().pop_front()
    }

    /// Up to `max` deliveries.
    pub fn drain(&self, max: usize) -> Vec<EventDelivery> {
        let mut q = self.queue.items.lock();
        let n = q.len().min(max);
        q.drain(..n).collect()
    }

    /// Waits for the next delivery. Cancel safe.
    pub async fn recv(&self) -> EventDelivery {
        loop {
            if let Some(d) = self.try_recv() {
                return d;
            }
            self.queue.notify.notified().await;
        }
    }

    /// Completes when the queue is not empty. Cancel safe.
    pub async fn ready(&self) {
        while self.is_empty() {
            self.queue.notify.notified().await;
        }
    }

    /// `true` when nothing is queued.
    pub fn is_empty(&self) -> bool {
        self.queue.items.lock().is_empty()
    }

    /// Number of events lost so far because the queue was full.
    pub fn dropped(&self) -> u64 {
        self.queue.dropped.load(Ordering::Relaxed)
    }
}

// ------------------------------------------------------------------ hub

#[derive(Debug, Default)]
struct HubState {
    receivers: Vec<Weak<ReceiverQueue>>,
    sequence: u64,
}

/// Fields declared by the event types.
#[derive(Debug, Default)]
struct FieldIndex {
    fields: HashMap<Vec<QualifiedName>, Vec<(NodeId, NodeClass)>>,
}

/// Event machinery of an address space.
#[derive(Debug)]
pub(crate) struct EventHub {
    state: Mutex<HubState>,
    /// Random prefix and counter of the generated EventIds.
    id_prefix: u64,
    id_counter: AtomicU64,
    /// Incremented when nodes or references change: invalidates the field index.
    structure: u64,
    index: Mutex<Option<(u64, Arc<FieldIndex>)>>,
}

impl Default for EventHub {
    fn default() -> Self {
        // RandomState is randomly seeded: unique ids across restarts, not secrets
        let mut h = RandomState::new().build_hasher();
        h.write_i64(DateTime::now().ticks());
        Self {
            state: Mutex::new(HubState::default()),
            id_prefix: h.finish(),
            id_counter: AtomicU64::new(1),
            structure: 0,
            index: Mutex::new(None),
        }
    }
}

impl EventHub {
    pub(crate) fn structure_changed(&mut self) {
        self.structure = self.structure.wrapping_add(1);
    }

    pub(crate) fn new_event_id(&self) -> ByteString {
        let n = self.id_counter.fetch_add(1, Ordering::Relaxed);
        let mut id = self.id_prefix.to_be_bytes().to_vec();
        id.extend_from_slice(&n.to_be_bytes());
        ByteString::from(id)
    }

    fn emit(&self, mut event: Event) -> Arc<Event> {
        let mut st = self.state.lock();
        st.sequence += 1;
        event.sequence = st.sequence;
        let event = Arc::new(event);
        st.receivers.retain(|r| match r.upgrade() {
            Some(q) => {
                q.push(EventDelivery::Event(event.clone()));
                true
            }
            None => false,
        });
        event
    }
}

// ------------------------------------------------------------------ address space

impl AddressSpace {
    /// Subscribes to every event raised from now on, through a queue of `capacity` entries.
    pub fn subscribe_events(&self, capacity: usize) -> EventReceiver {
        let queue = Arc::new(ReceiverQueue {
            items: Mutex::new(VecDeque::new()),
            capacity: capacity.max(1),
            dropped: AtomicU64::new(0),
            notify: Notify::new(),
        });
        let mut st = self.events.state.lock();
        st.receivers.retain(|r| r.strong_count() > 0);
        st.receivers.push(Arc::downgrade(&queue));
        EventReceiver { queue }
    }

    /// [`Event::sequence`] of the last event raised (0: none).
    pub fn last_event_sequence(&self) -> u64 {
        self.events.state.lock().sequence
    }

    /// Raises an event (node-opcua `object.raiseEvent(eventType, data)`).
    ///
    /// `event_type` is BaseEventType or any subtype, including custom ones
    /// ([`add_event_type`](Self::add_event_type)); `source` an existing node. `EventId`,
    /// `Time`, `ReceiveTime`, `Severity`, `SourceName` and `Message` get default values when
    /// absent from `fields`; `EventType` and `SourceNode` are always set from the arguments.
    ///
    /// Only needs `&self`: with a shared address space, take the **read** lock.
    pub fn raise_event(
        &self,
        source: &NodeId,
        event_type: &NodeId,
        fields: EventFields,
    ) -> Result<Arc<Event>, AddressSpaceError> {
        let event = self.build_event(source, event_type, fields, None)?;
        Ok(self.events.emit(event))
    }

    pub(crate) fn raise_condition(
        &self,
        source: &NodeId,
        event_type: &NodeId,
        condition: &NodeId,
        fields: EventFields,
    ) -> Result<Arc<Event>, AddressSpaceError> {
        let event = self.build_event(source, event_type, fields, Some(condition.clone()))?;
        Ok(self.events.emit(event))
    }

    /// An event that is not sent to the receivers: the overflow event a server puts in the
    /// queue of a monitored item. Its source is the Server object; it is not submitted to
    /// the where clause.
    pub fn build_system_event(
        &self,
        event_type: &NodeId,
        fields: EventFields,
    ) -> Result<Arc<Event>, AddressSpaceError> {
        let mut event = self.build_event(&SERVER, event_type, fields, None)?;
        event.mandatory = true;
        Ok(Arc::new(event))
    }

    fn build_event(
        &self,
        source: &NodeId,
        event_type: &NodeId,
        mut fields: EventFields,
        condition_id: Option<NodeId>,
    ) -> Result<Event, AddressSpaceError> {
        let source_node = self
            .nodes
            .get(source)
            .ok_or_else(|| AddressSpaceError::NodeNotFound(source.clone()))?;
        let ty = self
            .nodes
            .get(event_type)
            .ok_or_else(|| AddressSpaceError::NodeNotFound(event_type.clone()))?;
        if !self.is_event_type(event_type) {
            return Err(AddressSpaceError::InvalidArgument(format!(
                "{event_type} is not an event type"
            )));
        }
        let now = DateTime::now();
        let event_id = match fields.get("EventId") {
            Some(Variant::ByteString(b)) if !b.is_empty() => b.clone(),
            _ => self.events.new_event_id(),
        };
        fields.force("EventId", event_id.clone());
        fields.force("EventType", event_type.clone());
        fields.force("SourceNode", source.clone());
        fields.default_to("SourceName", || {
            Variant::from(source_node.browse_name.name.clone())
        });
        fields.default_to("Time", || Variant::from(now));
        fields.default_to("ReceiveTime", || Variant::from(now));
        fields.default_to("Severity", || Variant::from(1u16));
        fields.default_to("Message", || Variant::from(ty.display_name.clone()));
        let mut types = vec![event_type.clone()];
        while let Some(t) = types.last().and_then(|t| self.supertype(t)) {
            if types.contains(t) {
                break;
            }
            types.push(t.clone());
        }
        Ok(Event {
            sequence: 0,
            event_id,
            types,
            source_node: source.clone(),
            condition_id,
            notifiers: self.notifiers_of(source),
            fields: fields.values,
            mandatory: false,
        })
    }

    /// The nodes an event of `source` is notified by: `source`, every node reached through
    /// inverse `HasEventSource` / `HasNotifier` references (and subtypes), and the Server
    /// object.
    pub fn notifiers_of(&self, source: &NodeId) -> Vec<NodeId> {
        let has_event_source = ReferenceTypeId::HasEventSource.node_id();
        let mut seen: HashSet<&NodeId> = HashSet::new();
        let mut out: Vec<NodeId> = Vec::new();
        let mut stack = vec![source];
        while let Some(id) = stack.pop() {
            if !seen.insert(id) || out.len() >= MAX_NOTIFIERS {
                continue;
            }
            out.push(id.clone());
            let Some(node) = self.nodes.get(id) else { continue };
            stack.extend(
                node.references
                    .iter()
                    .filter(|r| !r.is_forward && self.is_subtype_of(&r.reference_type, &has_event_source))
                    .map(|r| &r.target),
            );
        }
        if !out.contains(&SERVER) {
            out.push(SERVER);
        }
        out
    }

    /// `true` for `BaseEventType` and its subtypes.
    pub fn is_event_type(&self, id: &NodeId) -> bool {
        self.nodes
            .get(id)
            .is_some_and(|n| n.node_class() == NodeClass::ObjectType)
            && self.is_subtype_of(id, &BASE_EVENT_TYPE)
    }

    /// `true` when the EventNotifier attribute of an Object or a View lets clients subscribe
    /// to its events. `None` for nodes without EventNotifier.
    pub fn accepts_event_subscriptions(&self, id: &NodeId) -> Option<bool> {
        let notifier = match &self.nodes.get(id)?.kind {
            NodeKind::Object(o) => o.event_notifier,
            NodeKind::View(v) => v.event_notifier,
            _ => return None,
        };
        Some(notifier & SUBSCRIBE_TO_EVENTS != 0)
    }

    /// Declares `source` as an event source of `notifier` (node-opcua `eventSourceOf`): adds
    /// a `HasEventSource` reference and sets the `SubscribeToEvents` bit of the notifier.
    pub fn add_event_source(&mut self, notifier: &NodeId, source: &NodeId) -> Result<(), AddressSpaceError> {
        self.link_notifier(notifier, source, ReferenceTypeId::HasEventSource.node_id())
    }

    /// Declares the object `notifier` as notified by `parent` (node-opcua `notifierOf`): adds
    /// a `HasNotifier` reference and sets the `SubscribeToEvents` bit of both.
    pub fn add_notifier(&mut self, parent: &NodeId, notifier: &NodeId) -> Result<(), AddressSpaceError> {
        self.set_event_notifier(notifier)?;
        self.link_notifier(parent, notifier, ReferenceTypeId::HasNotifier.node_id())
    }

    fn link_notifier(
        &mut self,
        notifier: &NodeId,
        source: &NodeId,
        reference: NodeId,
    ) -> Result<(), AddressSpaceError> {
        if !self.contains(source) {
            return Err(AddressSpaceError::NodeNotFound(source.clone()));
        }
        self.set_event_notifier(notifier)?;
        self.add_reference(notifier, &reference, source, true)
    }

    fn set_event_notifier(&mut self, id: &NodeId) -> Result<(), AddressSpaceError> {
        self.add_event_notifier_bits(id, SUBSCRIBE_TO_EVENTS)
    }

    /// Sets bits of the EventNotifier attribute of an object or a view, in addition to the
    /// present ones: SubscribeToEvents (1), HistoryRead (4), HistoryWrite (8).
    pub fn add_event_notifier_bits(&mut self, id: &NodeId, bits: u8) -> Result<(), AddressSpaceError> {
        match self.nodes.get_mut(id).map(|n| &mut n.kind) {
            Some(NodeKind::Object(o)) => o.event_notifier |= bits,
            Some(NodeKind::View(v)) => v.event_notifier |= bits,
            Some(_) => return Err(AddressSpaceError::InvalidNodeClass(id.clone())),
            None => return Err(AddressSpaceError::NodeNotFound(id.clone())),
        }
        Ok(())
    }

    /// Creates a custom event type (node-opcua `namespace.addEventType`) in namespace
    /// `namespace`, subtype of `supertype`, with properties of the given names and data types
    /// (mandatory, in the same namespace).
    pub fn add_event_type(
        &mut self,
        namespace: u16,
        browse_name: &str,
        supertype: &NodeId,
        properties: &[(&str, NodeId)],
    ) -> Result<NodeId, AddressSpaceError> {
        if !self.is_event_type(supertype) {
            return Err(AddressSpaceError::InvalidArgument(format!(
                "{supertype} is not an event type"
            )));
        }
        let mut ns = self.namespace(namespace);
        let id = ns.add_object_type(browse_name, Some(supertype), false)?;
        for (name, data_type) in properties {
            let property = ns.add_property(&id, name, data_type.clone(), Variant::Empty)?;
            ns.address_space()
                .set_modelling_rule(&property, Some(crate::ModellingRule::Mandatory))?;
        }
        Ok(id)
    }

    // -------------------------------------------------------------- field index

    /// Node classes of the declarations of an event field: in `type_definition`, its
    /// supertypes and its subtypes, or in any event type when `any_type`.
    pub(crate) fn event_field_classes(
        &self,
        type_definition: &NodeId,
        any_type: bool,
        path: &[QualifiedName],
    ) -> Vec<NodeClass> {
        let index = self.field_index();
        let mut out = Vec::new();
        for (t, class) in index.fields.get(path).into_iter().flatten() {
            if !out.contains(class)
                && (any_type
                    || self.is_subtype_of(type_definition, t)
                    || self.is_subtype_of(t, type_definition))
            {
                out.push(*class);
            }
        }
        out
    }

    fn field_index(&self) -> Arc<FieldIndex> {
        let mut cache = self.events.index.lock();
        if let Some((version, index)) = &*cache
            && *version == self.events.structure
        {
            return index.clone();
        }
        let mut index = FieldIndex::default();
        let mut count = 0usize;
        // BaseEventType is in the map too: it is a subtype of BaseObjectType
        let types: Vec<&NodeId> = self
            .supertypes
            .keys()
            .filter(|t| self.is_subtype_of(t, &BASE_EVENT_TYPE))
            .collect();
        for t in types {
            self.index_fields(t, t, &mut Vec::new(), &mut index, &mut count);
        }
        let index = Arc::new(index);
        *cache = Some((self.events.structure, index.clone()));
        index
    }

    /// Indexes the variables and objects below `node`, a declaration of the event type `t`.
    fn index_fields(
        &self,
        t: &NodeId,
        node: &NodeId,
        path: &mut Vec<QualifiedName>,
        index: &mut FieldIndex,
        count: &mut usize,
    ) {
        if path.len() >= MAX_FIELD_DEPTH {
            return;
        }
        let Some(n) = self.nodes.get(node) else { return };
        for r in &n.references {
            if !r.is_forward || !self.is_subtype_of(&r.reference_type, &ids::AGGREGATES) {
                continue;
            }
            let Some(child) = self.nodes.get(&r.target) else {
                continue;
            };
            let class = child.node_class();
            if !matches!(class, NodeClass::Variable | NodeClass::Object) || *count >= MAX_INDEXED_FIELDS {
                continue;
            }
            *count += 1;
            path.push(child.browse_name.clone());
            let types = index.fields.entry(path.clone()).or_default();
            if !types.iter().any(|(x, c)| x == t && *c == class) {
                types.push((t.clone(), class));
            }
            self.index_fields(t, &r.target, path, index, count);
            // members declared by the type of the child and not repeated on the declaration
            let mut child_type = child.type_definition();
            for _ in 0..64 {
                let Some(ct) = child_type else { break };
                self.index_fields(t, ct, path, index, count);
                child_type = self.supertype(ct);
            }
            path.pop();
        }
    }

    // -------------------------------------------------------------- refresh

    /// ConditionRefresh (Part 9 §5.5.7): sends to this receiver only a RefreshStartEvent,
    /// the last event of every retained condition, and a RefreshEndEvent, as one
    /// [`EventDelivery::Refresh`] ordered with the other events.
    ///
    /// Returns the number of conditions; `BadRefreshInProgress` when the receiver has not
    /// consumed the previous refresh yet.
    pub fn condition_refresh(&self, receiver: &EventReceiver, tag: Option<u32>) -> Result<usize, StatusCode> {
        if receiver.queue.refreshing() {
            return Err(StatusCode::BAD_REFRESH_IN_PROGRESS);
        }
        let mark = |t: ObjectTypeId| {
            self.build_system_event(&t.node_id(), EventFields::new())
                .map_err(|e| e.status_code())
        };
        let mut events = vec![mark(ObjectTypeId::RefreshStartEventType)?];
        let retained = self.retained_condition_events();
        let count = retained.len();
        events.extend(retained);
        events.push(mark(ObjectTypeId::RefreshEndEventType)?);
        receiver.queue.push(EventDelivery::Refresh { tag, events });
        Ok(count)
    }
}

/// `UaString` of a user name for `ClientUserId` fields.
pub(crate) fn user_id(name: Option<&str>) -> UaString {
    name.map_or_else(UaString::null, UaString::from)
}
