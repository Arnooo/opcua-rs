//! Conditions and alarms (OPC 10000-9; port of node-opcua `UAConditionImpl`,
//! `UAAcknowledgeableConditionImpl`, `UAAlarmConditionImpl` and the limit / off-normal alarms).
//!
//! A condition is an instance of a ConditionType in the address space plus an entry of the
//! registry of this module. Its state lives in the variables of the instance (clients can
//! browse and read it); every transition updates them and raises an event carrying a
//! snapshot of all the variables.
//!
//! Alarms are driven by an **input variable**: each value given to the address space by Write
//! or [`AddressSpace::set_value`] for the input, a limit or the setpoint evaluates the alarms
//! using it, synchronously and without any user code. Bound variables (getter) change without
//! the address space knowing it: [`AddressSpace::poll_alarms`] samples them outside of the
//! lock (the server calls it periodically); it also ends the timed shelvings.
//!
//! Only the current state (trunk) is maintained: no branches for previous states, `BranchId`
//! is always null.

mod logic;
mod methods;
mod options;

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use opcua_rs_types::{
    ByteString, DataValue, DateTime, LocalizedText, NodeClass, NodeId, ObjectId, QualifiedName,
    ReferenceTypeId, StatusCode, Variant,
};

use crate::address_space::{AddressSpace, NodeMap};
use crate::error::AddressSpaceError;
use crate::events::{Event, EventFields, user_id};
use crate::ids;
use crate::instantiate::InstantiateOptions;
use crate::node::VariableValue;

use logic::{Level, Logic};
pub use options::{
    ConditionOptions, DialogOptions, DiscreteAlarmOptions, LimitAlarmKind, LimitAlarmOptions,
    LimitSeverities, OffNormalAlarmOptions,
};

/// EventIds of the current acknowledgeable state kept to validate Acknowledge / Confirm /
/// AddComment.
const MAX_EVENT_IDS: usize = 64;
/// Nested alarm evaluations (an alarm whose input is the state of another one).
const MAX_CASCADE: u8 = 8;
/// Depth of the variables of a condition instance.
const MAX_FIELD_DEPTH: usize = 6;
const TICKS_PER_MS: f64 = 10_000.0;

/// Shelving state of an alarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Shelving {
    /// Not shelved.
    #[default]
    Unshelved,
    /// Shelved for a given time.
    TimedShelved,
    /// Shelved until the alarm becomes inactive.
    OneShotShelved,
}

/// Snapshot of the state of a condition, see [`AddressSpace::condition_state`].
#[derive(Debug, Clone, PartialEq)]
pub struct ConditionState {
    /// `EnabledState.Id`.
    pub enabled: bool,
    /// `Retain`: the condition is of interest and is reported by ConditionRefresh.
    pub retain: bool,
    /// `ActiveState.Id` (alarms).
    pub active: Option<bool>,
    /// `AckedState.Id` (acknowledgeable conditions).
    pub acked: Option<bool>,
    /// `ConfirmedState.Id`, when Confirm is supported.
    pub confirmed: Option<bool>,
    /// Shelving state.
    pub shelving: Shelving,
    /// `SuppressedState.Id`, when supported.
    pub suppressed: Option<bool>,
    /// `DialogState.Id` (dialogs).
    pub dialog_active: Option<bool>,
    /// Active limits of a limit alarm (`["High", "HighHigh"]`; a single one when exclusive).
    pub limits: Vec<&'static str>,
    /// `Severity`.
    pub severity: u16,
    /// `Message`.
    pub message: LocalizedText,
    /// `Quality`.
    pub quality: StatusCode,
    /// EventId of the last event of the condition (null when it never raised one).
    pub event_id: ByteString,
}

/// Registry entry of a condition instance.
#[derive(Debug)]
pub(crate) struct Condition {
    source: NodeId,
    event_type: NodeId,
    /// Variables of the instance, by browse path.
    fields: Vec<(Vec<QualifiedName>, NodeId)>,
    /// Namespace 0 variables by dotted path (`"AckedState.Id"`).
    names: HashMap<String, NodeId>,
    logic: Logic,
    /// Severity of the active state.
    severity: u16,
    inactive_severity: u16,
    event_ids: VecDeque<ByteString>,
    last_event: Option<Arc<Event>>,
    shelving: Shelving,
    /// End of the shelving in DateTime ticks; 0: not shelved, `i64::MAX`: no end.
    unshelve_at: Arc<AtomicI64>,
}

/// Conditions of an address space.
#[derive(Debug, Default)]
pub(crate) struct AlarmRegistry {
    conditions: NodeMap<Condition>,
    /// Variable → conditions to evaluate when it changes.
    inputs: NodeMap<Vec<NodeId>>,
    /// Last value of the bound inputs.
    bound_values: NodeMap<DataValue>,
    cascade: u8,
}

impl AlarmRegistry {
    pub(crate) fn forget(&mut self, id: &NodeId) {
        if self.conditions.remove(id).is_some() {
            self.inputs.retain(|_, conditions| {
                conditions.retain(|c| c != id);
                !conditions.is_empty()
            });
        }
    }

    pub(crate) fn is_input(&self, id: &NodeId) -> bool {
        !self.inputs.is_empty() && self.inputs.contains_key(id)
    }
}

/// Text of a two-state variable (texts of the standard nodeset).
fn state_text(name: &str, value: bool) -> &'static str {
    match (name, value) {
        ("EnabledState", true) => "Enabled",
        ("EnabledState", false) => "Disabled",
        ("AckedState", true) => "Acknowledged",
        ("AckedState", false) => "Unacknowledged",
        ("ConfirmedState", true) => "Confirmed",
        ("ConfirmedState", false) => "Unconfirmed",
        ("SuppressedState", true) => "Suppressed",
        ("SuppressedState", false) => "Unsuppressed",
        ("OutOfServiceState", true) => "Out of Service",
        ("OutOfServiceState", false) => "In Service",
        ("HighHighState", true) => "HighHigh active",
        ("HighHighState", false) => "HighHigh inactive",
        ("HighState", true) => "High active",
        ("HighState", false) => "High inactive",
        ("LowState", true) => "Low active",
        ("LowState", false) => "Low inactive",
        ("LowLowState", true) => "LowLow active",
        ("LowLowState", false) => "LowLow inactive",
        (_, true) => "Active",
        (_, false) => "Inactive",
    }
}

fn en(text: &str) -> LocalizedText {
    LocalizedText::new("en", text)
}

impl AddressSpace {
    // ------------------------------------------------------------ registration

    /// Instantiates and registers a condition: common part of the `instantiate_*` functions.
    fn create_condition(
        &mut self,
        default_type: NodeId,
        o: ConditionOptions,
        extra_optionals: &[&str],
        logic: Logic,
    ) -> Result<NodeId, AddressSpaceError> {
        let event_type = o.type_definition.clone().unwrap_or(default_type.clone());
        if !self.is_subtype_of(&event_type, &default_type) {
            return Err(AddressSpaceError::InvalidArgument(format!(
                "{event_type} is not a subtype of {default_type}"
            )));
        }
        let source_node = self
            .find_node(&o.condition_source)
            .ok_or_else(|| AddressSpaceError::NodeNotFound(o.condition_source.clone()))?;
        let source_name = source_node.browse_name.name.clone();
        let source_is_object = source_node.node_class() == NodeClass::Object;
        let mut optionals = o.optionals.clone();
        optionals.extend(extra_optionals.iter().map(|s| (*s).to_owned()));
        if o.confirmable {
            optionals.extend(["ConfirmedState", "Confirm"].map(str::to_owned));
        }
        if o.shelvable {
            optionals.push("ShelvingState".into());
            if o.max_time_shelved.is_some() {
                optionals.push("MaxTimeShelved".into());
            }
        }
        if o.suppressible {
            optionals.extend(["SuppressedState", "Suppress", "Unsuppress"].map(str::to_owned));
        }
        // a condition without parent is a component of its source
        let component_of = o
            .component_of
            .clone()
            .or_else(|| (o.organized_by.is_none() && source_is_object).then(|| o.condition_source.clone()));
        let condition_name = o
            .condition_name
            .clone()
            .unwrap_or_else(|| o.browse_name.name.as_str().to_owned());
        let id = self.instantiate_object(
            &event_type,
            InstantiateOptions {
                browse_name: o.browse_name,
                display_name: o.display_name,
                node_id: o.node_id,
                namespace: o.namespace,
                node_id_strategy: o.node_id_strategy,
                component_of,
                organized_by: o.organized_by,
                optionals,
                ..Default::default()
            },
        )?;
        self.add_reference(
            &o.condition_source,
            &ReferenceTypeId::HasCondition.node_id(),
            &id,
            true,
        )?;
        let mut fields = Vec::new();
        self.collect_variables(&id, &mut Vec::new(), &mut fields);
        let names: HashMap<String, NodeId> = fields
            .iter()
            .filter(|(p, _)| p.iter().all(|n| n.namespace_index == 0))
            .map(|(p, id)| {
                let name: Vec<&str> = p.iter().map(|n| n.name.as_str()).collect();
                (name.join("."), id.clone())
            })
            .collect();
        let unshelve_at = Arc::new(AtomicI64::new(0));
        if let Some(node) = names.get("ShelvingState.UnshelveTime") {
            let at = unshelve_at.clone();
            self.bind_variable(
                node,
                Arc::new(move || DataValue::new_now(remaining_ms(at.load(Ordering::Relaxed)))),
                None,
            )?;
        }
        let severity = o.severity.clamp(1, 1000);
        self.alarms.conditions.insert(
            id.clone(),
            Condition {
                source: o.condition_source.clone(),
                event_type: event_type.clone(),
                fields,
                names,
                logic,
                severity,
                inactive_severity: o.inactive_severity.clamp(1, 1000),
                event_ids: VecDeque::new(),
                last_event: None,
                shelving: Shelving::Unshelved,
                unshelve_at,
            },
        );
        let class = o
            .condition_class
            .unwrap_or(opcua_rs_types::ObjectTypeId::BaseConditionClassType.node_id());
        let class_name = self
            .find_node(&class)
            .map(|n| n.display_name.clone())
            .unwrap_or_default();
        self.put(&id, "EventType", event_type);
        self.put(&id, "SourceNode", o.condition_source);
        self.put(&id, "SourceName", source_name);
        self.put(&id, "ConditionClassId", class);
        self.put(&id, "ConditionClassName", class_name);
        self.put(&id, "ConditionName", condition_name.as_str());
        self.put(&id, "Message", en(""));
        self.put(&id, "BranchId", NodeId::NULL);
        self.put(&id, "Retain", false);
        self.put(&id, "SupportsFilteredRetain", false);
        self.put(&id, "Severity", o.inactive_severity.clamp(1, 1000));
        self.put(&id, "LastSeverity", o.inactive_severity.clamp(1, 1000));
        self.put(&id, "Quality", StatusCode::GOOD);
        self.put(&id, "Comment", LocalizedText::null());
        self.put(&id, "ClientUserId", user_id(None));
        self.put(&id, "SuppressedOrShelved", false);
        for (name, value) in [
            ("EnabledState", true),
            ("AckedState", true),
            ("ConfirmedState", true),
            ("ActiveState", false),
            ("DialogState", false),
            ("SuppressedState", false),
            ("OutOfServiceState", false),
            ("HighHighState", false),
            ("HighState", false),
            ("LowState", false),
            ("LowLowState", false),
        ] {
            self.put_state(&id, name, value);
        }
        self.put_shelving(&id, Shelving::Unshelved, 0);
        if let Some(max) = o.max_time_shelved {
            self.put(&id, "MaxTimeShelved", max.as_secs_f64() * 1000.0);
        }
        Ok(id)
    }

    fn collect_variables(
        &self,
        node: &NodeId,
        path: &mut Vec<QualifiedName>,
        out: &mut Vec<(Vec<QualifiedName>, NodeId)>,
    ) {
        if path.len() >= MAX_FIELD_DEPTH {
            return;
        }
        let Some(n) = self.find_node(node) else { return };
        for r in &n.references {
            if !r.is_forward || !self.is_subtype_of(&r.reference_type, &ids::AGGREGATES) {
                continue;
            }
            let Some(child) = self.find_node(&r.target) else {
                continue;
            };
            path.push(child.browse_name.clone());
            match child.node_class() {
                NodeClass::Variable => {
                    out.push((path.clone(), r.target.clone()));
                    self.collect_variables(&r.target, path, out);
                }
                NodeClass::Object => self.collect_variables(&r.target, path, out),
                _ => {}
            }
            path.pop();
        }
    }

    // ------------------------------------------------------------ field access

    fn field_node(&self, id: &NodeId, name: &str) -> Option<&NodeId> {
        self.alarms.conditions.get(id)?.names.get(name)
    }

    fn get_field(&self, id: &NodeId, name: &str) -> Option<Variant> {
        self.current_value(self.field_node(id, name)?)?.value
    }

    fn get_bool(&self, id: &NodeId, name: &str) -> Option<bool> {
        match self.get_field(id, name)? {
            Variant::Boolean(b) => Some(b),
            _ => None,
        }
    }

    /// Sets a variable of the condition, if the instance has it.
    fn put(&mut self, id: &NodeId, name: &str, value: impl Into<Variant>) {
        if let Some(node) = self.field_node(id, name).cloned() {
            let _ = self.set_value(&node, DataValue::new(value));
        }
    }

    fn put_state(&mut self, id: &NodeId, name: &str, value: bool) {
        let id_field = format!("{name}.Id");
        if self.field_node(id, &id_field).is_none() {
            return;
        }
        let changed = self.get_bool(id, &id_field) != Some(value);
        self.put(id, name, en(state_text(name, value)));
        self.put(id, &id_field, value);
        if changed {
            self.put(id, &format!("{name}.TransitionTime"), DateTime::now());
        }
    }

    fn put_shelving(&mut self, id: &NodeId, state: Shelving, until: i64) {
        if let Some(c) = self.alarms.conditions.get_mut(id) {
            c.shelving = state;
            c.unshelve_at.store(until, Ordering::Relaxed);
        }
        let (text, node) = match state {
            Shelving::Unshelved => ("Unshelved", ObjectId::ShelvedStateMachineType_Unshelved),
            Shelving::TimedShelved => ("Timed Shelved", ObjectId::ShelvedStateMachineType_TimedShelved),
            Shelving::OneShotShelved => (
                "One Shot Shelved",
                ObjectId::ShelvedStateMachineType_OneShotShelved,
            ),
        };
        self.put(id, "ShelvingState.CurrentState", en(text));
        self.put(id, "ShelvingState.CurrentState.Id", node.node_id());
    }

    // ------------------------------------------------------------ queries

    /// NodeIds of the conditions registered in the address space.
    pub fn conditions(&self) -> impl Iterator<Item = &NodeId> {
        self.alarms.conditions.keys()
    }

    /// The state of a condition, `None` when `id` is not a registered condition.
    pub fn condition_state(&self, id: &NodeId) -> Option<ConditionState> {
        let c = self.alarms.conditions.get(id)?;
        let limits = match &c.logic {
            Logic::Limit(l) => l.level.names(),
            _ => Vec::new(),
        };
        Some(ConditionState {
            enabled: self.get_bool(id, "EnabledState.Id").unwrap_or(true),
            retain: self.get_bool(id, "Retain").unwrap_or(false),
            active: self.get_bool(id, "ActiveState.Id"),
            acked: self.get_bool(id, "AckedState.Id"),
            confirmed: self.get_bool(id, "ConfirmedState.Id"),
            shelving: c.shelving,
            suppressed: self.get_bool(id, "SuppressedState.Id"),
            dialog_active: self.get_bool(id, "DialogState.Id"),
            limits,
            severity: match self.get_field(id, "Severity") {
                Some(Variant::UInt16(s)) => s,
                _ => 0,
            },
            message: match self.get_field(id, "Message") {
                Some(Variant::LocalizedText(t)) => *t,
                _ => LocalizedText::null(),
            },
            quality: match self.get_field(id, "Quality") {
                Some(Variant::StatusCode(s)) => s,
                _ => StatusCode::GOOD,
            },
            event_id: c
                .last_event
                .as_ref()
                .map(|e| e.event_id().clone())
                .unwrap_or_default(),
        })
    }

    /// Last event of every retained condition, oldest first (for ConditionRefresh).
    pub(crate) fn retained_condition_events(&self) -> Vec<Arc<Event>> {
        let mut out: Vec<Arc<Event>> = self
            .alarms
            .conditions
            .values()
            .filter_map(|c| c.last_event.as_ref())
            .filter(|e| e.get("Retain") == Some(&Variant::Boolean(true)))
            .cloned()
            .collect();
        out.sort_by_key(|e| e.sequence());
        out
    }

    // ------------------------------------------------------------ transitions

    fn is_enabled(&self, id: &NodeId) -> Result<bool, StatusCode> {
        if !self.alarms.conditions.contains_key(id) {
            return Err(StatusCode::BAD_NODE_ID_INVALID);
        }
        Ok(self.get_bool(id, "EnabledState.Id").unwrap_or(true))
    }

    fn require_enabled(&self, id: &NodeId) -> Result<(), StatusCode> {
        if self.is_enabled(id)? {
            Ok(())
        } else {
            Err(StatusCode::BAD_CONDITION_DISABLED)
        }
    }

    /// Updates the derived fields and raises the event of the current state.
    fn fire(&mut self, id: &NodeId, message: Option<LocalizedText>, severity: Option<u16>) {
        let is_set = |s: &Self, name: &str| s.get_bool(id, name) == Some(true);
        let is_clear = |s: &Self, name: &str| s.get_bool(id, name) == Some(false);
        let retain = is_set(self, "EnabledState.Id")
            && (is_set(self, "ActiveState.Id")
                || is_set(self, "DialogState.Id")
                || is_clear(self, "AckedState.Id")
                || is_clear(self, "ConfirmedState.Id"));
        self.put(id, "Retain", retain);
        let shelved = self
            .alarms
            .conditions
            .get(id)
            .is_some_and(|c| c.shelving != Shelving::Unshelved);
        let hidden = shelved || is_set(self, "SuppressedState.Id") || is_set(self, "OutOfServiceState.Id");
        self.put(id, "SuppressedOrShelved", hidden);
        if let Some(m) = message {
            self.put(id, "Message", m);
        }
        let now = DateTime::now();
        if let Some(s) = severity {
            let s = s.clamp(1, 1000);
            if let Some(Variant::UInt16(old)) = self.get_field(id, "Severity")
                && old != s
            {
                self.put(id, "LastSeverity", old);
                self.put(id, "LastSeverity.SourceTimestamp", now);
            }
            self.put(id, "Severity", s);
        }
        self.put(id, "Time", now);
        self.put(id, "ReceiveTime", now);
        let event_id = self.events.new_event_id();
        self.put(id, "EventId", event_id.clone());

        let Some(c) = self.alarms.conditions.get(id) else {
            return;
        };
        let mut fields = EventFields::new();
        for (path, node) in &c.fields {
            let value = self.current_value(node).and_then(|v| v.value).unwrap_or_default();
            fields = fields.set_path(path.clone(), value);
        }
        match self.raise_condition(&c.source, &c.event_type, id, fields) {
            Ok(event) => {
                if let Some(c) = self.alarms.conditions.get_mut(id) {
                    c.last_event = Some(event);
                    c.event_ids.push_back(event_id);
                    while c.event_ids.len() > MAX_EVENT_IDS {
                        c.event_ids.pop_front();
                    }
                }
            }
            Err(e) => tracing::warn!(condition = %id, error = %e, "cannot raise the condition event"),
        }
    }

    /// Changes the active state and raises the event. `new_occurrence`: the new state needs
    /// its own acknowledgement.
    fn transition(
        &mut self,
        id: &NodeId,
        active: bool,
        new_occurrence: bool,
        message: LocalizedText,
        severity: u16,
    ) {
        self.put_state(id, "ActiveState", active);
        if new_occurrence {
            // the EventIds of the previous states can no longer be acknowledged
            if let Some(c) = self.alarms.conditions.get_mut(id) {
                c.event_ids.clear();
            }
            self.put_state(id, "AckedState", false);
            self.put_state(id, "ConfirmedState", true);
        }
        let one_shot = self
            .alarms
            .conditions
            .get(id)
            .is_some_and(|c| c.shelving == Shelving::OneShotShelved);
        if !active && one_shot {
            self.put_shelving(id, Shelving::Unshelved, 0);
        }
        self.fire(id, Some(message), Some(severity));
    }

    /// Sets the active state of an alarm driven by the application (AlarmConditionType,
    /// DiscreteAlarmType... without input logic). No event is raised when the state does not
    /// change. Errors: `BadNodeIdInvalid` (not a condition), `BadNotSupported` (no
    /// ActiveState), `BadConditionDisabled`.
    pub fn set_alarm_active(
        &mut self,
        id: &NodeId,
        active: bool,
        message: impl Into<LocalizedText>,
        severity: Option<u16>,
    ) -> Result<(), StatusCode> {
        self.require_enabled(id)?;
        let current = self
            .get_bool(id, "ActiveState.Id")
            .ok_or(StatusCode::BAD_NOT_SUPPORTED)?;
        if current != active {
            let severity = severity.unwrap_or_else(|| self.default_severity(id, active));
            self.transition(id, active, active, message.into(), severity);
        }
        Ok(())
    }

    fn default_severity(&self, id: &NodeId, active: bool) -> u16 {
        self.alarms
            .conditions
            .get(id)
            .map_or(1, |c| if active { c.severity } else { c.inactive_severity })
    }

    /// Raises an event for a condition with a new message and severity (node-opcua
    /// `condition.raiseNewCondition({ message, severity })`). For an AcknowledgeableCondition
    /// without active state, `needs_acknowledge` starts a new state to acknowledge.
    pub fn raise_condition_event(
        &mut self,
        id: &NodeId,
        message: impl Into<LocalizedText>,
        severity: u16,
        needs_acknowledge: bool,
    ) -> Result<(), StatusCode> {
        self.require_enabled(id)?;
        if needs_acknowledge {
            if self.field_node(id, "AckedState.Id").is_none() {
                return Err(StatusCode::BAD_NOT_SUPPORTED);
            }
            if let Some(c) = self.alarms.conditions.get_mut(id) {
                c.event_ids.clear();
            }
            self.put_state(id, "AckedState", false);
            self.put_state(id, "ConfirmedState", true);
        }
        self.fire(id, Some(message.into()), Some(severity));
        Ok(())
    }

    /// Enable / Disable. Errors: `BadConditionAlreadyEnabled`, `BadConditionAlreadyDisabled`.
    /// A disabled condition raises no event and ignores its input; enabling evaluates the
    /// input again.
    pub fn set_condition_enabled(&mut self, id: &NodeId, enabled: bool) -> Result<(), StatusCode> {
        match (self.is_enabled(id)?, enabled) {
            (true, true) => return Err(StatusCode::BAD_CONDITION_ALREADY_ENABLED),
            (false, false) => return Err(StatusCode::BAD_CONDITION_ALREADY_DISABLED),
            _ => {}
        }
        self.put_state(id, "EnabledState", enabled);
        let before = self.last_condition_sequence(id);
        if enabled {
            self.evaluate(id);
        }
        // the evaluation may have raised the event already
        if self.last_condition_sequence(id) == before {
            self.fire(id, None, None);
        }
        Ok(())
    }

    fn last_condition_sequence(&self, id: &NodeId) -> Option<u64> {
        let c = self.alarms.conditions.get(id)?;
        c.last_event.as_ref().map(|e| e.sequence())
    }

    fn check_event_id(&self, id: &NodeId, event_id: &ByteString) -> Result<(), StatusCode> {
        match self.alarms.conditions.get(id) {
            Some(c) if c.event_ids.contains(event_id) => Ok(()),
            Some(_) => Err(StatusCode::BAD_EVENT_ID_UNKNOWN),
            None => Err(StatusCode::BAD_NODE_ID_INVALID),
        }
    }

    /// Records a comment. A comment without locale nor text is ignored (Part 9 §5.5.6).
    fn put_comment(&mut self, id: &NodeId, comment: &LocalizedText, user: Option<&str>) {
        if !(comment.text.is_null() && comment.locale.is_null()) {
            self.put(id, "Comment", comment.clone());
            self.put(id, "Comment.SourceTimestamp", DateTime::now());
        }
        self.put(id, "ClientUserId", user_id(user));
    }

    /// AddComment to the state identified by `event_id`. Errors: `BadConditionDisabled`,
    /// `BadEventIdUnknown`.
    pub fn add_condition_comment(
        &mut self,
        id: &NodeId,
        event_id: &ByteString,
        comment: &LocalizedText,
        user: Option<&str>,
    ) -> Result<(), StatusCode> {
        self.require_enabled(id)?;
        self.check_event_id(id, event_id)?;
        self.put_comment(id, comment, user);
        self.fire(id, None, None);
        Ok(())
    }

    /// Acknowledge the state identified by `event_id`. Errors: `BadConditionDisabled`,
    /// `BadEventIdUnknown` (not an event of the current state),
    /// `BadConditionBranchAlreadyAcked`, `BadMethodInvalid` (not acknowledgeable).
    pub fn acknowledge_condition(
        &mut self,
        id: &NodeId,
        event_id: &ByteString,
        comment: &LocalizedText,
        user: Option<&str>,
    ) -> Result<(), StatusCode> {
        self.require_enabled(id)?;
        let acked = self
            .get_bool(id, "AckedState.Id")
            .ok_or(StatusCode::BAD_METHOD_INVALID)?;
        self.check_event_id(id, event_id)?;
        if acked {
            return Err(StatusCode::BAD_CONDITION_BRANCH_ALREADY_ACKED);
        }
        self.put_state(id, "AckedState", true);
        self.put_state(id, "ConfirmedState", false);
        self.put_comment(id, comment, user);
        self.fire(id, None, None);
        Ok(())
    }

    /// Confirm the state identified by `event_id`, after its acknowledgement. Errors:
    /// `BadConditionDisabled`, `BadEventIdUnknown`, `BadConditionBranchAlreadyConfirmed`
    /// (nothing to confirm), `BadMethodInvalid` (Confirm not supported).
    pub fn confirm_condition(
        &mut self,
        id: &NodeId,
        event_id: &ByteString,
        comment: &LocalizedText,
        user: Option<&str>,
    ) -> Result<(), StatusCode> {
        self.require_enabled(id)?;
        let confirmed = self
            .get_bool(id, "ConfirmedState.Id")
            .ok_or(StatusCode::BAD_METHOD_INVALID)?;
        self.check_event_id(id, event_id)?;
        if confirmed {
            return Err(StatusCode::BAD_CONDITION_BRANCH_ALREADY_CONFIRMED);
        }
        self.put_state(id, "ConfirmedState", true);
        self.put_comment(id, comment, user);
        self.fire(id, None, None);
        Ok(())
    }

    /// Longest shelving allowed (`MaxTimeShelved`), in milliseconds.
    fn max_time_shelved(&self, id: &NodeId) -> Option<f64> {
        match self.get_field(id, "MaxTimeShelved")? {
            Variant::Double(ms) if ms.is_finite() && ms > 0.0 => Some(ms),
            _ => None,
        }
    }

    fn require_shelving(&self, id: &NodeId) -> Result<Shelving, StatusCode> {
        self.require_enabled(id)?;
        if self.field_node(id, "ShelvingState.CurrentState").is_none() {
            return Err(StatusCode::BAD_NOT_SUPPORTED);
        }
        Ok(self
            .alarms
            .conditions
            .get(id)
            .map(|c| c.shelving)
            .unwrap_or_default())
    }

    /// TimedShelve for `duration_ms`. Errors: `BadConditionAlreadyShelved` (already
    /// TimedShelved), `BadShelvingTimeOutOfRange`, `BadConditionDisabled`,
    /// `BadNotSupported`.
    pub fn timed_shelve(&mut self, id: &NodeId, duration_ms: f64) -> Result<(), StatusCode> {
        if self.require_shelving(id)? == Shelving::TimedShelved {
            return Err(StatusCode::BAD_CONDITION_ALREADY_SHELVED);
        }
        let max = self.max_time_shelved(id).unwrap_or(MAX_SHELVING_MS);
        if !(duration_ms > 0.0 && duration_ms <= max) {
            return Err(StatusCode::BAD_SHELVING_TIME_OUT_OF_RANGE);
        }
        self.put_shelving(id, Shelving::TimedShelved, deadline(duration_ms));
        self.fire(id, None, None);
        Ok(())
    }

    /// OneShotShelve: shelved until the alarm becomes inactive (at most `MaxTimeShelved`).
    /// Same errors as [`timed_shelve`](Self::timed_shelve).
    pub fn one_shot_shelve(&mut self, id: &NodeId) -> Result<(), StatusCode> {
        if self.require_shelving(id)? == Shelving::OneShotShelved {
            return Err(StatusCode::BAD_CONDITION_ALREADY_SHELVED);
        }
        let until = self.max_time_shelved(id).map_or(i64::MAX, deadline);
        self.put_shelving(id, Shelving::OneShotShelved, until);
        self.fire(id, None, None);
        Ok(())
    }

    /// Unshelve. Errors: `BadConditionNotShelved`, `BadConditionDisabled`, `BadNotSupported`.
    pub fn unshelve(&mut self, id: &NodeId) -> Result<(), StatusCode> {
        if self.require_shelving(id)? == Shelving::Unshelved {
            return Err(StatusCode::BAD_CONDITION_NOT_SHELVED);
        }
        self.put_shelving(id, Shelving::Unshelved, 0);
        self.fire(id, None, None);
        Ok(())
    }

    /// Suppress / Unsuppress an alarm created with `suppressible` (or with the optional
    /// `SuppressedState`). No event when the state does not change.
    pub fn set_alarm_suppressed(&mut self, id: &NodeId, suppressed: bool) -> Result<(), StatusCode> {
        self.set_flag(id, "SuppressedState", suppressed)
    }

    /// RemoveFromService (`true`) / PlaceInService (`false`) of an alarm with the optional
    /// `OutOfServiceState`.
    pub fn set_alarm_out_of_service(&mut self, id: &NodeId, out: bool) -> Result<(), StatusCode> {
        self.set_flag(id, "OutOfServiceState", out)
    }

    fn set_flag(&mut self, id: &NodeId, state: &str, value: bool) -> Result<(), StatusCode> {
        self.require_enabled(id)?;
        let current = self
            .get_bool(id, &format!("{state}.Id"))
            .ok_or(StatusCode::BAD_NOT_SUPPORTED)?;
        if current != value {
            self.put_state(id, state, value);
            self.fire(id, None, None);
        }
        Ok(())
    }

    // ------------------------------------------------------------ dialogs

    /// Asks a question to the operators: `DialogState` becomes active until
    /// [`respond_to_dialog`](Self::respond_to_dialog) (Respond method).
    pub fn activate_dialog(
        &mut self,
        id: &NodeId,
        prompt: impl Into<LocalizedText>,
        severity: u16,
    ) -> Result<(), StatusCode> {
        self.require_enabled(id)?;
        if self.field_node(id, "DialogState.Id").is_none() {
            return Err(StatusCode::BAD_NOT_SUPPORTED);
        }
        let prompt = prompt.into();
        self.put(id, "Prompt", prompt.clone());
        self.put_state(id, "DialogState", true);
        self.fire(id, Some(prompt), Some(severity));
        Ok(())
    }

    /// Respond with the index of an option of `ResponseOptionSet`. Errors:
    /// `BadDialogNotActive`, `BadDialogResponseInvalid`, `BadConditionDisabled`.
    pub fn respond_to_dialog(
        &mut self,
        id: &NodeId,
        response: i32,
        user: Option<&str>,
    ) -> Result<(), StatusCode> {
        self.require_enabled(id)?;
        match self.get_bool(id, "DialogState.Id") {
            Some(true) => {}
            Some(false) => return Err(StatusCode::BAD_DIALOG_NOT_ACTIVE),
            None => return Err(StatusCode::BAD_METHOD_INVALID),
        }
        let count = match self.get_field(id, "ResponseOptionSet") {
            Some(Variant::Array(a)) => a.values.len(),
            _ => 0,
        };
        if !usize::try_from(response).is_ok_and(|r| r < count) {
            return Err(StatusCode::BAD_DIALOG_RESPONSE_INVALID);
        }
        self.put(id, "LastResponse", response);
        self.put(id, "ClientUserId", user_id(user));
        self.put_state(id, "DialogState", false);
        self.fire(id, None, None);
        Ok(())
    }

    // ------------------------------------------------------------ timers

    /// Ends the shelvings that expired at `now`.
    fn expire_shelvings(&mut self, now: DateTime) {
        for id in self.expired_shelvings(now) {
            self.put_shelving(&id, Shelving::Unshelved, 0);
            self.fire(&id, None, None);
        }
    }

    fn expired_shelvings(&self, now: DateTime) -> Vec<NodeId> {
        self.alarms
            .conditions
            .iter()
            .filter(|(_, c)| {
                let at = c.unshelve_at.load(Ordering::Relaxed);
                at != 0 && at != i64::MAX && at <= now.ticks()
            })
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Periodic work of the alarms of a shared address space: end of the shelvings and
    /// sampling of the inputs that are bound variables. The getters are called **without**
    /// holding the lock; the write lock is only taken when something changed. The server
    /// calls it several times per second.
    pub fn poll_alarms(space: &parking_lot::RwLock<AddressSpace>) {
        let now = DateTime::now();
        let (getters, expired) = {
            let s = space.read();
            if s.alarms.conditions.is_empty() {
                return;
            }
            let getters: Vec<_> = s
                .alarms
                .inputs
                .keys()
                .filter_map(|id| s.value_binding(id).map(|(get, _)| (id.clone(), get)))
                .collect();
            (getters, !s.expired_shelvings(now).is_empty())
        };
        let values: Vec<(NodeId, DataValue)> = getters.into_iter().map(|(id, get)| (id, get())).collect();
        let changed: Vec<(NodeId, DataValue)> = {
            let s = space.read();
            values
                .into_iter()
                .filter(|(id, v)| {
                    s.input_needs_every_sample(id)
                        || s.alarms
                            .bound_values
                            .get(id)
                            .is_none_or(|old| old.value != v.value || old.status() != v.status())
                })
                .collect()
        };
        if !expired && changed.is_empty() {
            return;
        }
        let mut s = space.write();
        for (id, v) in changed {
            s.on_alarm_input(&id, &v);
        }
        s.expire_shelvings(now);
    }
}

/// Longest shelving without MaxTimeShelved: about 100 years.
const MAX_SHELVING_MS: f64 = 100.0 * 365.0 * 86_400_000.0;

/// End of a shelving of `ms` milliseconds (at most [`MAX_SHELVING_MS`]) from now, in ticks.
#[allow(clippy::cast_possible_truncation)]
fn deadline(ms: f64) -> i64 {
    let ticks = (ms.min(MAX_SHELVING_MS) * TICKS_PER_MS) as i64;
    DateTime::now().ticks().saturating_add(ticks.max(1))
}

/// Value of `UnshelveTime` (milliseconds).
#[allow(clippy::cast_precision_loss)]
fn remaining_ms(until: i64) -> f64 {
    match until {
        0 => 0.0,
        i64::MAX => f64::MAX,
        t => (t.saturating_sub(DateTime::now().ticks()) as f64 / TICKS_PER_MS).max(0.0),
    }
}

/// Initial `Static` value of a condition property.
fn constant(value: impl Into<Variant>) -> VariableValue {
    VariableValue::Static(DataValue::new_now(value))
}

/// Used by [`logic`] to describe a level in messages.
fn describe(level: &Level) -> String {
    let names = level.names();
    if names.is_empty() {
        "Normal".into()
    } else {
        names.join(", ")
    }
}
