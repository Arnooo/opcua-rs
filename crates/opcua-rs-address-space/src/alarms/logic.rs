//! Alarm logic: builders and evaluation of the inputs.

use opcua_rs_types::{
    DataValue, DateTime, LocalizedText, NodeId, ObjectId, ObjectTypeId, StatusCode, Variant, VariantTypeId,
};

use super::{
    ConditionOptions, DialogOptions, DiscreteAlarmOptions, LimitAlarmKind, LimitAlarmOptions,
    LimitSeverities, MAX_CASCADE, OffNormalAlarmOptions, constant, describe, en,
};
use crate::address_space::AddressSpace;
use crate::error::AddressSpaceError;
use crate::events::convert_to_f64;
use crate::node::NodeKind;

/// Active limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Level {
    high_high: bool,
    high: bool,
    low: bool,
    low_low: bool,
}

impl Level {
    pub fn active(&self) -> bool {
        self.high_high || self.high || self.low || self.low_low
    }

    pub fn names(&self) -> Vec<&'static str> {
        [
            (self.high_high, "HighHigh"),
            (self.high, "High"),
            (self.low, "Low"),
            (self.low_low, "LowLow"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect()
    }

    /// `true` when `self` has a limit that is more severe than `old`: new acknowledgement.
    fn escalates(&self, old: &Level) -> bool {
        (self.high_high && !old.high_high)
            || (self.low_low && !old.low_low)
            || (self.high && !old.high && !old.high_high)
            || (self.low && !old.low && !old.low_low)
    }
}

#[derive(Debug, Clone)]
pub(super) struct LimitLogic {
    exclusive: bool,
    kind: LimitAlarmKind,
    input: NodeId,
    setpoint: Option<NodeId>,
    deadband: f64,
    severities: LimitSeverities,
    /// Time unit of the rates, in ticks.
    rate_ticks: f64,
    /// Last sample of the rate of change (value, time in ticks).
    sample: Option<(f64, i64)>,
    pub level: Level,
}

/// How a condition follows its input.
#[derive(Debug, Clone)]
pub(super) enum Logic {
    /// Driven by the application.
    Manual,
    Limit(Box<LimitLogic>),
    OffNormal {
        input: NodeId,
        normal: NodeId,
    },
    Discrete {
        input: NodeId,
        active: Vec<Variant>,
    },
}

impl Logic {
    fn input(&self) -> Option<&NodeId> {
        match self {
            Self::Manual => None,
            Self::Limit(l) => Some(&l.input),
            Self::OffNormal { input, .. } | Self::Discrete { input, .. } => Some(input),
        }
    }
}

const LIMITS: [&str; 4] = ["HighHighLimit", "HighLimit", "LowLimit", "LowLowLimit"];

impl AddressSpace {
    // ------------------------------------------------------------ builders

    /// Instantiates a ConditionType subtype without input logic, driven by the application:
    /// AcknowledgeableConditionType by default; give
    /// [`type_definition`](ConditionOptions::type_definition) for any other (ConditionType is
    /// abstract), including custom subtypes and AlarmConditionType.
    pub fn instantiate_condition(&mut self, options: ConditionOptions) -> Result<NodeId, AddressSpaceError> {
        let mut options = options;
        options
            .type_definition
            .get_or_insert(ObjectTypeId::AcknowledgeableConditionType.node_id());
        self.create_condition(ObjectTypeId::ConditionType.node_id(), options, &[], Logic::Manual)
    }

    /// Instantiates a DialogConditionType (see [`activate_dialog`](Self::activate_dialog)).
    pub fn instantiate_dialog(&mut self, options: DialogOptions) -> Result<NodeId, AddressSpaceError> {
        let id = self.create_condition(
            ObjectTypeId::DialogConditionType.node_id(),
            options.condition,
            &[],
            Logic::Manual,
        )?;
        self.put(&id, "Prompt", en(""));
        self.put(&id, "ResponseOptionSet", options.responses);
        self.put(&id, "DefaultResponse", options.default_response);
        self.put(&id, "OkResponse", options.ok_response);
        self.put(&id, "CancelResponse", options.cancel_response);
        self.put(&id, "LastResponse", -1i32);
        Ok(id)
    }

    /// Instantiates an alarm whose limits exclude each other (`LimitState`): node-opcua
    /// `instantiateExclusiveLimitAlarm` / `instantiateExclusiveDeviationAlarm`.
    ///
    /// The limits are the variables `HighHighLimit`, `HighLimit`... of the instance; changing
    /// them evaluates the alarm again.
    pub fn instantiate_exclusive_limit_alarm(
        &mut self,
        kind: LimitAlarmKind,
        options: LimitAlarmOptions,
    ) -> Result<NodeId, AddressSpaceError> {
        let ty = match kind {
            LimitAlarmKind::Limit => ObjectTypeId::ExclusiveLimitAlarmType,
            LimitAlarmKind::Level => ObjectTypeId::ExclusiveLevelAlarmType,
            LimitAlarmKind::Deviation => ObjectTypeId::ExclusiveDeviationAlarmType,
            LimitAlarmKind::RateOfChange => ObjectTypeId::ExclusiveRateOfChangeAlarmType,
        };
        self.limit_alarm(ty.node_id(), kind, true, options)
    }

    /// Instantiates an alarm whose limits can be active together (`HighState` and
    /// `HighHighState`...): node-opcua `instantiateNonExclusiveLimitAlarm`.
    pub fn instantiate_non_exclusive_limit_alarm(
        &mut self,
        kind: LimitAlarmKind,
        options: LimitAlarmOptions,
    ) -> Result<NodeId, AddressSpaceError> {
        let ty = match kind {
            LimitAlarmKind::Limit => ObjectTypeId::NonExclusiveLimitAlarmType,
            LimitAlarmKind::Level => ObjectTypeId::NonExclusiveLevelAlarmType,
            LimitAlarmKind::Deviation => ObjectTypeId::NonExclusiveDeviationAlarmType,
            LimitAlarmKind::RateOfChange => ObjectTypeId::NonExclusiveRateOfChangeAlarmType,
        };
        self.limit_alarm(ty.node_id(), kind, false, options)
    }

    fn limit_alarm(
        &mut self,
        ty: NodeId,
        kind: LimitAlarmKind,
        exclusive: bool,
        o: LimitAlarmOptions,
    ) -> Result<NodeId, AddressSpaceError> {
        let invalid = |m: &str| Err(AddressSpaceError::InvalidArgument(m.into()));
        let limits = [o.high_high_limit, o.high_limit, o.low_limit, o.low_low_limit];
        let values: Vec<f64> = limits.iter().flatten().copied().collect();
        if values.is_empty() {
            return invalid("a limit alarm needs at least one limit");
        }
        if values.iter().any(|v| !v.is_finite()) || values.windows(2).any(|w| matches!(w, [a, b] if a < b)) {
            return invalid("the limits must be finite and ordered (HighHigh >= High >= Low >= LowLow)");
        }
        if !(o.deadband >= 0.0 && o.deadband.is_finite()) {
            return invalid("the deadband must be positive");
        }
        if kind == LimitAlarmKind::Deviation && o.setpoint_node.is_none() {
            return invalid("a deviation alarm needs a setpoint node");
        }
        if kind == LimitAlarmKind::RateOfChange && o.rate_period.is_zero() {
            return invalid("the rate period is zero");
        }
        self.require_variable(&o.input_node)?;
        if let Some(s) = &o.setpoint_node {
            self.require_variable(s)?;
        }
        let mut optionals: Vec<&str> = Vec::new();
        for (limit, (name, state)) in limits.iter().zip([
            ("HighHighLimit", "HighHighState"),
            ("HighLimit", "HighState"),
            ("LowLimit", "LowState"),
            ("LowLowLimit", "LowLowState"),
        ]) {
            if limit.is_some() {
                optionals.push(name);
                if !exclusive {
                    optionals.push(state);
                }
            }
        }
        let mut condition = o.condition;
        condition
            .condition_class
            .get_or_insert(ObjectTypeId::ProcessConditionClassType.node_id());
        let id = self.create_condition(
            ty,
            condition,
            &optionals,
            Logic::Limit(Box::new(LimitLogic {
                exclusive,
                kind,
                input: o.input_node.clone(),
                setpoint: o.setpoint_node.clone(),
                deadband: o.deadband,
                severities: o.severities,
                rate_ticks: o.rate_period.as_secs_f64() * 1e7,
                sample: None,
                level: Level::default(),
            })),
        )?;
        self.put(&id, "InputNode", o.input_node.clone());
        for (name, limit) in LIMITS.iter().zip(limits) {
            if let (Some(v), Some(node)) = (limit, self.field_node(&id, name).cloned()) {
                if let Some(NodeKind::Variable(var)) = self.nodes.get_mut(&node).map(|n| &mut n.kind) {
                    var.value = constant(v);
                }
                self.watch_input(&id, node);
            }
        }
        if let Some(s) = o.setpoint_node {
            self.put(&id, "SetpointNode", s.clone());
            self.watch_input(&id, s);
        }
        self.watch_input(&id, o.input_node);
        self.evaluate(&id);
        Ok(id)
    }

    /// Instantiates an OffNormalAlarmType: active when the input differs from the value of
    /// the `NormalState` variable (node-opcua `instantiateOffNormalAlarm`).
    pub fn instantiate_off_normal_alarm(
        &mut self,
        o: OffNormalAlarmOptions,
    ) -> Result<NodeId, AddressSpaceError> {
        self.require_variable(&o.input_node)?;
        self.require_variable(&o.normal_state_node)?;
        let id = self.create_condition(
            ObjectTypeId::OffNormalAlarmType.node_id(),
            o.condition,
            &[],
            Logic::OffNormal {
                input: o.input_node.clone(),
                normal: o.normal_state_node.clone(),
            },
        )?;
        self.put(&id, "InputNode", o.input_node.clone());
        self.put(&id, "NormalState", o.normal_state_node.clone());
        self.watch_input(&id, o.input_node);
        self.watch_input(&id, o.normal_state_node);
        self.evaluate(&id);
        Ok(id)
    }

    /// Instantiates a DiscreteAlarmType: active when the input is one of the given values.
    pub fn instantiate_discrete_alarm(
        &mut self,
        o: DiscreteAlarmOptions,
    ) -> Result<NodeId, AddressSpaceError> {
        let ty = ObjectTypeId::DiscreteAlarmType.node_id();
        let Some(input) = o.input_node else {
            return self.create_condition(ty, o.condition, &[], Logic::Manual);
        };
        self.require_variable(&input)?;
        let id = self.create_condition(
            ty,
            o.condition,
            &[],
            Logic::Discrete {
                input: input.clone(),
                active: o.active_values,
            },
        )?;
        self.put(&id, "InputNode", input.clone());
        self.watch_input(&id, input);
        self.evaluate(&id);
        Ok(id)
    }

    fn require_variable(&self, id: &NodeId) -> Result<(), AddressSpaceError> {
        match self.find_node(id).map(|n| &n.kind) {
            Some(NodeKind::Variable(_)) => Ok(()),
            Some(_) => Err(AddressSpaceError::InvalidNodeClass(id.clone())),
            None => Err(AddressSpaceError::NodeNotFound(id.clone())),
        }
    }

    fn watch_input(&mut self, condition: &NodeId, input: NodeId) {
        let list = self.alarms.inputs.entry(input).or_default();
        if !list.contains(condition) {
            list.push(condition.clone());
        }
    }

    // ------------------------------------------------------------ evaluation

    /// `true` when the time between samples matters, not only their changes.
    pub(super) fn input_needs_every_sample(&self, input: &NodeId) -> bool {
        self.alarms.inputs.get(input).into_iter().flatten().any(|c| {
            matches!(
                self.alarms.conditions.get(c).map(|c| &c.logic),
                Some(Logic::Limit(l)) if l.kind == LimitAlarmKind::RateOfChange && l.input == *input
            )
        })
    }

    /// A variable used by alarms got a value.
    pub(crate) fn on_alarm_input(&mut self, input: &NodeId, value: &DataValue) {
        if self.alarms.cascade >= MAX_CASCADE {
            tracing::warn!(%input, "alarm cascade too deep, input ignored");
            return;
        }
        let Some(conditions) = self.alarms.inputs.get(input).cloned() else {
            return;
        };
        if self.find_node(input).is_some_and(crate::node::Node::is_bound) {
            self.alarms.bound_values.insert(input.clone(), value.clone());
        }
        self.alarms.cascade += 1;
        for c in &conditions {
            self.evaluate(c);
        }
        self.alarms.cascade -= 1;
    }

    /// Value of an input without calling the getter of a bound variable (user code).
    fn input_value(&self, id: &NodeId) -> Option<DataValue> {
        if self.find_node(id)?.is_bound() {
            self.alarms.bound_values.get(id).cloned()
        } else {
            self.current_value(id)
        }
    }

    fn input_number(&self, id: &NodeId) -> Option<f64> {
        let dv = self.input_value(id)?;
        if dv.status().is_bad() {
            return None;
        }
        convert_to_f64(dv.value.as_ref()?).filter(|v| !v.is_nan())
    }

    /// Evaluates the logic of a condition on the current value of its input.
    pub(super) fn evaluate(&mut self, id: &NodeId) {
        if !self.is_enabled(id).unwrap_or(false) {
            return;
        }
        let Some(logic) = self.alarms.conditions.get(id).map(|c| c.logic.clone()) else {
            return;
        };
        let Some(dv) = logic.input().and_then(|i| self.input_value(i)) else {
            return;
        };
        let quality = dv.status().code();
        let old = match self.get_field(id, "Quality") {
            Some(Variant::StatusCode(s)) => s,
            _ => StatusCode::GOOD,
        };
        let quality_changed = old != quality;
        if quality_changed {
            self.put(id, "Quality", quality);
            self.put(id, "Quality.SourceTimestamp", DateTime::now());
        }
        let before = self.last_condition_sequence(id);
        // a bad value says nothing about the process: the state is kept
        if let Some(value) = dv.value.as_ref().filter(|_| !quality.is_bad()) {
            match logic {
                Logic::Manual => {}
                Logic::Limit(l) => self.evaluate_limits(id, *l, value, &dv),
                Logic::OffNormal { normal, .. } => {
                    if let Some(n) = self.input_value(&normal).and_then(|d| d.value) {
                        self.evaluate_state(id, !same(value, &n), value);
                    }
                }
                Logic::Discrete { active, .. } => {
                    let on = active.iter().any(|a| same(value, a));
                    self.evaluate_state(id, on, value);
                }
            }
        }
        if quality_changed
            && self.last_condition_sequence(id) == before
            && self.get_bool(id, "Retain") == Some(true)
        {
            self.fire(id, None, None);
        }
    }

    fn evaluate_state(&mut self, id: &NodeId, active: bool, value: &Variant) {
        if self.get_bool(id, "ActiveState.Id") == Some(active) {
            return;
        }
        let state = if active { "Active" } else { "Inactive" };
        let message = en(&format!("Condition value is {value} and state is {state}"));
        let severity = self.default_severity(id, active);
        self.transition(id, active, active, message, severity);
    }

    fn evaluate_limits(&mut self, id: &NodeId, mut l: LimitLogic, value: &Variant, dv: &DataValue) {
        let Some(input) = convert_to_f64(value).filter(|v| !v.is_nan()) else {
            return;
        };
        let measured = match l.kind {
            LimitAlarmKind::Limit | LimitAlarmKind::Level => input,
            LimitAlarmKind::Deviation => match l.setpoint.as_ref().and_then(|s| self.input_number(s)) {
                Some(setpoint) => input - setpoint,
                None => return,
            },
            LimitAlarmKind::RateOfChange => {
                let now = dv.source_timestamp.unwrap_or_else(DateTime::now).ticks();
                let previous = l.sample;
                match previous {
                    Some((_, t)) if now <= t => return,
                    _ => l.sample = Some((input, now)),
                }
                if let Some(Logic::Limit(stored)) = self.alarms.conditions.get_mut(id).map(|c| &mut c.logic) {
                    stored.sample = l.sample;
                }
                let Some((v0, t0)) = previous else { return };
                #[allow(clippy::cast_precision_loss)]
                let elapsed = now.saturating_sub(t0) as f64;
                (input - v0) / elapsed * l.rate_ticks
            }
        };
        let [hh, h, low, ll] = LIMITS.map(|name| {
            self.get_field(id, name)
                .as_ref()
                .and_then(convert_to_f64)
                .filter(|v| !v.is_nan())
        });
        let old = l.level;
        // a limit already exceeded is left with an hysteresis
        let over = |limit: Option<f64>, on: bool| {
            limit.is_some_and(|x| measured > if on { x - l.deadband } else { x })
        };
        let under = |limit: Option<f64>, on: bool| {
            limit.is_some_and(|x| measured < if on { x + l.deadband } else { x })
        };
        let mut new = Level {
            high_high: over(hh, old.high_high),
            high: over(h, old.high || old.high_high),
            low: under(low, old.low || old.low_low),
            low_low: under(ll, old.low_low),
        };
        if l.exclusive {
            new.high &= !new.high_high;
            new.low &= !new.low_low;
        }
        if new == old {
            return;
        }
        if let Some(Logic::Limit(stored)) = self.alarms.conditions.get_mut(id).map(|c| &mut c.logic) {
            stored.level = new;
        }
        self.put_level(id, l.exclusive, &new);
        let severity = if new.active() {
            let s = if new.high_high {
                l.severities.high_high
            } else if new.low_low {
                l.severities.low_low
            } else if new.high {
                l.severities.high
            } else {
                l.severities.low
            };
            s.unwrap_or_else(|| self.default_severity(id, true))
        } else {
            self.default_severity(id, false)
        };
        let message = en(&format!(
            "Condition value is {measured} and state is {}",
            describe(&new)
        ));
        self.transition(id, new.active(), new.escalates(&old), message, severity);
    }

    fn put_level(&mut self, id: &NodeId, exclusive: bool, level: &Level) {
        if !exclusive {
            for (name, on) in [
                ("HighHighState", level.high_high),
                ("HighState", level.high),
                ("LowState", level.low),
                ("LowLowState", level.low_low),
            ] {
                self.put_state(id, name, on);
            }
            return;
        }
        let state = if level.high_high {
            Some(("HighHigh", ObjectId::ExclusiveLimitStateMachineType_HighHigh))
        } else if level.high {
            Some(("High", ObjectId::ExclusiveLimitStateMachineType_High))
        } else if level.low_low {
            Some(("LowLow", ObjectId::ExclusiveLimitStateMachineType_LowLow))
        } else if level.low {
            Some(("Low", ObjectId::ExclusiveLimitStateMachineType_Low))
        } else {
            None
        };
        // without active limit the sub state machine has no state
        let (text, node) = match state {
            Some((text, node)) => (Variant::from(en(text)), Variant::from(node.node_id())),
            None => (Variant::from(LocalizedText::null()), Variant::from(NodeId::NULL)),
        };
        self.put(id, "LimitState.CurrentState", text);
        self.put(id, "LimitState.CurrentState.Id", node);
    }
}

/// Equality of an input with a reference value, numeric types being interchangeable.
fn same(a: &Variant, b: &Variant) -> bool {
    if a.type_id() == b.type_id() || a.type_id() == VariantTypeId::Null {
        return a == b;
    }
    match (convert_to_f64(a), convert_to_f64(b)) {
        #[allow(clippy::float_cmp)]
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}
