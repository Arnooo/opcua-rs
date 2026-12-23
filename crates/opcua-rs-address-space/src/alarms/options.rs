//! Options of the condition and alarm builders.

use std::time::Duration;

use opcua_rs_types::{LocalizedText, NodeId, QualifiedName, Variant};

use crate::instantiate::NodeIdStrategy;

/// Options common to all the conditions (node-opcua `namespace.instantiateCondition(type,
/// { browseName, conditionSource, ... })`).
#[derive(Debug, Clone)]
pub struct ConditionOptions {
    /// Browse name of the instance (required).
    pub browse_name: QualifiedName,
    /// Display name (default: the browse name).
    pub display_name: Option<LocalizedText>,
    /// Explicit NodeId.
    pub node_id: Option<NodeId>,
    /// Namespace of the nodes (see [`InstantiateOptions::namespace`](crate::InstantiateOptions::namespace)).
    pub namespace: Option<u16>,
    /// NodeId allocation.
    pub node_id_strategy: NodeIdStrategy,
    /// ObjectType: the type of the builder (default) or a subtype of it.
    pub type_definition: Option<NodeId>,
    /// `ConditionName` (default: the browse name).
    pub condition_name: Option<String>,
    /// The node the condition is about (required): `SourceNode` of its events. A
    /// `HasCondition` reference to the instance is added.
    pub condition_source: NodeId,
    /// Parent of the instance (`HasComponent`); default: the source when it is an object and
    /// `organized_by` is not set.
    pub component_of: Option<NodeId>,
    /// Parent of the instance (`Organizes`).
    pub organized_by: Option<NodeId>,
    /// Other optional children to instantiate (`"EnabledState.TransitionTime"`...).
    pub optionals: Vec<String>,
    /// `ConditionClassId` (default: BaseConditionClassType, ProcessConditionClassType for limit
    /// alarms).
    pub condition_class: Option<NodeId>,
    /// Supports Confirm (`ConfirmedState`).
    pub confirmable: bool,
    /// Supports shelving (`ShelvingState`).
    pub shelvable: bool,
    /// Longest shelving (`MaxTimeShelved`), with `shelvable`.
    pub max_time_shelved: Option<Duration>,
    /// Supports suppression (`SuppressedState`, `Suppress`, `Unsuppress`).
    pub suppressible: bool,
    /// Severity (1..=1000) of the active state (default 500).
    pub severity: u16,
    /// Severity (1..=1000) of the inactive state (default 100).
    pub inactive_severity: u16,
}

impl Default for ConditionOptions {
    fn default() -> Self {
        Self {
            browse_name: QualifiedName::null(),
            display_name: None,
            node_id: None,
            namespace: None,
            node_id_strategy: NodeIdStrategy::default(),
            type_definition: None,
            condition_name: None,
            condition_source: NodeId::NULL,
            component_of: None,
            organized_by: None,
            optionals: Vec::new(),
            condition_class: None,
            confirmable: false,
            shelvable: false,
            max_time_shelved: None,
            suppressible: false,
            severity: 500,
            inactive_severity: 100,
        }
    }
}

/// Options of a DialogConditionType instance.
#[derive(Debug, Clone, Default)]
pub struct DialogOptions {
    /// Common options.
    pub condition: ConditionOptions,
    /// `ResponseOptionSet`.
    pub responses: Vec<LocalizedText>,
    /// `DefaultResponse` (index, -1: none).
    pub default_response: i32,
    /// `OkResponse` (index, -1: none).
    pub ok_response: i32,
    /// `CancelResponse` (index, -1: none).
    pub cancel_response: i32,
}

/// What a limit alarm compares with its limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LimitAlarmKind {
    /// The input (ExclusiveLimitAlarmType / NonExclusiveLimitAlarmType).
    #[default]
    Limit,
    /// The input (ExclusiveLevelAlarmType / NonExclusiveLevelAlarmType).
    Level,
    /// The difference between the input and the setpoint (`*DeviationAlarmType`).
    Deviation,
    /// The change of the input per [`LimitAlarmOptions::rate_period`]
    /// (`*RateOfChangeAlarmType`).
    RateOfChange,
}

/// Severity of each limit; `None`: [`ConditionOptions::severity`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LimitSeverities {
    /// HighHigh.
    pub high_high: Option<u16>,
    /// High.
    pub high: Option<u16>,
    /// Low.
    pub low: Option<u16>,
    /// LowLow.
    pub low_low: Option<u16>,
}

/// Options of a limit alarm (node-opcua `namespace.instantiateExclusiveLimitAlarm(type,
/// { highHighLimit, inputNode, ... })`). At least one limit is required.
#[derive(Debug, Clone)]
pub struct LimitAlarmOptions {
    /// Common options.
    pub condition: ConditionOptions,
    /// The numeric variable monitored.
    pub input_node: NodeId,
    /// HighHighLimit.
    pub high_high_limit: Option<f64>,
    /// HighLimit.
    pub high_limit: Option<f64>,
    /// LowLimit.
    pub low_limit: Option<f64>,
    /// LowLowLimit.
    pub low_low_limit: Option<f64>,
    /// Hysteresis: a limit is left when the value is back inside it by this amount.
    pub deadband: f64,
    /// Severities of the limits.
    pub severities: LimitSeverities,
    /// Variable holding the setpoint ([`LimitAlarmKind::Deviation`]).
    pub setpoint_node: Option<NodeId>,
    /// Time unit of the limits of [`LimitAlarmKind::RateOfChange`] (default 1 s: limits in
    /// units per second).
    pub rate_period: Duration,
}

impl Default for LimitAlarmOptions {
    fn default() -> Self {
        Self {
            condition: ConditionOptions::default(),
            input_node: NodeId::NULL,
            high_high_limit: None,
            high_limit: None,
            low_limit: None,
            low_low_limit: None,
            deadband: 0.0,
            severities: LimitSeverities::default(),
            setpoint_node: None,
            rate_period: Duration::from_secs(1),
        }
    }
}

/// Options of an OffNormalAlarmType instance (or subtype: SystemOffNormalAlarmType,
/// TripAlarmType...): active when the input differs from the normal value.
#[derive(Debug, Clone, Default)]
pub struct OffNormalAlarmOptions {
    /// Common options.
    pub condition: ConditionOptions,
    /// The variable monitored.
    pub input_node: NodeId,
    /// Variable holding the normal value (`NormalState`).
    pub normal_state_node: NodeId,
}

/// Options of a DiscreteAlarmType instance: active when the input is one of `active_values`.
/// Without input the application drives it with
/// [`AddressSpace::set_alarm_active`](crate::AddressSpace::set_alarm_active).
#[derive(Debug, Clone, Default)]
pub struct DiscreteAlarmOptions {
    /// Common options.
    pub condition: ConditionOptions,
    /// The variable monitored.
    pub input_node: Option<NodeId>,
    /// Values of the input that activate the alarm.
    pub active_values: Vec<Variant>,
}
