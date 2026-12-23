//! Historical access (OPC 10000-11): recording of variables, HistoryRead and HistoryUpdate
//! (node-opcua `addressSpace.installHistoricalDataNode`, `addAggregateSupport`).
//!
//! ```no_run
//! use opcua_rs_server::history::{HistoryOptions, MemoryHistory};
//! # fn f(server: opcua_rs_server::Server, temperature: opcua_rs_types::NodeId) -> Result<(), Box<dyn std::error::Error>> {
//! let mut space = server.address_space().write();
//! server.history().install(
//!     &mut space,
//!     &temperature,
//!     HistoryOptions::new(MemoryHistory::with_capacity(100_000)),
//! )?;
//! # Ok(()) }
//! ```
//!
//! Every value set with `set_value` or by a Write request is recorded from then on. See
//! `docs/API-history.md`.

mod continuation;
mod event_store;
mod events;
mod read;
mod recorder;
mod update;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use opcua_rs_address_space::{
    AccessContext, AddressSpace, AddressSpaceError, InstantiateOptions, VariableOptions, VariableValue,
};
use opcua_rs_types::{
    AccessLevelType, DataTypeId, DataValue, DateTime, NodeId, ObjectId, ObjectTypeId, PermissionType,
    QualifiedName, ReferenceTypeId, StatusCode, VariableId, Variant, VariantTypeId,
};
use parking_lot::RwLock;

pub use continuation::HistoryContinuationPoints;
pub use event_store::{MemoryEventHistory, MemoryEventHistoryOptions};
pub use events::{
    EVENT_NOTIFIER_HISTORY_READ, EVENT_NOTIFIER_HISTORY_WRITE, HistoryEventPage, HistoryEventQuery,
    HistoryEventSource,
};
pub use opcua_rs_history::aggregate::{AggregateOptions, AggregateType};
pub use opcua_rs_history::{
    HistoryError, HistoryStorage, MemoryHistory, MemoryHistoryOptions, ModificationContext, ModifiedPage,
    ModifiedPosition, ModifiedQuery, ModifiedValue, RawPage, RawQuery, UpdateMode,
};
#[cfg(feature = "history-sqlite")]
pub use opcua_rs_history::{SqliteHistory, SqliteHistoryOptions};

use recorder::Recorder;

/// How a variable is historised, see [`HistoryManager::install`].
#[derive(Debug, Clone)]
pub struct HistoryOptions {
    /// Where the values are stored. Several variables may share a storage.
    pub storage: Arc<dyn HistoryStorage>,
    /// Record the values of the variable (default `true`; `false` for an archive filled
    /// otherwise). Sets the Historizing attribute.
    pub record: bool,
    /// Accept HistoryUpdate (default `false`): sets the HistoryWrite access level bit, for
    /// every user; restrict it with role permissions (InsertHistory, ModifyHistory,
    /// DeleteHistory) or `set_access_levels`.
    pub writable: bool,
    /// Default AggregateConfiguration and the Stepped property.
    pub aggregate_options: AggregateOptions,
    /// Aggregates offered for this variable (default: all).
    pub aggregates: Vec<AggregateType>,
    /// Add an `Annotations` property, with its own history (one annotation per timestamp) in
    /// the same storage (default `false`).
    pub annotations: bool,
}

impl HistoryOptions {
    /// History in `storage`.
    pub fn new(storage: impl HistoryStorage + 'static) -> Self {
        Self::shared(Arc::new(storage))
    }

    /// History in a storage shared with other variables.
    pub fn shared(storage: Arc<dyn HistoryStorage>) -> Self {
        Self {
            storage,
            record: true,
            writable: false,
            aggregate_options: AggregateOptions::default(),
            aggregates: AggregateType::ALL.to_vec(),
            annotations: false,
        }
    }

    /// Accept HistoryUpdate.
    pub fn writable(mut self, writable: bool) -> Self {
        self.writable = writable;
        self
    }

    /// The variable is stepped (no interpolation between values).
    pub fn stepped(mut self, stepped: bool) -> Self {
        self.aggregate_options.stepped = stepped;
        self
    }

    /// Add an `Annotations` property.
    pub fn annotations(mut self, annotations: bool) -> Self {
        self.annotations = annotations;
        self
    }
}

impl Default for HistoryOptions {
    /// History in memory, see [`MemoryHistoryOptions`] for the limits.
    fn default() -> Self {
        Self::new(MemoryHistory::default())
    }
}

/// Limits of the history services. They are published in `HistoryServerCapabilities` and
/// `OperationLimits` by [`HistoryManager::publish_capabilities`].
#[derive(Debug, Clone, PartialEq)]
pub struct HistoryLimits {
    /// Nodes per HistoryRead (default 100).
    pub max_nodes_per_read: usize,
    /// Updates (HistoryUpdateDetails) per HistoryUpdate (default 100).
    pub max_nodes_per_update: usize,
    /// Values or timestamps in one HistoryUpdateDetails (default 10 000).
    pub max_values_per_update: usize,
    /// Values returned per node in one response; more need a continuation point (default
    /// 10 000).
    pub max_return_values: usize,
    /// Events returned per node in one response (default 1 000).
    pub max_return_events: usize,
    /// Approximate size of the values of one response (default 8 MiB).
    pub max_response_bytes: usize,
    /// Timestamps per ReadAtTime, and answered per response for all the nodes (default 10 000).
    pub max_times_per_read: usize,
    /// Continuation points per session (default 100).
    pub max_continuation_points: usize,
    /// Unused continuation points are dropped after this time (default 5 min).
    pub continuation_point_lifetime: Duration,
    /// Raw values loaded at once to compute aggregates: the largest number of values in one
    /// processing interval (default 500 000, about 40 MB).
    pub max_aggregate_values: usize,
    /// HistoryRead and HistoryUpdate requests executed at the same time, the others wait
    /// (default 4). Read when the manager is created.
    pub max_concurrent_requests: usize,
}

impl Default for HistoryLimits {
    fn default() -> Self {
        Self {
            max_nodes_per_read: 100,
            max_nodes_per_update: 100,
            max_values_per_update: 10_000,
            max_return_values: 10_000,
            max_return_events: 1_000,
            max_response_bytes: 8 * 1024 * 1024,
            max_times_per_read: 10_000,
            max_continuation_points: 100,
            continuation_point_lifetime: Duration::from_secs(300),
            max_aggregate_values: 500_000,
            max_concurrent_requests: 4,
        }
    }
}

/// A historised node (variable or `Annotations` property).
#[derive(Debug)]
struct HistoryNode {
    recorder: Arc<Recorder>,
    aggregate_options: AggregateOptions,
    aggregates: Vec<AggregateType>,
    /// The Annotations property.
    annotations: Option<NodeId>,
    /// Of an Annotations property: the variable, whose access rights apply too.
    parent: Option<NodeId>,
}

impl HistoryNode {
    fn storage(&self) -> &dyn HistoryStorage {
        self.recorder.storage().as_ref()
    }
}

/// Historised nodes and history services of a server
/// ([`Server::history`](crate::Server::history)).
#[derive(Debug)]
pub struct HistoryManager {
    nodes: RwLock<HashMap<NodeId, Arc<HistoryNode>>>,
    recorders: RwLock<Vec<Arc<Recorder>>>,
    event_sources: RwLock<HashMap<NodeId, Arc<dyn HistoryEventSource>>>,
    limits: RwLock<HistoryLimits>,
    pub(crate) permits: tokio::sync::Semaphore,
}

impl Default for HistoryManager {
    fn default() -> Self {
        Self::new(HistoryLimits::default())
    }
}

impl Drop for HistoryManager {
    fn drop(&mut self) {
        for r in self.recorders.get_mut() {
            r.stop();
        }
    }
}

fn organizes() -> NodeId {
    ReferenceTypeId::Organizes.node_id()
}

impl HistoryManager {
    /// A manager without historised node.
    pub fn new(limits: HistoryLimits) -> Self {
        Self {
            nodes: RwLock::default(),
            recorders: RwLock::default(),
            event_sources: RwLock::default(),
            permits: tokio::sync::Semaphore::new(limits.max_concurrent_requests.clamp(1, 1_000)),
            limits: RwLock::new(limits),
        }
    }

    /// The limits.
    pub fn limits(&self) -> HistoryLimits {
        self.limits.read().clone()
    }

    /// Replaces the limits (call [`publish_capabilities`](Self::publish_capabilities) after).
    pub fn set_limits(&self, limits: HistoryLimits) {
        *self.limits.write() = limits;
    }

    fn node(&self, id: &NodeId) -> Result<Arc<HistoryNode>, StatusCode> {
        self.nodes
            .read()
            .get(id)
            .cloned()
            .ok_or(StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED)
    }

    /// The historised node, after the checks of
    /// [`check_history_access`](AddressSpace::check_history_access) on the node and, for an
    /// Annotations property, on its variable.
    fn check(
        &self,
        space: &AddressSpace,
        ctx: &AccessContext,
        node: &NodeId,
        update: Option<PermissionType>,
    ) -> Result<Arc<HistoryNode>, StatusCode> {
        space.check_history_access(node, ctx, update)?;
        let h = self.node(node)?;
        if let Some(parent) = &h.parent {
            space.check_history_access(parent, ctx, update)?;
        }
        Ok(h)
    }

    /// Default aggregate configuration of a historised variable.
    pub(crate) fn aggregate_options(&self, id: &NodeId) -> Option<AggregateOptions> {
        self.nodes.read().get(id).map(|n| n.aggregate_options)
    }

    /// `true` when the node was installed.
    pub fn is_historised(&self, id: &NodeId) -> bool {
        self.nodes.read().contains_key(id)
    }

    /// Values lost because a storage was too slow or failing.
    pub fn lost_values(&self) -> u64 {
        self.recorders.read().iter().map(|r| r.lost()).sum()
    }

    /// Writes the values still queued to the storages (done by the server shutdown).
    /// Blocking.
    pub fn flush(&self) {
        let recorders = self.recorders.read().clone();
        for r in recorders {
            r.flush();
        }
    }

    /// The recorder of a storage (one per storage).
    fn recorder(&self, storage: &Arc<dyn HistoryStorage>) -> Result<Arc<Recorder>, AddressSpaceError> {
        let mut recorders = self.recorders.write();
        if let Some(r) = recorders.iter().find(|r| Arc::ptr_eq(r.storage(), storage)) {
            return Ok(r.clone());
        }
        let r = Recorder::start(storage.clone())
            .map_err(|e| AddressSpaceError::InvalidArgument(format!("history writer thread: {e}")))?;
        recorders.push(r.clone());
        Ok(r)
    }

    /// Historises a variable (node-opcua `addressSpace.installHistoricalDataNode(node, options)`):
    ///
    /// * records its current value, then every value set by Write or `set_value`;
    /// * sets Historizing and the HistoryRead (HistoryWrite) access level bits;
    /// * adds the `HA Configuration` object (`HasHistoricalConfiguration`) with the aggregate
    ///   configuration and functions, and the `Annotations` property when asked;
    /// * enables the history capabilities of the server.
    ///
    /// Values of a variable bound to a getter change without the server knowing: push them with
    /// `set_value` to have them recorded.
    pub fn install(
        &self,
        space: &mut AddressSpace,
        node: &NodeId,
        mut options: HistoryOptions,
    ) -> Result<(), AddressSpaceError> {
        if !options.annotations {
            options
                .aggregates
                .retain(|a| *a != AggregateType::AnnotationCount);
        }
        options
            .aggregate_options
            .validate()
            .map_err(|_| AddressSpaceError::InvalidArgument("invalid aggregate percentages".into()))?;
        let n = space
            .find_node(node)
            .ok_or_else(|| AddressSpaceError::NodeNotFound(node.clone()))?;
        let v = n
            .as_variable()
            .ok_or_else(|| AddressSpaceError::InvalidNodeClass(node.clone()))?;
        if self.is_historised(node) {
            return Err(AddressSpaceError::InvalidArgument(format!(
                "{node} is already historised"
            )));
        }
        let mut bits = AccessLevelType::HISTORY_READ;
        if options.writable {
            bits |= AccessLevelType::HISTORY_WRITE;
        }
        let mask = AccessLevelType(!(AccessLevelType::HISTORY_READ.0 | AccessLevelType::HISTORY_WRITE.0));
        let access = AccessLevelType((v.access_level.0 & mask.0) | bits.0);
        let user = AccessLevelType((v.user_access_level.0 & mask.0) | bits.0);
        let recorder = self.recorder(&options.storage)?;

        self.add_configuration(space, node, &options)?;
        let annotations = if options.annotations {
            let id = space.namespace(node.namespace).add_variable(VariableOptions {
                browse_name: "0:Annotations".into(),
                property_of: Some(node.clone()),
                data_type: DataTypeId::Annotation.into(),
                access_level: bits | AccessLevelType::CURRENT_READ,
                value: VariableValue::Static(DataValue::default()),
                ..Default::default()
            })?;
            self.nodes.write().insert(
                id.clone(),
                Arc::new(HistoryNode {
                    recorder: recorder.clone(),
                    aggregate_options: options.aggregate_options,
                    aggregates: Vec::new(),
                    annotations: None,
                    parent: Some(node.clone()),
                }),
            );
            Some(id)
        } else {
            None
        };
        self.nodes.write().insert(
            node.clone(),
            Arc::new(HistoryNode {
                recorder: recorder.clone(),
                aggregate_options: options.aggregate_options,
                aggregates: options.aggregates,
                annotations,
                parent: None,
            }),
        );
        space.set_access_levels(node, access, user)?;
        space.set_historizing(node, options.record)?;
        if options.record {
            if let Some(v) = space
                .current_value(node)
                .filter(|v| v.value.as_ref().is_some_and(|v| !v.is_empty()))
            {
                recorder.record(node, &v);
            }
            let id = node.clone();
            space.set_value_observer(node, Some(Arc::new(move |v| recorder.record(&id, v))))?;
        }
        self.publish_capabilities(space);
        Ok(())
    }

    /// Stops historising a variable and removes its history configuration; the stored values
    /// are kept in the storage. Call it before deleting the variable.
    pub fn uninstall(&self, space: &mut AddressSpace, node: &NodeId) -> Result<(), AddressSpaceError> {
        let Some(h) = self.nodes.write().remove(node) else {
            return Err(AddressSpaceError::NodeNotFound(node.clone()));
        };
        if let Some(a) = &h.annotations {
            self.nodes.write().remove(a);
            let _ = space.delete_node(a);
        }
        let Some(n) = space.find_node(node) else {
            return Ok(());
        };
        let configurations: Vec<NodeId> = n
            .forward_targets(ReferenceTypeId::HasHistoricalConfiguration.node_id())
            .cloned()
            .collect();
        if let Some(v) = n.as_variable() {
            let mask = !(AccessLevelType::HISTORY_READ.0 | AccessLevelType::HISTORY_WRITE.0);
            let (access, user) = (
                AccessLevelType(v.access_level.0 & mask),
                AccessLevelType(v.user_access_level.0 & mask),
            );
            space.set_access_levels(node, access, user)?;
            space.set_historizing(node, false)?;
            space.set_value_observer(node, None)?;
        }
        for c in configurations {
            space.delete_node_recursive(&c)?;
        }
        Ok(())
    }

    /// Forgets the nodes that do not exist any more, after clients deleted nodes: a new node with
    /// the same NodeId must not give access to the history. The stored values are kept.
    pub(crate) fn forget_deleted(&self, space: &AddressSpace) {
        self.nodes.write().retain(|id, _| space.contains(id));
        self.event_sources.write().retain(|id, _| space.contains(id));
    }

    /// Registers the event history of a notifier (object or view) and enables
    /// `AccessHistoryEventsCapability`. The caller sets the
    /// [`EVENT_NOTIFIER_HISTORY_READ`] bit of its EventNotifier.
    pub fn set_event_source(
        &self,
        space: &mut AddressSpace,
        node: &NodeId,
        source: Arc<dyn HistoryEventSource>,
    ) -> Result<(), AddressSpaceError> {
        if !space.contains(node) {
            return Err(AddressSpaceError::NodeNotFound(node.clone()));
        }
        self.event_sources.write().insert(node.clone(), source);
        self.publish_capabilities(space);
        Ok(())
    }

    /// `HA Configuration` of a variable.
    fn add_configuration(
        &self,
        space: &mut AddressSpace,
        node: &NodeId,
        options: &HistoryOptions,
    ) -> Result<(), AddressSpaceError> {
        let config = space.instantiate_object(
            &ObjectTypeId::HistoricalDataConfigurationType.node_id(),
            InstantiateOptions {
                browse_name: QualifiedName::new(0, "HA Configuration"),
                namespace: Some(node.namespace),
                optionals: vec!["AggregateFunctions".into(), "ServerTimestampSupported".into()],
                ..Default::default()
            },
        )?;
        space.add_reference(
            node,
            &ReferenceTypeId::HasHistoricalConfiguration.node_id(),
            &config,
            true,
        )?;
        let o = &options.aggregate_options;
        let set = |space: &mut AddressSpace, parent: &NodeId, name: &str, v: Variant| {
            if let Some(id) = space.find_child(parent, &QualifiedName::new(0, name)).cloned() {
                space.set_value(&id, DataValue::new_now(v));
            }
        };
        set(space, &config, "Stepped", Variant::Boolean(o.stepped));
        set(space, &config, "ServerTimestampSupported", Variant::Boolean(true));
        let child =
            |space: &AddressSpace, name| space.find_child(&config, &QualifiedName::new(0, name)).cloned();
        if let Some(a) = child(space, "AggregateConfiguration") {
            for (name, v) in [
                ("TreatUncertainAsBad", Variant::Boolean(o.treat_uncertain_as_bad)),
                ("PercentDataBad", Variant::Byte(o.percent_data_bad)),
                ("PercentDataGood", Variant::Byte(o.percent_data_good)),
                (
                    "UseSlopedExtrapolation",
                    Variant::Boolean(o.use_sloped_extrapolation),
                ),
            ] {
                set(space, &a, name, v);
            }
        }
        if let Some(folder) = child(space, "AggregateFunctions") {
            for a in &options.aggregates {
                space.add_reference(&folder, &organizes(), &a.node_id(), true)?;
            }
        }
        Ok(())
    }

    /// Fills `HistoryServerCapabilities`, the history `OperationLimits` and the
    /// `AggregateFunctions` folders from the limits and the installed nodes. Done by the
    /// server at start and by [`install`](Self::install).
    pub fn publish_capabilities(&self, space: &mut AddressSpace) {
        use VariableId as V;
        let l = self.limits();
        let data = !self.nodes.read().is_empty();
        let events = !self.event_sources.read().is_empty();
        let delete_events = self.event_sources.read().values().any(|s| s.can_delete());
        let u = |n: usize| Variant::UInt32(u32::try_from(n).unwrap_or(u32::MAX));
        let b = Variant::Boolean;
        let entries = [
            (V::HistoryServerCapabilities_AccessHistoryDataCapability, b(data)),
            (
                V::HistoryServerCapabilities_AccessHistoryEventsCapability,
                b(events),
            ),
            (
                V::HistoryServerCapabilities_MaxReturnDataValues,
                u(l.max_return_values),
            ),
            (
                V::HistoryServerCapabilities_MaxReturnEventValues,
                u(l.max_return_events),
            ),
            (V::HistoryServerCapabilities_InsertDataCapability, b(data)),
            (V::HistoryServerCapabilities_ReplaceDataCapability, b(data)),
            (V::HistoryServerCapabilities_UpdateDataCapability, b(data)),
            (V::HistoryServerCapabilities_DeleteRawCapability, b(data)),
            (V::HistoryServerCapabilities_DeleteAtTimeCapability, b(data)),
            (V::HistoryServerCapabilities_InsertAnnotationCapability, b(data)),
            (V::HistoryServerCapabilities_InsertEventCapability, b(false)),
            (V::HistoryServerCapabilities_ReplaceEventCapability, b(false)),
            (V::HistoryServerCapabilities_UpdateEventCapability, b(false)),
            (
                V::HistoryServerCapabilities_DeleteEventCapability,
                b(delete_events),
            ),
            (V::HistoryServerCapabilities_ServerTimestampSupported, b(true)),
            (
                V::Server_ServerCapabilities_MaxHistoryContinuationPoints,
                Variant::UInt16(u16::try_from(l.max_continuation_points).unwrap_or(u16::MAX)),
            ),
            (
                V::Server_ServerCapabilities_OperationLimits_MaxNodesPerHistoryReadData,
                u(l.max_nodes_per_read),
            ),
            (
                V::Server_ServerCapabilities_OperationLimits_MaxNodesPerHistoryReadEvents,
                u(l.max_nodes_per_read),
            ),
            (
                V::Server_ServerCapabilities_OperationLimits_MaxNodesPerHistoryUpdateData,
                u(l.max_nodes_per_update),
            ),
            (
                V::Server_ServerCapabilities_OperationLimits_MaxNodesPerHistoryUpdateEvents,
                u(l.max_nodes_per_update),
            ),
        ];
        for (id, v) in entries {
            let id = id.node_id();
            if space.contains(&id) {
                space.set_value(&id, DataValue::new_now(v));
            }
        }
        // the aggregates are also available to monitored items, without any history
        for (folder, supported) in [
            (ObjectId::Server_ServerCapabilities_AggregateFunctions, true),
            (ObjectId::HistoryServerCapabilities_AggregateFunctions, data),
        ] {
            if supported {
                let folder = folder.node_id();
                // annotations only exist in the history
                let known = |a: &&AggregateType| data || **a != AggregateType::AnnotationCount;
                for a in AggregateType::ALL.iter().filter(known) {
                    let id = a.node_id();
                    if space.contains(&folder) && space.contains(&id) {
                        // both nodes exist
                        let _ = space.add_reference(&folder, &organizes(), &id, true);
                    }
                }
            }
        }
    }
}

/// Checks that an aggregate makes sense for a variable (Part 13 Table 50).
pub(crate) fn check_aggregate(
    space: &AddressSpace,
    node: &NodeId,
    aggregate: AggregateType,
) -> Result<(), StatusCode> {
    if !aggregate.needs_numeric() {
        return Ok(());
    }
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

/// `t` plus `n` ticks, within the range of DateTime.
fn shift(t: DateTime, n: i64) -> DateTime {
    DateTime::from_ticks(t.ticks().saturating_add(n))
}
