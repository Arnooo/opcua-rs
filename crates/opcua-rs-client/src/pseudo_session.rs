//! [`PseudoSession`]: the services shared by a remote [`Session`] and a local view of an
//! address space ([`LocalSession`]), and helpers written once for both (port of
//! node-opcua-pseudo-session).
//!
//! The [`crawler`](crate::crawler), the [`proxy`](crate::proxy) and the alias name functions are
//! generic over this trait: they run against a server or, inside a server, against its own
//! [`AddressSpace`] without any connection.
//!
//! ```no_run
//! use opcua_rs_client::pseudo_session::PseudoSession;
//! use opcua_rs_client::NodeId;
//!
//! async fn describe<S: PseudoSession>(session: &S, method: &NodeId) -> opcua_rs_client::ClientResult<()> {
//!     for a in session.argument_definitions(method).await?.inputs {
//!         println!("{}: {}", a.name, a.data_type);
//!     }
//!     Ok(())
//! }
//! ```

use std::collections::VecDeque;
use std::future::Future;
use std::sync::Arc;

use opcua_rs_address_space::{AccessContext, AddressSpace, MethodContext};
use opcua_rs_types::{
    AggregateConfiguration, Argument, ArrayValues, AttributeId, BinaryEncode, BrowseDescription,
    BrowseDirection, BrowsePath, BrowsePathResult, BrowseResult, BrowseResultMask, ByteString,
    CallMethodRequest, CallMethodResult, DataValue, DateTime, DecodingOptions, NodeId, ReadValueId,
    ReferenceDescription, ReferenceTypeId, StatusCode, TimestampsToReturn, UaStructure, VariableId, Variant,
    VariantTypeId, WriteValue,
};
use parking_lot::{Mutex, RwLock};

use crate::error::{ClientError, ClientResult};
use crate::session::Session;

/// References followed by the helpers for one node, unless told otherwise.
const HELPER_REFERENCES: usize = 10_000;
/// Approximate memory of the answers kept by a helper.
const HELPER_BYTES: usize = 64 * 1024 * 1024;
/// Longest chain of data types followed to the built-in type.
const MAX_TYPE_DEPTH: usize = 64;
/// Arguments accepted in one definition.
const MAX_ARGUMENTS: usize = 1_000;
/// Continuation points kept by a [`LocalSession`].
const LOCAL_CONTINUATION_POINTS: usize = 100;

fn bad(status: StatusCode) -> ClientError {
    ClientError::Status(status)
}

fn first<T>(v: Vec<T>) -> ClientResult<T> {
    v.into_iter()
        .next()
        .ok_or_else(|| bad(StatusCode::BAD_UNEXPECTED_ERROR))
}

/// The references of one node, see [`PseudoSession::browse_all`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BrowsedNode {
    /// Status of the Browse operation.
    pub status: StatusCode,
    /// The references read (possibly some of them only, when the status is bad).
    pub references: Vec<ReferenceDescription>,
    /// Some references were left out: limit reached, or a server that stopped answering.
    pub truncated: bool,
}

/// `Server.ServerCapabilities.OperationLimits`: 0 means that the server gives no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OperationLimits {
    /// MaxNodesPerRead.
    pub max_nodes_per_read: u32,
    /// MaxNodesPerWrite.
    pub max_nodes_per_write: u32,
    /// MaxNodesPerMethodCall.
    pub max_nodes_per_method_call: u32,
    /// MaxNodesPerBrowse.
    pub max_nodes_per_browse: u32,
    /// MaxNodesPerTranslateBrowsePathsToNodeIds.
    pub max_nodes_per_translate_browse_paths: u32,
    /// MaxMonitoredItemsPerCall.
    pub max_monitored_items_per_call: u32,
    /// MaxBrowseContinuationPoints (of the ServerCapabilities), per session.
    pub max_browse_continuation_points: u32,
}

impl OperationLimits {
    /// The batch size to use for a limit: `wanted`, lowered to `limit` when there is one.
    pub fn batch(limit: u32, wanted: usize) -> usize {
        let wanted = wanted.max(1);
        match usize::try_from(limit) {
            Ok(0) | Err(_) => wanted,
            Ok(n) => n.min(wanted),
        }
    }
}

/// Arguments of a method (node-opcua `session.getArgumentDefinition`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MethodArguments {
    /// The `InputArguments` property.
    pub inputs: Vec<Argument>,
    /// The `OutputArguments` property.
    pub outputs: Vec<Argument>,
}

/// The kind of values a data type accepts, see [`PseudoSession::value_type`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValueType {
    /// Values of one built-in type. Enumerations are `Int32`, structures `ExtensionObject`.
    BuiltIn(VariantTypeId),
    /// The abstract type `Number`.
    Number,
    /// The abstract type `Integer`.
    Integer,
    /// The abstract type `UInteger`.
    UInteger,
    /// `BaseDataType`, or a data type the server does not describe.
    Any,
}

impl ValueType {
    /// The value type of a data type of namespace 0 that needs no lookup.
    fn known(data_type: &NodeId) -> Option<Self> {
        let n = data_type.as_ns0_numeric()?;
        Some(match n {
            22 => Self::BuiltIn(VariantTypeId::ExtensionObject),
            24 => Self::Any,
            26 => Self::Number,
            27 => Self::Integer,
            28 => Self::UInteger,
            29 => Self::BuiltIn(VariantTypeId::Int32),
            1..=25 => Self::BuiltIn(u8::try_from(n).ok().and_then(VariantTypeId::from_u8)?),
            _ => return None,
        })
    }

    /// `true` when a value of this built-in type is accepted.
    pub fn accepts(self, t: VariantTypeId) -> bool {
        use VariantTypeId as T;
        let signed = matches!(t, T::SByte | T::Int16 | T::Int32 | T::Int64);
        let unsigned = matches!(t, T::Byte | T::UInt16 | T::UInt32 | T::UInt64);
        match self {
            Self::BuiltIn(b) => b == t,
            Self::Any => true,
            Self::Number => signed || unsigned || matches!(t, T::Float | T::Double),
            Self::Integer => signed,
            Self::UInteger => unsigned,
        }
    }
}

impl std::fmt::Display for ValueType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BuiltIn(t) => write!(f, "{t:?}"),
            other => write!(f, "{other:?}"),
        }
    }
}

/// The historical configuration of a variable (node-opcua `readHistoryServerCapabilities`,
/// `HistoricalDataConfigurationType`). Fields the server does not have are `None`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HistoryConfiguration {
    /// The configuration object.
    pub node_id: NodeId,
    /// The value is held between two values instead of being interpolated.
    pub stepped: Option<bool>,
    /// How the values were computed.
    pub definition: Option<String>,
    /// Longest time between two values (ms).
    pub max_time_interval: Option<f64>,
    /// Shortest time between two values (ms).
    pub min_time_interval: Option<f64>,
    /// Minimum change recorded.
    pub exception_deviation: Option<f64>,
    /// Start of the archive.
    pub start_of_archive: Option<DateTime>,
    /// Start of the part of the archive available without delay.
    pub start_of_online_archive: Option<DateTime>,
    /// Server timestamps are recorded.
    pub server_timestamp_supported: Option<bool>,
    /// Default aggregate configuration.
    pub aggregate_configuration: Option<AggregateConfiguration>,
    /// Aggregate functions of the variable.
    pub aggregate_functions: Vec<NodeId>,
}

fn hierarchy(
    node: &NodeId,
    reference_type: ReferenceTypeId,
    direction: BrowseDirection,
) -> BrowseDescription {
    BrowseDescription {
        node_id: node.clone(),
        browse_direction: direction,
        reference_type_id: reference_type.into(),
        include_subtypes: true,
        node_class_mask: 0,
        result_mask: BrowseResultMask::All.as_i32().unsigned_abs(),
    }
}

/// The scalar of type `T` in a value read without error.
fn scalar<T: for<'a> TryFrom<&'a Variant>>(dv: Option<&DataValue>) -> Option<T> {
    let dv = dv?;
    if dv.status().is_bad() {
        return None;
    }
    T::try_from(dv.value.as_ref()?).ok()
}

/// The structures of an `ExtensionObject[]` value.
pub(crate) fn structures<T: UaStructure>(dv: &DataValue, max: usize) -> ClientResult<Vec<T>> {
    if dv.status().is_bad() {
        return Err(bad(dv.status()));
    }
    let options = DecodingOptions::default();
    match &dv.value {
        None | Some(Variant::Empty) => Ok(Vec::new()),
        Some(Variant::ExtensionObject(eo)) => Ok(vec![eo.decode_inner(&options)?]),
        Some(Variant::Array(a)) => match &a.values {
            ArrayValues::ExtensionObject(v) if v.len() <= max => {
                v.iter().map(|eo| Ok(eo.decode_inner(&options)?)).collect()
            }
            ArrayValues::ExtensionObject(_) => Err(bad(StatusCode::BAD_ENCODING_LIMITS_EXCEEDED)),
            _ => Err(bad(StatusCode::BAD_TYPE_MISMATCH)),
        },
        Some(_) => Err(bad(StatusCode::BAD_TYPE_MISMATCH)),
    }
}

/// What a batch may bring back.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BrowseBounds {
    /// Requested references per response (0: chosen by the server).
    pub page_size: u32,
    /// References kept per node.
    pub max_references: usize,
    /// Approximate memory of the references of the whole batch.
    pub max_bytes: usize,
}

impl BrowseBounds {
    /// For the helpers: `max_references` per node, 64 MiB.
    pub(crate) fn helper(max_references: usize) -> Self {
        Self {
            page_size: 0,
            max_references,
            max_bytes: HELPER_BYTES,
        }
    }
}

/// Approximate memory held by a reference.
pub(crate) fn reference_size(r: &ReferenceDescription) -> usize {
    std::mem::size_of::<ReferenceDescription>().saturating_add(r.byte_len())
}

/// Browses several nodes and follows their continuation points, within `bounds`. A request with
/// too many operations (or a response too large) is split.
pub(crate) async fn browse_batch<S: PseudoSession + ?Sized>(
    session: &S,
    nodes: Vec<BrowseDescription>,
    bounds: BrowseBounds,
) -> ClientResult<Vec<BrowsedNode>> {
    let mut bytes = bounds.max_bytes;
    let mut out = Vec::with_capacity(nodes.len());
    let mut todo = VecDeque::from([nodes]);
    while let Some(mut batch) = todo.pop_front() {
        if batch.is_empty() {
            continue;
        }
        match session.browse_raw(&batch, bounds.page_size).await {
            Ok(results) => {
                if results.len() != batch.len() {
                    return Err(bad(StatusCode::BAD_UNEXPECTED_ERROR));
                }
                out.extend(follow(session, results, bounds.max_references, &mut bytes).await?);
            }
            Err(e) if batch.len() > 1 && is_too_large(e.status_code()) => {
                let second = batch.split_off(batch.len() / 2);
                todo.push_front(second);
                todo.push_front(batch);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// The request may succeed with fewer operations.
pub(crate) fn is_too_large(status: StatusCode) -> bool {
    [
        StatusCode::BAD_TOO_MANY_OPERATIONS,
        StatusCode::BAD_RESPONSE_TOO_LARGE,
        StatusCode::BAD_REQUEST_TOO_LARGE,
        StatusCode::BAD_ENCODING_LIMITS_EXCEEDED,
    ]
    .contains(&status.code())
}

async fn follow<S: PseudoSession + ?Sized>(
    session: &S,
    results: Vec<BrowseResult>,
    max_references: usize,
    bytes: &mut usize,
) -> ClientResult<Vec<BrowsedNode>> {
    let mut nodes = vec![BrowsedNode::default(); results.len()];
    let mut pending: Vec<usize> = (0..results.len()).collect();
    let mut results = results;
    loop {
        let mut next: Vec<(usize, ByteString)> = Vec::new();
        let mut release: Vec<ByteString> = Vec::new();
        for (index, r) in pending.iter().zip(results) {
            let Some(node) = nodes.get_mut(*index) else {
                continue;
            };
            let has_point = !r.continuation_point.as_bytes().is_empty();
            node.status = r.status_code;
            if r.status_code.is_bad() {
                node.truncated |= !node.references.is_empty();
                if has_point {
                    release.push(r.continuation_point);
                }
                continue;
            }
            let page = r.references.unwrap_or_default();
            // a hostile server could send empty pages with a continuation point for ever
            let progress = !page.is_empty();
            for reference in page {
                let size = reference_size(&reference);
                if node.references.len() >= max_references || size > *bytes {
                    node.truncated = true;
                    break;
                }
                *bytes -= size;
                node.references.push(reference);
            }
            if !has_point {
                continue;
            }
            if progress && !node.truncated && node.references.len() < max_references {
                next.push((*index, r.continuation_point));
            } else {
                node.truncated = true;
                release.push(r.continuation_point);
            }
        }
        if !release.is_empty() {
            let _ = session.browse_next(&release, true).await;
        }
        if next.is_empty() {
            return Ok(nodes);
        }
        let points: Vec<ByteString>;
        (pending, points) = next.into_iter().unzip();
        results = match session.browse_next(&points, false).await {
            Ok(r) if r.len() == points.len() => r,
            r => {
                if r.as_ref().err().is_none_or(|e| !e.is_connection_error()) {
                    let _ = session.browse_next(&points, true).await;
                }
                return Err(r.err().unwrap_or_else(|| bad(StatusCode::BAD_UNEXPECTED_ERROR)));
            }
        };
    }
}

/// The services of a session that also make sense on a local address space, and helpers built on
/// them. Implemented by [`Session`] and [`LocalSession`].
///
/// The methods with the name of a method of [`Session`] do the same thing. Everything received is
/// treated as untrusted: the helpers bound the number of references, arguments and types they
/// follow.
pub trait PseudoSession: Send + Sync {
    /// Read service, one value per node, in order.
    fn read(&self, nodes: &[ReadValueId]) -> impl Future<Output = ClientResult<Vec<DataValue>>> + Send;

    /// Write service, one status per value, in order.
    fn write(&self, values: &[WriteValue]) -> impl Future<Output = ClientResult<Vec<StatusCode>>> + Send;

    /// Browse service, one result per node, without following the continuation points.
    fn browse_raw(
        &self,
        nodes: &[BrowseDescription],
        requested_max_references_per_node: u32,
    ) -> impl Future<Output = ClientResult<Vec<BrowseResult>>> + Send;

    /// BrowseNext service.
    fn browse_next(
        &self,
        continuation_points: &[ByteString],
        release: bool,
    ) -> impl Future<Output = ClientResult<Vec<BrowseResult>>> + Send;

    /// TranslateBrowsePathsToNodeIds service, one result per path.
    fn translate_browse_paths(
        &self,
        paths: &[BrowsePath],
    ) -> impl Future<Output = ClientResult<Vec<BrowsePathResult>>> + Send;

    /// Call service, one result per method.
    fn call_raw(
        &self,
        methods: &[CallMethodRequest],
    ) -> impl Future<Output = ClientResult<Vec<CallMethodResult>>> + Send;

    /// Browses several nodes to the end (node-opcua `browseAll`), at most `max_references` per
    /// node. One result per node, in order, each with its own status.
    fn browse_all(
        &self,
        nodes: &[BrowseDescription],
        max_references: usize,
    ) -> impl Future<Output = ClientResult<Vec<BrowsedNode>>> + Send {
        let nodes = nodes.to_vec();
        async move { browse_batch(self, nodes, BrowseBounds::helper(max_references)).await }
    }

    /// The nodes referenced by `node` with `reference_type` or its subtypes, forward. A bad
    /// status is an error.
    fn references_of(
        &self,
        node: &NodeId,
        reference_type: ReferenceTypeId,
    ) -> impl Future<Output = ClientResult<Vec<ReferenceDescription>>> + Send {
        let description = hierarchy(node, reference_type, BrowseDirection::Forward);
        async move {
            let r =
                first(browse_batch(self, vec![description], BrowseBounds::helper(HELPER_REFERENCES)).await?)?;
            if r.status.is_bad() {
                return Err(bad(r.status));
            }
            Ok(r.references)
        }
    }

    /// Every attribute the node has (node-opcua `readAllAttributes`): those answered
    /// `BadAttributeIdInvalid` are left out, the others keep their status.
    fn read_all_attributes(
        &self,
        node: &NodeId,
    ) -> impl Future<Output = ClientResult<Vec<(AttributeId, DataValue)>>> + Send {
        let ids = AttributeId::ALL;
        let nodes: Vec<ReadValueId> = ids.iter().map(|a| ReadValueId::new(node.clone(), *a)).collect();
        async move {
            // a malformed value does not hide the other attributes
            let values = crate::crawler::read_batch(self, nodes, 64, HELPER_BYTES).await?;
            if values
                .first()
                .is_some_and(|v| v.status() == StatusCode::BAD_NODE_ID_UNKNOWN)
            {
                return Err(bad(StatusCode::BAD_NODE_ID_UNKNOWN));
            }
            Ok(ids
                .iter()
                .copied()
                .zip(values)
                .filter(|(_, v)| v.status().code() != StatusCode::BAD_ATTRIBUTE_ID_INVALID)
                .collect())
        }
    }

    /// Reads `Server.ServerCapabilities.OperationLimits` (node-opcua `readOperationLimits`).
    /// Limits the server does not publish are 0.
    fn operation_limits(&self) -> impl Future<Output = ClientResult<OperationLimits>> + Send {
        use VariableId as V;
        let nodes: Vec<ReadValueId> = [
            V::Server_ServerCapabilities_OperationLimits_MaxNodesPerRead,
            V::Server_ServerCapabilities_OperationLimits_MaxNodesPerWrite,
            V::Server_ServerCapabilities_OperationLimits_MaxNodesPerMethodCall,
            V::Server_ServerCapabilities_OperationLimits_MaxNodesPerBrowse,
            V::Server_ServerCapabilities_OperationLimits_MaxNodesPerTranslateBrowsePathsToNodeIds,
            V::Server_ServerCapabilities_OperationLimits_MaxMonitoredItemsPerCall,
            V::Server_ServerCapabilities_MaxBrowseContinuationPoints,
        ]
        .into_iter()
        .map(ReadValueId::value_of)
        .collect();
        async move {
            let values = match self.read(&nodes).await {
                // a limit below the number of limits
                Err(e) if is_too_large(e.status_code()) => {
                    let mut values = Vec::with_capacity(nodes.len());
                    for n in &nodes {
                        values.extend(self.read(std::slice::from_ref(n)).await?);
                    }
                    values
                }
                r => r?,
            };
            let u = |i: usize| scalar::<u32>(values.get(i)).unwrap_or(0);
            Ok(OperationLimits {
                max_nodes_per_read: u(0),
                max_nodes_per_write: u(1),
                max_nodes_per_method_call: u(2),
                max_nodes_per_browse: u(3),
                max_nodes_per_translate_browse_paths: u(4),
                max_monitored_items_per_call: u(5),
                max_browse_continuation_points: scalar::<u16>(values.get(6)).map_or(0, u32::from),
            })
        }
    }

    /// The input and output arguments of a method (node-opcua `getArgumentDefinition`).
    fn argument_definitions(
        &self,
        method: &NodeId,
    ) -> impl Future<Output = ClientResult<MethodArguments>> + Send {
        let method = method.clone();
        async move {
            let properties = self.references_of(&method, ReferenceTypeId::HasProperty).await?;
            let find = |name: &str| {
                properties
                    .iter()
                    .find(|r| r.browse_name.namespace_index == 0 && r.browse_name.name.as_str() == name)
                    .map(|r| r.node_id.node_id.clone())
            };
            let mut out = MethodArguments::default();
            for (name, target) in [
                ("InputArguments", &mut out.inputs),
                ("OutputArguments", &mut out.outputs),
            ] {
                if let Some(id) = find(name) {
                    let dv = first(self.read(&[ReadValueId::value_of(id)]).await?)?;
                    *target = structures(&dv, MAX_ARGUMENTS)?;
                }
            }
            Ok(out)
        }
    }

    /// The NodeId of the method `name` of an object (node-opcua `findMethodId`): among its
    /// components, else those of its type and supertypes.
    fn find_method(&self, object: &NodeId, name: &str) -> impl Future<Output = ClientResult<NodeId>> + Send {
        let (object, name) = (object.clone(), name.to_owned());
        async move {
            let mut current = object;
            let mut typed = false;
            for _ in 0..MAX_TYPE_DEPTH {
                let children = self
                    .references_of(&current, ReferenceTypeId::HasComponent)
                    .await?;
                let methods = children
                    .iter()
                    .filter(|r| r.node_class == opcua_rs_types::NodeClass::Method);
                if let Some(id) = crate::proxy::select_child(methods, &name)? {
                    return Ok(id.node_id.node_id.clone());
                }
                let (reference, direction) = if typed {
                    (ReferenceTypeId::HasSubtype, BrowseDirection::Inverse)
                } else {
                    (ReferenceTypeId::HasTypeDefinition, BrowseDirection::Forward)
                };
                typed = true;
                let up = first(
                    browse_batch(
                        self,
                        vec![hierarchy(&current, reference, direction)],
                        BrowseBounds::helper(10),
                    )
                    .await?,
                )?;
                match up.references.into_iter().next() {
                    Some(r) => current = r.node_id.node_id,
                    None => break,
                }
            }
            Err(bad(StatusCode::BAD_METHOD_INVALID))
        }
    }

    /// The kind of values of a data type (node-opcua `findBasicDataType`): follows the
    /// supertypes up to a type of the standard.
    fn value_type(&self, data_type: &NodeId) -> impl Future<Output = ClientResult<ValueType>> + Send {
        let mut current = data_type.clone();
        async move {
            for _ in 0..MAX_TYPE_DEPTH {
                if let Some(t) = ValueType::known(&current) {
                    return Ok(t);
                }
                let up = hierarchy(&current, ReferenceTypeId::HasSubtype, BrowseDirection::Inverse);
                let up = first(browse_batch(self, vec![up], BrowseBounds::helper(10)).await?)?;
                match up.references.into_iter().next() {
                    Some(r) => current = r.node_id.node_id,
                    None => break,
                }
            }
            Ok(ValueType::Any)
        }
    }

    /// The historical configuration of a variable (`HasHistoricalConfiguration`), `None` when it
    /// has none.
    fn history_configuration(
        &self,
        variable: &NodeId,
    ) -> impl Future<Output = ClientResult<Option<HistoryConfiguration>>> + Send {
        let variable = variable.clone();
        async move {
            let Some(config) = self
                .references_of(&variable, ReferenceTypeId::HasHistoricalConfiguration)
                .await?
                .into_iter()
                .next()
            else {
                return Ok(None);
            };
            let config = config.node_id.node_id;
            let children = self.references_of(&config, ReferenceTypeId::Aggregates).await?;
            let named = |list: &[ReferenceDescription], name: &str| {
                list.iter()
                    .find(|r| r.browse_name.namespace_index == 0 && r.browse_name.name.as_str() == name)
                    .map(|r| r.node_id.node_id.clone())
            };
            const FIELDS: [&str; 8] = [
                "Stepped",
                "Definition",
                "MaxTimeInterval",
                "MinTimeInterval",
                "ExceptionDeviation",
                "StartOfArchive",
                "StartOfOnlineArchive",
                "ServerTimestampSupported",
            ];
            const AGGREGATE: [&str; 4] = [
                "TreatUncertainAsBad",
                "PercentDataBad",
                "PercentDataGood",
                "UseSlopedExtrapolation",
            ];
            let aggregate = match named(&children, "AggregateConfiguration") {
                Some(id) => self.references_of(&id, ReferenceTypeId::HasProperty).await?,
                None => Vec::new(),
            };
            // a null NodeId (missing property) gives a bad status, read as `None`
            let nodes: Vec<ReadValueId> = FIELDS
                .iter()
                .map(|n| named(&children, n))
                .chain(AGGREGATE.iter().map(|n| named(&aggregate, n)))
                .map(|id| ReadValueId::value_of(id.unwrap_or_default()))
                .collect();
            let v = self.read(&nodes).await?;
            let aggregate_configuration = (!aggregate.is_empty()).then(|| AggregateConfiguration {
                use_server_capabilities_defaults: false,
                treat_uncertain_as_bad: scalar(v.get(8)).unwrap_or(true),
                percent_data_bad: scalar(v.get(9)).unwrap_or(100),
                percent_data_good: scalar(v.get(10)).unwrap_or(100),
                use_sloped_extrapolation: scalar(v.get(11)).unwrap_or(false),
            });
            let aggregate_functions = match named(&children, "AggregateFunctions") {
                Some(folder) => self
                    .references_of(&folder, ReferenceTypeId::Organizes)
                    .await?
                    .into_iter()
                    .map(|r| r.node_id.node_id)
                    .collect(),
                None => Vec::new(),
            };
            Ok(Some(HistoryConfiguration {
                node_id: config,
                stepped: scalar(v.first()),
                definition: scalar(v.get(1)),
                max_time_interval: scalar(v.get(2)),
                min_time_interval: scalar(v.get(3)),
                exception_deviation: scalar(v.get(4)),
                start_of_archive: scalar(v.get(5)),
                start_of_online_archive: scalar(v.get(6)),
                server_timestamp_supported: scalar(v.get(7)),
                aggregate_configuration,
                aggregate_functions,
            }))
        }
    }
}

impl PseudoSession for Session {
    async fn read(&self, nodes: &[ReadValueId]) -> ClientResult<Vec<DataValue>> {
        Session::read(self, nodes).await
    }

    async fn write(&self, values: &[WriteValue]) -> ClientResult<Vec<StatusCode>> {
        Session::write(self, values).await
    }

    async fn browse_raw(&self, nodes: &[BrowseDescription], max: u32) -> ClientResult<Vec<BrowseResult>> {
        Session::browse_raw(self, nodes, max).await
    }

    async fn browse_next(&self, points: &[ByteString], release: bool) -> ClientResult<Vec<BrowseResult>> {
        Session::browse_next(self, points, release).await
    }

    async fn translate_browse_paths(&self, paths: &[BrowsePath]) -> ClientResult<Vec<BrowsePathResult>> {
        Session::translate_browse_paths(self, paths).await
    }

    async fn call_raw(&self, methods: &[CallMethodRequest]) -> ClientResult<Vec<CallMethodResult>> {
        Session::call_raw(self, methods).await
    }
}

#[derive(Debug, Default)]
struct LocalPoints {
    next: u64,
    /// (id, page size, remaining references)
    points: VecDeque<(u64, usize, VecDeque<ReferenceDescription>)>,
}

/// A local view of an [`AddressSpace`] with the rights of a user (node-opcua `PseudoSession`):
/// the services run directly on the address space, with the same access checks as those of a
/// server.
///
/// ```
/// use std::sync::Arc;
/// use opcua_rs_address_space::{AccessContext, AddressSpace};
/// use opcua_rs_client::{LocalSession, PseudoSession, ObjectId};
/// use opcua_rs_types::ReferenceTypeId;
/// use parking_lot::RwLock;
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let space = Arc::new(RwLock::new(AddressSpace::new_standard()?));
/// let session = LocalSession::new(space, AccessContext::anonymous());
/// let children = session.references_of(&ObjectId::ObjectsFolder.into(), ReferenceTypeId::Organizes).await?;
/// assert!(children.iter().any(|r| r.browse_name.name.as_str() == "Server"));
/// # Ok(()) }
/// ```
///
/// Differences with a server: the methods implemented by the services themselves
/// (`GetMonitoredItems`, `ResendData`, `ConditionRefresh`) are not available, and there is no
/// limit on the number of operations. The methods run on the blocking threads of tokio. Do not
/// hold a lock of the address space across the calls.
#[derive(Debug, Clone)]
pub struct LocalSession {
    space: Arc<RwLock<AddressSpace>>,
    access: AccessContext,
    points: Arc<Mutex<LocalPoints>>,
}

impl LocalSession {
    /// A view of `space` with the rights of `access`.
    pub fn new(space: Arc<RwLock<AddressSpace>>, access: AccessContext) -> Self {
        Self {
            space,
            access,
            points: Arc::default(),
        }
    }

    /// The address space.
    pub fn address_space(&self) -> &Arc<RwLock<AddressSpace>> {
        &self.space
    }

    fn page(&self, references: Vec<ReferenceDescription>, max: usize) -> BrowseResult {
        let mut rest = VecDeque::from(references);
        if max == 0 || rest.len() <= max {
            return BrowseResult {
                references: Some(rest.into()),
                ..Default::default()
            };
        }
        let page: Vec<_> = rest.drain(..max).collect();
        let mut p = self.points.lock();
        p.next = p.next.wrapping_add(1);
        let id = p.next;
        while p.points.len() >= LOCAL_CONTINUATION_POINTS {
            p.points.pop_front();
        }
        p.points.push_back((id, max, rest));
        BrowseResult {
            continuation_point: ByteString::from(id.to_le_bytes().to_vec()),
            references: Some(page),
            ..Default::default()
        }
    }

    async fn call_one(&self, m: &CallMethodRequest) -> CallMethodResult {
        let failed = |status_code| CallMethodResult {
            status_code,
            ..Default::default()
        };
        let args = m.input_arguments.clone().unwrap_or_default();
        let n = args.len();
        let handler = {
            let space = self.space.read();
            let (handler, inputs, _) =
                match space.method_handler_for(&m.object_id, &m.method_id, &self.access) {
                    Ok(h) => h,
                    Err(s) => return failed(s),
                };
            if n < inputs.len() {
                return failed(StatusCode::BAD_ARGUMENTS_MISSING);
            }
            if n > inputs.len() {
                return failed(StatusCode::BAD_TOO_MANY_ARGUMENTS);
            }
            let results: Vec<StatusCode> = inputs
                .iter()
                .zip(&args)
                .map(|(a, v)| space.check_value(&a.data_type, a.value_rank, a.array_dimensions.as_deref(), v))
                .collect();
            if results.iter().any(StatusCode::is_bad) {
                return CallMethodResult {
                    input_argument_results: Some(results),
                    ..failed(StatusCode::BAD_INVALID_ARGUMENT)
                };
            }
            handler
        };
        let ctx = MethodContext::new(m.object_id.clone(), m.method_id.clone(), &self.access);
        match tokio::task::spawn_blocking(move || handler(&ctx, args)).await {
            Ok(Ok(outputs)) => CallMethodResult {
                status_code: StatusCode::GOOD,
                input_argument_results: Some(vec![StatusCode::GOOD; n]),
                input_argument_diagnostic_infos: None,
                output_arguments: Some(outputs),
            },
            Ok(Err(s)) => failed(s),
            Err(_) => failed(StatusCode::BAD_INTERNAL_ERROR),
        }
    }
}

impl PseudoSession for LocalSession {
    async fn read(&self, nodes: &[ReadValueId]) -> ClientResult<Vec<DataValue>> {
        let space = self.space.read();
        Ok(nodes
            .iter()
            .map(|n| match AttributeId::try_from(n.attribute_id) {
                Ok(attribute) => space.read(
                    &n.node_id,
                    attribute,
                    (!n.index_range.as_str().is_empty()).then_some(&n.index_range),
                    &n.data_encoding,
                    TimestampsToReturn::Both,
                    0.0,
                    &self.access,
                ),
                Err(_) => DataValue::from_status(StatusCode::BAD_ATTRIBUTE_ID_INVALID),
            })
            .collect())
    }

    async fn write(&self, values: &[WriteValue]) -> ClientResult<Vec<StatusCode>> {
        let mut space = self.space.write();
        Ok(values
            .iter()
            .map(|w| match AttributeId::try_from(w.attribute_id) {
                Ok(attribute) => space.write(
                    &w.node_id,
                    attribute,
                    (!w.index_range.as_str().is_empty()).then_some(&w.index_range),
                    &w.value,
                    &self.access,
                ),
                Err(_) => StatusCode::BAD_ATTRIBUTE_ID_INVALID,
            })
            .collect())
    }

    async fn browse_raw(&self, nodes: &[BrowseDescription], max: u32) -> ClientResult<Vec<BrowseResult>> {
        let max = usize::try_from(max).unwrap_or(usize::MAX);
        let space = self.space.read();
        Ok(nodes
            .iter()
            .map(|d| match space.browse(d, &self.access) {
                Ok(references) => self.page(references, max),
                Err(status_code) => BrowseResult {
                    status_code,
                    ..Default::default()
                },
            })
            .collect())
    }

    async fn browse_next(&self, points: &[ByteString], release: bool) -> ClientResult<Vec<BrowseResult>> {
        Ok(points
            .iter()
            .map(|cp| {
                let taken = {
                    let mut p = self.points.lock();
                    let at = p
                        .points
                        .iter()
                        .position(|(id, ..)| id.to_le_bytes().as_slice() == cp.as_bytes());
                    at.and_then(|i| p.points.remove(i))
                };
                match taken {
                    Some(_) if release => BrowseResult::default(),
                    Some((_, max, rest)) => self.page(rest.into(), max),
                    None => BrowseResult {
                        status_code: StatusCode::BAD_CONTINUATION_POINT_INVALID,
                        ..Default::default()
                    },
                }
            })
            .collect())
    }

    async fn translate_browse_paths(&self, paths: &[BrowsePath]) -> ClientResult<Vec<BrowsePathResult>> {
        let space = self.space.read();
        Ok(paths
            .iter()
            .map(|p| space.translate_browse_path_for(p, &self.access))
            .collect())
    }

    async fn call_raw(&self, methods: &[CallMethodRequest]) -> ClientResult<Vec<CallMethodResult>> {
        let mut out = Vec::with_capacity(methods.len());
        for m in methods {
            out.push(self.call_one(m).await);
        }
        Ok(out)
    }
}
