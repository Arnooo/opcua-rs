//! Nodes, references and value bindings (port of node-opcua `BaseNode`, `UAObject`,
//! `UAVariable`, `UAMethod`, `UAObjectType`, `UAVariableType`, `UAReferenceType`,
//! `UADataType`, `UAView`).

use std::fmt;
use std::sync::Arc;

use opcua_rs_types::{
    AccessLevelType, Argument, DataValue, ExtensionObject, LocalizedText, NodeClass, NodeId, QualifiedName,
    StatusCode, Variant,
};

use crate::session_scope::SessionScope;

/// Read-through value binding (node-opcua `value: { get: () => new Variant(...) }`).
///
/// Called while the caller holds the address space lock: keep it fast, never block and
/// never try to lock the address space from inside it.
pub type ValueGetter = Arc<dyn Fn() -> DataValue + Send + Sync>;

/// Value computed for the user reading it (`UserWritable`...), see
/// [`AddressSpace::bind_user_value`](crate::AddressSpace::bind_user_value). Same constraints as
/// [`ValueGetter`].
pub type UserValueGetter = Arc<dyn Fn(&AccessContext) -> DataValue + Send + Sync>;

/// Write-through value binding (node-opcua `value: { set: (variant) => StatusCodes.Good }`).
///
/// Receives the value already checked against the variable data type, value rank and
/// access level. Same constraints as [`ValueGetter`].
pub type ValueSetter = Arc<dyn Fn(&DataValue) -> StatusCode + Send + Sync>;

/// Implementation of a method (node-opcua `method.bindMethod(async (inputArguments, context) => ...)`).
///
/// [`AddressSpace::method_handler`](crate::AddressSpace::method_handler) returns a clone of
/// the handler so that the server can release the address space lock before calling it.
pub type MethodHandler =
    Arc<dyn Fn(&MethodContext, Vec<Variant>) -> Result<Vec<Variant>, StatusCode> + Send + Sync>;

/// Identity of the caller of a service, used for user access levels and user executable
/// flags.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessContext {
    /// The session user is an administrator: user access levels / write masks are the plain
    /// access levels / write masks of the node.
    pub user_is_admin: bool,
    /// The user name of the session, if authenticated with a user name.
    pub user_name: Option<String>,
    /// The roles of the session, resolved by the server at ActivateSession
    /// ([`AddressSpace::roles_for_session`](crate::AddressSpace::roles_for_session)). `None`:
    /// the roles are derived from the user name and the administrator flag.
    pub roles: Option<Arc<[NodeId]>>,
    /// Protection of the secure channel the request came through, checked against the
    /// AccessRestrictions of the nodes. `None` for calls made by the server application
    /// itself: AccessRestrictions are then not checked.
    pub channel: Option<ChannelProtection>,
}

/// Protection of the messages of a secure channel (Part 3 §8.56 AccessRestrictionsType).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChannelProtection {
    /// Messages are signed (modes Sign and SignAndEncrypt).
    pub signed: bool,
    /// Messages are encrypted (mode SignAndEncrypt).
    pub encrypted: bool,
}

impl AccessContext {
    /// An anonymous, non-administrator user.
    pub fn anonymous() -> Self {
        Self::default()
    }

    /// An administrator (full access, within the node access levels).
    pub fn admin() -> Self {
        Self {
            user_is_admin: true,
            ..Self::default()
        }
    }

    /// This context with the session roles resolved by the server.
    pub fn with_roles(mut self, roles: Vec<NodeId>) -> Self {
        self.roles = Some(roles.into());
        self
    }

    /// This context for requests received through a channel with this protection.
    pub fn with_channel(mut self, channel: ChannelProtection) -> Self {
        self.channel = Some(channel);
        self
    }
}

/// Context passed to a [`MethodHandler`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MethodContext {
    /// The object (or object type) on which the method is called.
    pub object_id: NodeId,
    /// The method node.
    pub method_id: NodeId,
    /// The caller is an administrator.
    pub user_is_admin: bool,
    /// The user name of the session, if any.
    pub user_name: Option<String>,
    /// The roles of the session (see [`AccessContext::roles`]).
    pub roles: Option<Arc<[NodeId]>>,
    /// Protection of the channel of the caller (see [`AccessContext::channel`]).
    pub channel: Option<ChannelProtection>,
    /// The calling session; `None` for calls made by the server application itself.
    pub session: Option<SessionScope>,
}

impl MethodContext {
    /// A method context for `object_id.method_id` called by `ctx`.
    pub fn new(object_id: NodeId, method_id: NodeId, ctx: &AccessContext) -> Self {
        Self {
            object_id,
            method_id,
            user_is_admin: ctx.user_is_admin,
            user_name: ctx.user_name.clone(),
            roles: ctx.roles.clone(),
            channel: ctx.channel,
            session: None,
        }
    }

    /// This context for a call made by `session`.
    pub fn with_session(mut self, session: SessionScope) -> Self {
        self.session = Some(session);
        self
    }

    /// The access context of the caller, for permission checks made by a method handler.
    pub fn access_context(&self) -> AccessContext {
        AccessContext {
            user_is_admin: self.user_is_admin,
            user_name: self.user_name.clone(),
            roles: self.roles.clone(),
            channel: self.channel,
        }
    }
}

/// A reference stored on a node. Every reference between two nodes of the address space is
/// stored twice: forward on the source node and inverse on the target node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// The reference type (`HasComponent`, `Organizes`...).
    pub reference_type: NodeId,
    /// `true` when this node is the source of the reference.
    pub is_forward: bool,
    /// The other end of the reference.
    pub target: NodeId,
}

/// The value of a variable: a stored value, or callbacks.
#[derive(Clone)]
pub enum VariableValue {
    /// A stored value, updated by Write (when writable) and [`set_value`](crate::AddressSpace::set_value).
    Static(DataValue),
    /// A value computed on each read and written through a setter.
    Bound {
        /// Called on every read.
        get: ValueGetter,
        /// Called on writes; `None` makes the value read-only (BadNotWritable).
        set: Option<ValueSetter>,
    },
}

impl Default for VariableValue {
    fn default() -> Self {
        Self::Static(DataValue::default())
    }
}

impl fmt::Debug for VariableValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(v) => f.debug_tuple("Static").field(v).finish(),
            Self::Bound { set, .. } => f
                .debug_struct("Bound")
                .field("get", &"<fn>")
                .field("set", &set.as_ref().map(|_| "<fn>"))
                .finish(),
        }
    }
}

impl From<DataValue> for VariableValue {
    fn from(v: DataValue) -> Self {
        Self::Static(v)
    }
}

impl From<Variant> for VariableValue {
    fn from(v: Variant) -> Self {
        Self::Static(DataValue::new(v))
    }
}

/// Attributes of an Object node.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ObjectAttributes {
    /// EventNotifier (bit mask).
    pub event_notifier: u8,
}

/// Attributes of a Variable node.
#[derive(Debug, Clone)]
pub struct VariableAttributes {
    /// The value.
    pub value: VariableValue,
    /// DataType.
    pub data_type: NodeId,
    /// ValueRank (-3..n).
    pub value_rank: i32,
    /// ArrayDimensions.
    pub array_dimensions: Option<Vec<u32>>,
    /// AccessLevel (also the user access level of administrators).
    pub access_level: AccessLevelType,
    /// UserAccessLevel of non-administrator users (always masked by `access_level`).
    pub user_access_level: AccessLevelType,
    /// MinimumSamplingInterval in ms.
    pub minimum_sampling_interval: f64,
    /// Historizing.
    pub historizing: bool,
}

/// Attributes of a Method node.
#[derive(Clone)]
pub struct MethodAttributes {
    /// Executable.
    pub executable: bool,
    /// UserExecutable (for non-administrators; masked by `executable`).
    pub user_executable: bool,
    /// The implementation, if bound.
    pub handler: Option<MethodHandler>,
}

impl fmt::Debug for MethodAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MethodAttributes")
            .field("executable", &self.executable)
            .field("user_executable", &self.user_executable)
            .field("handler", &self.handler.as_ref().map(|_| "<fn>"))
            .finish()
    }
}

/// Attributes of an ObjectType node.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ObjectTypeAttributes {
    /// IsAbstract.
    pub is_abstract: bool,
}

/// Attributes of a VariableType node.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VariableTypeAttributes {
    /// Default value (`value: None` when there is none).
    pub value: DataValue,
    /// DataType.
    pub data_type: NodeId,
    /// ValueRank.
    pub value_rank: i32,
    /// ArrayDimensions.
    pub array_dimensions: Option<Vec<u32>>,
    /// IsAbstract.
    pub is_abstract: bool,
}

/// Attributes of a ReferenceType node.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReferenceTypeAttributes {
    /// IsAbstract.
    pub is_abstract: bool,
    /// Symmetric.
    pub symmetric: bool,
    /// InverseName.
    pub inverse_name: Option<LocalizedText>,
}

/// Attributes of a DataType node.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DataTypeAttributes {
    /// IsAbstract.
    pub is_abstract: bool,
    /// DataTypeDefinition: an extension object holding a `StructureDefinition` or an
    /// `EnumDefinition` (all fields, including inherited ones).
    pub definition: Option<ExtensionObject>,
}

/// Attributes of a View node.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ViewAttributes {
    /// ContainsNoLoops.
    pub contains_no_loops: bool,
    /// EventNotifier.
    pub event_notifier: u8,
}

/// Node class specific attributes.
#[derive(Debug, Clone)]
pub enum NodeKind {
    /// Object.
    Object(ObjectAttributes),
    /// Variable.
    Variable(VariableAttributes),
    /// Method.
    Method(MethodAttributes),
    /// ObjectType.
    ObjectType(ObjectTypeAttributes),
    /// VariableType.
    VariableType(VariableTypeAttributes),
    /// ReferenceType.
    ReferenceType(ReferenceTypeAttributes),
    /// DataType.
    DataType(DataTypeAttributes),
    /// View.
    View(ViewAttributes),
}

impl NodeKind {
    /// The node class.
    pub fn node_class(&self) -> NodeClass {
        match self {
            Self::Object(_) => NodeClass::Object,
            Self::Variable(_) => NodeClass::Variable,
            Self::Method(_) => NodeClass::Method,
            Self::ObjectType(_) => NodeClass::ObjectType,
            Self::VariableType(_) => NodeClass::VariableType,
            Self::ReferenceType(_) => NodeClass::ReferenceType,
            Self::DataType(_) => NodeClass::DataType,
            Self::View(_) => NodeClass::View,
        }
    }
}

/// A node of the address space.
#[derive(Debug, Clone)]
pub struct Node {
    /// NodeId.
    pub node_id: NodeId,
    /// BrowseName.
    pub browse_name: QualifiedName,
    /// DisplayName.
    pub display_name: LocalizedText,
    /// Description (null text when absent).
    pub description: LocalizedText,
    /// WriteMask (Part 3 `AttributeWriteMask` bits).
    pub write_mask: u32,
    /// UserWriteMask for non-administrators (masked by `write_mask`).
    pub user_write_mask: u32,
    /// References, in insertion order (browse results follow this order).
    pub references: Vec<Reference>,
    /// Node class specific attributes.
    pub kind: NodeKind,
}

impl Node {
    /// A node with no references.
    pub fn new(
        node_id: NodeId,
        browse_name: QualifiedName,
        display_name: LocalizedText,
        kind: NodeKind,
    ) -> Self {
        Self {
            node_id,
            browse_name,
            display_name,
            description: LocalizedText::default(),
            write_mask: 0,
            user_write_mask: 0,
            references: Vec::new(),
            kind,
        }
    }

    /// The node class.
    pub fn node_class(&self) -> NodeClass {
        self.kind.node_class()
    }

    /// Target of the first forward `HasTypeDefinition` reference.
    pub fn type_definition(&self) -> Option<&NodeId> {
        self.forward_targets(crate::ids::HAS_TYPE_DEFINITION).next()
    }

    /// Targets of the forward references of exactly `reference_type` (no subtypes).
    pub fn forward_targets(&self, reference_type: NodeId) -> impl Iterator<Item = &NodeId> + '_ {
        self.references
            .iter()
            .filter(move |r| r.is_forward && r.reference_type == reference_type)
            .map(|r| &r.target)
    }

    /// Targets of the inverse references of exactly `reference_type` (no subtypes).
    pub fn inverse_targets(&self, reference_type: NodeId) -> impl Iterator<Item = &NodeId> + '_ {
        self.references
            .iter()
            .filter(move |r| !r.is_forward && r.reference_type == reference_type)
            .map(|r| &r.target)
    }

    /// The variable attributes, if this is a Variable.
    pub fn as_variable(&self) -> Option<&VariableAttributes> {
        match &self.kind {
            NodeKind::Variable(v) => Some(v),
            _ => None,
        }
    }

    /// The method attributes, if this is a Method.
    pub fn as_method(&self) -> Option<&MethodAttributes> {
        match &self.kind {
            NodeKind::Method(m) => Some(m),
            _ => None,
        }
    }

    /// The data type attributes, if this is a DataType.
    pub fn as_data_type(&self) -> Option<&DataTypeAttributes> {
        match &self.kind {
            NodeKind::DataType(d) => Some(d),
            _ => None,
        }
    }

    /// The reference type attributes, if this is a ReferenceType.
    pub fn as_reference_type(&self) -> Option<&ReferenceTypeAttributes> {
        match &self.kind {
            NodeKind::ReferenceType(r) => Some(r),
            _ => None,
        }
    }

    /// `true` if the value of this variable is computed by callbacks.
    pub fn is_bound(&self) -> bool {
        matches!(
            &self.kind,
            NodeKind::Variable(VariableAttributes {
                value: VariableValue::Bound { .. },
                ..
            })
        )
    }
}

/// Decode the `Argument` array held by an `InputArguments` / `OutputArguments` property.
pub(crate) fn arguments_from_variant(v: Option<&Variant>) -> Vec<Argument> {
    let Some(Variant::Array(a)) = v else {
        return match v {
            Some(Variant::ExtensionObject(eo)) => eo.inner_as::<Argument>().cloned().into_iter().collect(),
            _ => Vec::new(),
        };
    };
    match &a.values {
        opcua_rs_types::ArrayValues::ExtensionObject(list) => list
            .iter()
            .filter_map(|eo| eo.inner_as::<Argument>().cloned())
            .collect(),
        _ => Vec::new(),
    }
}
