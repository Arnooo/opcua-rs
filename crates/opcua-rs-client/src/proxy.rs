//! Object proxies addressed by browse names (port of node-opcua-client-proxy).
//!
//! node-opcua creates JavaScript properties at run time; here the members are looked up by name:
//! [`NodeProxy::child`], [`variable`](NodeProxy::variable), [`property`](NodeProxy::property),
//! [`method`](NodeProxy::method). The input arguments of the methods are given by name and
//! checked against the `InputArguments` before anything is sent.
//!
//! ```no_run
//! use opcua_rs_client::proxy::NodeProxy;
//!
//! # async fn demo(session: opcua_rs_client::Session, sub: opcua_rs_client::Subscription)
//! # -> Result<(), Box<dyn std::error::Error>> {
//! let boiler = NodeProxy::from_path(&session, "/Objects/2:Boiler").await?;
//! let level = boiler.variable("Level").await?;
//! let value: f64 = level.get().await?;
//! boiler.variable("SetPoint").await?.set(value + 1.0).await?;
//!
//! let out = boiler.method("Fill").await?.call(&[("volume", 10.0.into())]).await?;
//! println!("{:?}", out.get("duration"));
//!
//! let mut changes = level.monitor(&sub).await?;
//! while let Some(change) = changes.recv().await {
//!     println!("{:?}", change.value.value);
//! }
//! # Ok(()) }
//! ```
//!
//! # Names
//!
//! `"2:Level"` is the browse name in namespace 2. `"Level"`, without namespace, matches whatever
//! the namespace, provided that a single member has this name (else `BadBrowseNameDuplicated`).

use std::sync::Arc;

use opcua_rs_types::{
    Argument, AttributeId, CallMethodRequest, DataValue, LocalizedText, NodeClass, NodeId, ObjectId,
    QualifiedName, ReadValueId, ReferenceDescription, ReferenceTypeId, StatusCode, Variant, VariantTypeId,
    WriteValue,
};
use tokio::sync::OnceCell;

use crate::error::{ClientError, ClientResult};
use crate::path::make_browse_path;
use crate::pseudo_session::{MethodArguments, PseudoSession, ValueType};
use crate::session::Session;
use crate::subscription::{MonitoredItemRequest, MonitoredItems, Subscription};

fn status<T>(s: StatusCode) -> ClientResult<T> {
    Err(ClientError::Status(s))
}

fn single<T>(v: Vec<T>) -> ClientResult<T> {
    v.into_iter()
        .next()
        .ok_or(ClientError::Status(StatusCode::BAD_UNEXPECTED_ERROR))
}

/// The reference whose target has this browse name (`"2:Name"`, or `"Name"` in any namespace).
/// `BadBrowseNameDuplicated` when several nodes match.
pub(crate) fn select_child<'r>(
    references: impl Iterator<Item = &'r ReferenceDescription>,
    name: &str,
) -> ClientResult<Option<&'r ReferenceDescription>> {
    let qualified = name
        .split_once(':')
        .and_then(|(ns, name)| Some((ns.parse::<u16>().ok()?, name)));
    let mut found: Option<&ReferenceDescription> = None;
    for r in references {
        let b = &r.browse_name;
        let matches = match qualified {
            Some((ns, name)) => b.namespace_index == ns && b.name.as_str() == name,
            None => b.name.as_str() == name,
        };
        if !matches {
            continue;
        }
        match found {
            Some(f) if f.node_id != r.node_id => return status(StatusCode::BAD_BROWSE_NAME_DUPLICATED),
            _ => found = Some(r),
        }
    }
    Ok(found)
}

#[derive(Debug)]
struct Node {
    node_id: NodeId,
    browse_name: QualifiedName,
    display_name: LocalizedText,
    node_class: NodeClass,
    /// Forward hierarchical references, read at the first use.
    members: OnceCell<Vec<ReferenceDescription>>,
}

/// A node of the server and access to its members by name (node-opcua `UAProxyManager.getObject`,
/// `ProxyBaseNode`). Cheap to clone. The list of members is read once: call
/// [`refresh`](Self::refresh) after a change of the model.
#[derive(Debug, Clone)]
pub struct NodeProxy<S = Session> {
    session: S,
    node: Arc<Node>,
}

impl<S: PseudoSession + Clone> NodeProxy<S> {
    /// The proxy of a node (its class and names are read).
    pub async fn new(session: &S, node: impl Into<NodeId>) -> ClientResult<Self> {
        let node_id = node.into();
        let ids: Vec<ReadValueId> = [
            AttributeId::NodeClass,
            AttributeId::BrowseName,
            AttributeId::DisplayName,
        ]
        .into_iter()
        .map(|a| ReadValueId::new(node_id.clone(), a))
        .collect();
        let values = session.read(&ids).await?;
        if let Some(v) = values.iter().find(|v| v.status().is_bad()) {
            return status(v.status());
        }
        let value = |i: usize| {
            values
                .get(i)
                .and_then(|v| v.value.as_ref())
                .ok_or(StatusCode::BAD_TYPE_MISMATCH)
        };
        Ok(Self::build(
            session.clone(),
            Node {
                node_class: NodeClass::try_from(i32::try_from(value(0)?)?)
                    .map_err(|_| StatusCode::BAD_NODE_CLASS_INVALID)?,
                browse_name: QualifiedName::try_from(value(1)?)?,
                display_name: LocalizedText::try_from(value(2)?)?,
                node_id,
                members: OnceCell::new(),
            },
        ))
    }

    /// The node at a relative path from the root folder, e.g. `"/Objects/2:Boiler.2:Level"`
    /// (see [`crate::path`]).
    pub async fn from_path(session: &S, path: &str) -> ClientResult<Self> {
        let path = make_browse_path(ObjectId::RootFolder, path)?;
        let r = single(session.translate_browse_paths(&[path]).await?)?;
        if r.status_code.is_bad() {
            return status(r.status_code);
        }
        let target = r
            .targets
            .unwrap_or_default()
            .into_iter()
            .find(|t| t.remaining_path_index == u32::MAX && t.target_id.server_index == 0)
            .ok_or(StatusCode::BAD_NO_MATCH)?;
        Self::new(session, target.target_id.node_id).await
    }

    fn build(session: S, node: Node) -> Self {
        Self {
            session,
            node: Arc::new(node),
        }
    }

    fn of_reference(&self, r: &ReferenceDescription) -> Self {
        Self::build(
            self.session.clone(),
            Node {
                node_id: r.node_id.node_id.clone(),
                browse_name: r.browse_name.clone(),
                display_name: r.display_name.clone(),
                node_class: r.node_class,
                members: OnceCell::new(),
            },
        )
    }

    /// The session.
    pub fn session(&self) -> &S {
        &self.session
    }

    /// The node.
    pub fn node_id(&self) -> &NodeId {
        &self.node.node_id
    }

    /// Its BrowseName.
    pub fn browse_name(&self) -> &QualifiedName {
        &self.node.browse_name
    }

    /// Its DisplayName.
    pub fn display_name(&self) -> &LocalizedText {
        &self.node.display_name
    }

    /// Its NodeClass.
    pub fn node_class(&self) -> NodeClass {
        self.node.node_class
    }

    /// The same node, with its members to be read again.
    pub fn refresh(&self) -> Self {
        Self::build(
            self.session.clone(),
            Node {
                node_id: self.node.node_id.clone(),
                browse_name: self.node.browse_name.clone(),
                display_name: self.node.display_name.clone(),
                node_class: self.node.node_class,
                members: OnceCell::new(),
            },
        )
    }

    async fn members(&self) -> ClientResult<&[ReferenceDescription]> {
        self.node
            .members
            .get_or_try_init(|| async {
                let mut members = self
                    .session
                    .references_of(&self.node.node_id, ReferenceTypeId::HierarchicalReferences)
                    .await?;
                // nodes of other servers cannot be used through this session
                members
                    .retain(|r| r.node_id.server_index == 0 && r.node_id.namespace_uri.as_str().is_empty());
                Ok(members)
            })
            .await
            .map(Vec::as_slice)
    }

    /// The members: components, properties, elements of a folder, notifiers...
    pub async fn children(&self) -> ClientResult<Vec<Self>> {
        Ok(self
            .members()
            .await?
            .iter()
            .map(|r| self.of_reference(r))
            .collect())
    }

    /// The member with this browse name (see the [module documentation](self)); `BadNoMatch`
    /// when there is none.
    pub async fn child(&self, name: &str) -> ClientResult<Self> {
        self.select(name, |_| true).await
    }

    async fn select(&self, name: &str, keep: impl Fn(&ReferenceDescription) -> bool) -> ClientResult<Self> {
        match select_child(self.members().await?.iter().filter(|r| keep(r)), name)? {
            Some(r) => Ok(self.of_reference(r)),
            None => status(StatusCode::BAD_NO_MATCH),
        }
    }

    /// The variable or property `name`.
    pub async fn variable(&self, name: &str) -> ClientResult<VariableProxy<S>> {
        self.select(name, |r| r.node_class == NodeClass::Variable)
            .await?
            .into_variable()
    }

    /// The property `name` (only the HasProperty references are considered).
    pub async fn property(&self, name: &str) -> ClientResult<VariableProxy<S>> {
        self.select(name, |r| r.reference_type_id == ReferenceTypeId::HasProperty)
            .await?
            .into_variable()
    }

    /// The method `name` with its arguments. A method that the object only has through its type
    /// is found too.
    pub async fn method(&self, name: &str) -> ClientResult<MethodProxy<S>> {
        let methods = self
            .members()
            .await?
            .iter()
            .filter(|r| r.node_class == NodeClass::Method);
        let method_id = match select_child(methods, name)? {
            Some(r) => r.node_id.node_id.clone(),
            None => self.session.find_method(&self.node.node_id, name).await?,
        };
        let MethodArguments { inputs, outputs } = self.session.argument_definitions(&method_id).await?;
        let mut types = Vec::with_capacity(inputs.len());
        for a in &inputs {
            types.push(self.session.value_type(&a.data_type).await?);
        }
        Ok(MethodProxy {
            session: self.session.clone(),
            object_id: self.node.node_id.clone(),
            method_id,
            inputs,
            types,
            outputs,
        })
    }

    /// This node as a variable; `BadNodeClassInvalid` when it is not one.
    pub fn into_variable(self) -> ClientResult<VariableProxy<S>> {
        if self.node.node_class != NodeClass::Variable {
            return status(StatusCode::BAD_NODE_CLASS_INVALID);
        }
        Ok(VariableProxy { node: self })
    }
}

/// A variable or a property (node-opcua `ProxyVariable`).
#[derive(Debug, Clone)]
pub struct VariableProxy<S = Session> {
    node: NodeProxy<S>,
}

impl<S: PseudoSession + Clone> VariableProxy<S> {
    /// The node, for its members and names.
    pub fn node(&self) -> &NodeProxy<S> {
        &self.node
    }

    /// The NodeId of the variable.
    pub fn node_id(&self) -> &NodeId {
        self.node.node_id()
    }

    /// Reads the value, with its status and timestamps.
    pub async fn read(&self) -> ClientResult<DataValue> {
        single(
            self.node
                .session
                .read(&[ReadValueId::value_of(self.node_id().clone())])
                .await?,
        )
    }

    /// Reads the value as a `T`. A bad status is an error, `BadTypeMismatch` another type.
    pub async fn get<T: for<'a> TryFrom<&'a Variant>>(&self) -> ClientResult<T> {
        let dv = self.read().await?;
        if dv.status().is_bad() {
            return status(dv.status());
        }
        dv.value
            .as_ref()
            .and_then(|v| T::try_from(v).ok())
            .ok_or(ClientError::Status(StatusCode::BAD_TYPE_MISMATCH))
    }

    /// Writes the value. A bad status is an error.
    pub async fn set(&self, value: impl Into<Variant>) -> ClientResult<()> {
        let w = WriteValue {
            node_id: self.node_id().clone(),
            attribute_id: AttributeId::Value.as_u32(),
            value: DataValue::new(value.into()),
            ..Default::default()
        };
        let s = single(self.node.session.write(&[w]).await?)?;
        if s.is_bad() { status(s) } else { Ok(()) }
    }

    /// The kind of values the variable accepts, from its DataType.
    pub async fn value_type(&self) -> ClientResult<ValueType> {
        let id = ReadValueId::new(self.node_id().clone(), AttributeId::DataType);
        let dv = single(self.node.session.read(&[id]).await?)?;
        match &dv.value {
            _ if dv.status().is_bad() => status(dv.status()),
            Some(Variant::NodeId(t)) => self.node.session.value_type(t).await,
            _ => status(StatusCode::BAD_TYPE_MISMATCH),
        }
    }
}

impl VariableProxy<Session> {
    /// Subscribes to the value with the default parameters (node-opcua `variable.on("value_changed")`).
    pub async fn monitor(&self, subscription: &Subscription) -> ClientResult<MonitoredItems> {
        self.monitor_with(subscription, |r| r).await
    }

    /// Subscribes to the value; `configure` completes the request (sampling interval, queue
    /// size, filter).
    pub async fn monitor_with(
        &self,
        subscription: &Subscription,
        configure: impl FnOnce(MonitoredItemRequest) -> MonitoredItemRequest,
    ) -> ClientResult<MonitoredItems> {
        let request = configure(MonitoredItemRequest::value(self.node_id().clone()));
        let items = subscription.monitor(vec![request]).await?;
        match items.items.first() {
            Some(i) if i.status.is_bad() => status(i.status),
            Some(_) => Ok(items),
            None => status(StatusCode::BAD_UNEXPECTED_ERROR),
        }
    }
}

/// A method of an object, with the definitions of its arguments.
#[derive(Debug, Clone)]
pub struct MethodProxy<S = Session> {
    session: S,
    object_id: NodeId,
    method_id: NodeId,
    inputs: Vec<Argument>,
    types: Vec<ValueType>,
    outputs: Vec<Argument>,
}

/// Output arguments of a call, in order, with their names.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MethodOutputs {
    /// (name, value) of each output argument.
    pub values: Vec<(String, Variant)>,
}

impl MethodOutputs {
    /// The output argument `name`.
    pub fn get(&self, name: &str) -> Option<&Variant> {
        self.values.iter().find(|(n, _)| n == name).map(|(_, v)| v)
    }
}

fn rank_matches(value_rank: i32, value: &Variant, value_type: ValueType) -> bool {
    let rank = value.value_rank();
    // a ByteString is accepted for a Byte array (Part 4 §7.20)
    let bytes =
        value_type == ValueType::BuiltIn(VariantTypeId::Byte) && matches!(value, Variant::ByteString(_));
    match value_rank {
        -3 => rank == -1 || rank == 1,
        -2 => true,
        -1 => rank == -1,
        0 => rank >= 1 || bytes,
        n => rank == n || (n == 1 && bytes),
    }
}

fn describe(value: &Variant) -> String {
    match value {
        Variant::Array(a) => format!("{:?}[{}]", a.values.type_id(), a.values.len()),
        v => format!("{:?}", v.type_id()),
    }
}

/// Checks a value against an argument definition.
fn check_argument(a: &Argument, t: ValueType, value: &Variant) -> ClientResult<()> {
    let bytes = t == ValueType::BuiltIn(VariantTypeId::Byte) && matches!(value, Variant::ByteString(_));
    let type_ok = match value {
        Variant::Empty => t == ValueType::Any,
        _ => t.accepts(value.type_id()) || bytes,
    };
    if type_ok && rank_matches(a.value_rank, value, t) {
        return Ok(());
    }
    let shape = match a.value_rank {
        -1 => "",
        1 => "[]",
        _ => " array",
    };
    Err(ClientError::Config(format!(
        "argument {:?}: expected {t}{shape}, got {}",
        a.name.as_str(),
        describe(value)
    )))
}

impl<S: PseudoSession> MethodProxy<S> {
    /// The method node.
    pub fn method_id(&self) -> &NodeId {
        &self.method_id
    }

    /// The object the method is called on.
    pub fn object_id(&self) -> &NodeId {
        &self.object_id
    }

    /// Input arguments.
    pub fn inputs(&self) -> &[Argument] {
        &self.inputs
    }

    /// The kind of values of each input argument.
    pub fn input_types(&self) -> &[ValueType] {
        &self.types
    }

    /// Output arguments.
    pub fn outputs(&self) -> &[Argument] {
        &self.outputs
    }

    /// Calls the method with named arguments, in any order. `ClientError::Config` without calling
    /// anything when an argument is missing, unknown, given twice or of the wrong type; a bad
    /// result is an error.
    pub async fn call(&self, arguments: &[(&str, Variant)]) -> ClientResult<MethodOutputs> {
        let config = |m: String| Err(ClientError::Config(m));
        for (i, (name, _)) in arguments.iter().enumerate() {
            if !self.inputs.iter().any(|a| a.name.as_str() == *name) {
                return config(format!("unknown argument {name:?}"));
            }
            if arguments.iter().take(i).any(|(n, _)| n == name) {
                return config(format!("argument {name:?} given twice"));
            }
        }
        let mut values = Vec::with_capacity(self.inputs.len());
        for a in &self.inputs {
            match arguments.iter().find(|(n, _)| *n == a.name.as_str()) {
                Some((_, v)) => values.push(v.clone()),
                None => return config(format!("missing argument {:?}", a.name.as_str())),
            }
        }
        self.call_positional(values).await
    }

    /// Calls the method with its arguments in order, checked like [`call`](Self::call).
    pub async fn call_positional(&self, values: Vec<Variant>) -> ClientResult<MethodOutputs> {
        if values.len() != self.inputs.len() {
            return Err(ClientError::Config(format!(
                "{} arguments expected, {} given",
                self.inputs.len(),
                values.len()
            )));
        }
        for ((a, t), v) in self.inputs.iter().zip(&self.types).zip(&values) {
            check_argument(a, *t, v)?;
        }
        let request = CallMethodRequest {
            object_id: self.object_id.clone(),
            method_id: self.method_id.clone(),
            input_arguments: Some(values),
        };
        let r = single(self.session.call_raw(&[request]).await?)?;
        if r.status_code.is_bad() {
            return status(r.status_code);
        }
        let values = r.output_arguments.unwrap_or_default();
        Ok(MethodOutputs {
            values: values
                .into_iter()
                .enumerate()
                .map(|(i, v)| {
                    let name = self.outputs.get(i).map(|a| a.name.as_str().to_owned());
                    (name.unwrap_or_else(|| format!("output{i}")), v)
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use opcua_rs_types::ExpandedNodeId;

    fn reference(id: u32, ns: u16, name: &str) -> ReferenceDescription {
        ReferenceDescription {
            node_id: ExpandedNodeId::new(NodeId::numeric(1, id)),
            browse_name: QualifiedName::new(ns, name),
            ..Default::default()
        }
    }

    #[test]
    fn names() {
        let r = [
            reference(1, 0, "Level"),
            reference(2, 2, "Level"),
            reference(3, 2, "Speed"),
            reference(3, 2, "Speed"),
        ];
        let find = |n: &str| select_child(r.iter(), n).map(|r| r.map(|r| r.node_id.node_id.clone()));
        assert_eq!(find("0:Level").unwrap(), Some(NodeId::numeric(1, 1)));
        assert_eq!(find("2:Level").unwrap(), Some(NodeId::numeric(1, 2)));
        assert_eq!(find("Speed").unwrap(), Some(NodeId::numeric(1, 3)));
        assert_eq!(find("1:Speed").unwrap(), None);
        assert_eq!(
            find("Level").unwrap_err().status_code(),
            StatusCode::BAD_BROWSE_NAME_DUPLICATED
        );
    }

    #[test]
    fn arguments() {
        let a = |rank| Argument {
            name: "x".into(),
            value_rank: rank,
            ..Default::default()
        };
        let double = ValueType::BuiltIn(VariantTypeId::Double);
        assert!(check_argument(&a(-1), double, &1.0f64.into()).is_ok());
        let e = check_argument(&a(-1), double, &1i32.into())
            .unwrap_err()
            .to_string();
        assert!(e.contains("expected Double, got Int32"), "{e}");
        assert!(check_argument(&a(-1), double, &vec![1.0f64].into()).is_err());
        assert!(check_argument(&a(1), double, &vec![1.0f64].into()).is_ok());
        assert!(check_argument(&a(-1), ValueType::Number, &1u8.into()).is_ok());
        assert!(check_argument(&a(-1), ValueType::Integer, &1u8.into()).is_err());
        assert!(check_argument(&a(-1), ValueType::Any, &Variant::Empty).is_ok());
        assert!(check_argument(&a(-1), double, &Variant::Empty).is_err());
    }
}
