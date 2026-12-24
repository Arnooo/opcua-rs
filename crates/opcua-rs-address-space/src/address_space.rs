//! The [`AddressSpace`] container: node storage, references, namespaces, type hierarchy and
//! value change notification (port of node-opcua `AddressSpace` / `NamespaceImpl`).

use std::collections::{HashMap, HashSet};
use std::fmt;

use opcua_rs_types::{DataValue, DateTime, NodeClass, NodeId, StatusCode, Variant};
use parking_lot::Mutex;
use tokio::sync::watch;

use crate::builder::NamespaceBuilder;
use crate::error::AddressSpaceError;
use crate::ids;
use crate::node::{MethodHandler, Node, NodeKind, Reference, ValueGetter, ValueSetter, VariableValue};

/// Hasher of the node maps: foldhash (per-process random seed) instead of SipHash. Node ids
/// are hashed on every Read / Browse / Write / set_value and SipHash was ~30 % of the CPU time
/// of a 100-node Read; the keys are server-defined (clients cannot add nodes), and lookups
/// with client-supplied ids cannot grow the tables (watchers exist only for existing nodes).
pub(crate) type NodeHasher = foldhash::fast::RandomState;
pub(crate) type NodeMap<V> = HashMap<NodeId, V, NodeHasher>;

/// First numeric identifier generated for new nodes of a namespace (like node-opcua).
pub(crate) const FIRST_GENERATED_ID: u32 = 1000;

/// Default of [`AddressSpace::set_client_node_limit`].
const DEFAULT_CLIENT_NODE_LIMIT: usize = 1_000_000;

/// Maximum depth followed when walking a type hierarchy (protects against cycles).
const MAX_TYPE_DEPTH: usize = 64;

/// An in-memory OPC UA address space.
///
/// `AddressSpace` is a plain `Send + Sync` data structure without internal locking (except a
/// small mutex guarding the lazily created value watchers). A server shares it as
/// `Arc<parking_lot::RwLock<AddressSpace>>`: Read, Browse, TranslateBrowsePaths and
/// `method_handler` take the read lock, Write / `set_value` / node management take the write
/// lock. See `docs/API-address-space.md` for the locking guidance.
pub struct AddressSpace {
    pub(crate) nodes: NodeMap<Node>,
    pub(crate) namespaces: Vec<String>,
    /// child type -> parent type (from `HasSubtype` references).
    pub(crate) supertypes: NodeMap<NodeId>,
    /// next generated numeric id per namespace.
    pub(crate) next_ids: HashMap<u16, u32>,
    pub(crate) watchers: Mutex<NodeMap<watch::Sender<DataValue>>>,
    /// RolePermissions / AccessRestrictions of the nodes that have them.
    pub(crate) security: crate::security::SecurityMap,
    /// DefaultRolePermissions per namespace index.
    pub(crate) default_role_permissions: HashMap<u16, Vec<opcua_rs_types::RolePermissionType>>,
    /// Enforce the RolePermissions of namespace 0 nodes (off by default, see
    /// [`set_enforce_standard_role_permissions`](Self::set_enforce_standard_role_permissions)).
    pub(crate) enforce_ns0_role_permissions: bool,
    /// Observers of every value change (history).
    pub(crate) observers: NodeMap<crate::history::ValueObserver>,
    /// Values computed for each user.
    pub(crate) user_values: NodeMap<crate::node::UserValueGetter>,
    /// Incremented when the configuration of a role changes.
    pub(crate) role_revision: u64,
    /// Event receivers and field index.
    pub(crate) events: crate::events::EventHub,
    /// Conditions and alarms.
    pub(crate) alarms: crate::alarms::AlarmRegistry,
    /// Nodes beyond which the AddNodes service is refused.
    pub(crate) client_node_limit: usize,
}

impl fmt::Debug for AddressSpace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddressSpace")
            .field("nodes", &self.nodes.len())
            .field("namespaces", &self.namespaces)
            .finish_non_exhaustive()
    }
}

impl Default for AddressSpace {
    fn default() -> Self {
        Self::new_empty()
    }
}

impl AddressSpace {
    /// An address space without any node; the namespace array is
    /// `["http://opcfoundation.org/UA/"]`.
    pub fn new_empty() -> Self {
        Self {
            nodes: NodeMap::default(),
            namespaces: vec![ids::OPC_UA_NAMESPACE.to_owned()],
            supertypes: NodeMap::default(),
            next_ids: HashMap::new(),
            watchers: Mutex::new(NodeMap::default()),
            security: crate::security::SecurityMap::default(),
            default_role_permissions: HashMap::new(),
            enforce_ns0_role_permissions: false,
            observers: NodeMap::default(),
            user_values: NodeMap::default(),
            role_revision: 0,
            events: crate::events::EventHub::default(),
            alarms: crate::alarms::AlarmRegistry::default(),
            client_node_limit: DEFAULT_CLIENT_NODE_LIMIT,
        }
    }

    /// The standard address space (namespace 0 from the embedded, preprocessed
    /// `Opc.Ua.NodeSet2.xml`).
    pub fn new_standard() -> Result<AddressSpace, AddressSpaceError> {
        let mut space = crate::snapshot::decode_snapshot(crate::snapshot::NS0_SNAPSHOT)?;
        space.update_namespace_array();
        space.setup_role_set();
        Ok(space)
    }

    // ----------------------------------------------------------------- namespaces

    /// Register a namespace URI and return its index (idempotent). Updates
    /// `Server_NamespaceArray`.
    pub fn register_namespace(&mut self, uri: &str) -> u16 {
        if let Some(i) = self.namespace_index(uri) {
            return i;
        }
        let index = u16::try_from(self.namespaces.len()).unwrap_or(u16::MAX);
        if index == u16::MAX {
            tracing::warn!("namespace table full");
            return index;
        }
        self.namespaces.push(uri.to_owned());
        self.update_namespace_array();
        index
    }

    /// Index of a namespace URI.
    pub fn namespace_index(&self, uri: &str) -> Option<u16> {
        self.namespaces
            .iter()
            .position(|u| u == uri)
            .and_then(|i| u16::try_from(i).ok())
    }

    /// The namespace array (index 0 is the OPC UA namespace).
    pub fn namespace_uris(&self) -> &[String] {
        &self.namespaces
    }

    /// A builder adding nodes to namespace `index` (node-opcua `addressSpace.getOwnNamespace()`).
    ///
    /// The index should come from [`register_namespace`](Self::register_namespace); builder
    /// operations on an unregistered index fail with [`AddressSpaceError::NamespaceUnknown`].
    pub fn namespace(&mut self, index: u16) -> NamespaceBuilder<'_> {
        NamespaceBuilder::new(self, index)
    }

    pub(crate) fn update_namespace_array(&mut self) {
        let value = Variant::from(self.namespaces.clone());
        if let Some(Node {
            kind: NodeKind::Variable(v),
            ..
        }) = self.nodes.get(&ids::NAMESPACE_ARRAY)
            && matches!(v.value, VariableValue::Static(_))
        {
            let _ = self.set_value(&ids::NAMESPACE_ARRAY, DataValue::new_now(value));
        }
    }

    // ----------------------------------------------------------------- nodes

    /// Look up a node.
    pub fn find_node(&self, id: &NodeId) -> Option<&Node> {
        self.nodes.get(id)
    }

    /// `true` if the node exists.
    pub fn contains(&self, id: &NodeId) -> bool {
        self.nodes.contains_key(id)
    }

    /// Number of nodes.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Number of nodes, those of the application included, from which the AddNodes service answers
    /// `BadResourceUnavailable` (default 1 000 000; an instance being made may exceed it).
    pub fn set_client_node_limit(&mut self, nodes: usize) {
        self.client_node_limit = nodes;
    }

    /// Iterate over all nodes (arbitrary order).
    pub fn nodes(&self) -> impl Iterator<Item = &Node> {
        self.nodes.values()
    }

    pub(crate) fn node_mut(&mut self, id: &NodeId) -> Option<&mut Node> {
        self.nodes.get_mut(id)
    }

    /// A fresh numeric node id in namespace `ns` (`ns=<ns>;i=1000` and up, skipping used ids).
    pub fn generate_node_id(&mut self, ns: u16) -> NodeId {
        let mut next = self.next_ids.get(&ns).copied().unwrap_or(FIRST_GENERATED_ID);
        loop {
            let id = NodeId::numeric(ns, next);
            next = next.wrapping_add(1).max(1);
            if !self.nodes.contains_key(&id) {
                self.next_ids.insert(ns, next);
                return id;
            }
        }
    }

    /// Insert a node whose references are already consistent (snapshot loading).
    pub(crate) fn insert_raw(&mut self, node: Node) {
        for r in &node.references {
            if r.reference_type == ids::HAS_SUBTYPE && !r.is_forward {
                self.supertypes.insert(node.node_id.clone(), r.target.clone());
            }
        }
        self.nodes.insert(node.node_id.clone(), node);
    }

    /// Add a node. Its `references` are added with [`add_reference`](Self::add_reference)
    /// semantics (the opposite direction is stored on the targets that exist).
    pub fn add_node(&mut self, mut node: Node) -> Result<NodeId, AddressSpaceError> {
        if node.node_id.is_null() {
            return Err(AddressSpaceError::InvalidArgument("null node id".into()));
        }
        if usize::from(node.node_id.namespace) >= self.namespaces.len() {
            return Err(AddressSpaceError::NamespaceUnknown(node.node_id.namespace));
        }
        if self.nodes.contains_key(&node.node_id) {
            return Err(AddressSpaceError::NodeIdExists(node.node_id));
        }
        let id = node.node_id.clone();
        let refs = std::mem::take(&mut node.references);
        self.nodes.insert(id.clone(), node);
        for r in refs {
            self.add_reference(&id, &r.reference_type, &r.target, r.is_forward)?;
        }
        Ok(id)
    }

    /// Add a reference between two nodes (at least one of them must exist). Duplicates are
    /// ignored. The reference is stored forward on the source and inverse on the target.
    pub fn add_reference(
        &mut self,
        source: &NodeId,
        reference_type: &NodeId,
        target: &NodeId,
        is_forward: bool,
    ) -> Result<(), AddressSpaceError> {
        let (src, tgt) = if is_forward {
            (source, target)
        } else {
            (target, source)
        };
        let src_len = self.nodes.get(src).map(|n| n.references.len());
        let tgt_len = self.nodes.get(tgt).map(|n| n.references.len());
        if src_len.is_none() && tgt_len.is_none() {
            return Err(AddressSpaceError::NodeNotFound(source.clone()));
        }
        // duplicate check on the shorter list (type nodes have huge inverse lists)
        let exists = match (src_len, tgt_len) {
            (Some(a), Some(b)) if b < a => self.has_ref(tgt, reference_type, src, false),
            (Some(_), _) => self.has_ref(src, reference_type, tgt, true),
            (None, _) => self.has_ref(tgt, reference_type, src, false),
        };
        if exists {
            return Ok(());
        }
        self.events.structure_changed();
        if let Some(n) = self.nodes.get_mut(src) {
            n.references.push(Reference {
                reference_type: reference_type.clone(),
                is_forward: true,
                target: tgt.clone(),
            });
        }
        if src != tgt
            && let Some(n) = self.nodes.get_mut(tgt)
        {
            n.references.push(Reference {
                reference_type: reference_type.clone(),
                is_forward: false,
                target: src.clone(),
            });
        }
        if *reference_type == ids::HAS_SUBTYPE {
            self.supertypes.insert(tgt.clone(), src.clone());
        }
        Ok(())
    }

    fn has_ref(&self, node: &NodeId, reference_type: &NodeId, target: &NodeId, is_forward: bool) -> bool {
        self.nodes.get(node).is_some_and(|n| {
            n.references.iter().any(|r| {
                r.is_forward == is_forward && &r.reference_type == reference_type && &r.target == target
            })
        })
    }

    /// Delete a reference (both directions). Returns `false` if it did not exist.
    pub fn delete_reference(
        &mut self,
        source: &NodeId,
        reference_type: &NodeId,
        target: &NodeId,
        is_forward: bool,
    ) -> bool {
        let (src, tgt) = if is_forward {
            (source, target)
        } else {
            (target, source)
        };
        let mut found = false;
        self.events.structure_changed();
        if let Some(n) = self.nodes.get_mut(src) {
            let before = n.references.len();
            n.references
                .retain(|r| !(r.is_forward && &r.reference_type == reference_type && &r.target == tgt));
            found |= n.references.len() != before;
        }
        if let Some(n) = self.nodes.get_mut(tgt) {
            let before = n.references.len();
            n.references
                .retain(|r| !(!r.is_forward && &r.reference_type == reference_type && &r.target == src));
            found |= n.references.len() != before;
        }
        if found && *reference_type == ids::HAS_SUBTYPE && self.supertypes.get(tgt) == Some(src) {
            self.supertypes.remove(tgt);
        }
        found
    }

    /// Delete a node and every reference to or from it. Children are not deleted
    /// (node-opcua `namespace.deleteNode` deletes the node itself; delete children first if
    /// needed, e.g. with [`delete_node_recursive`](Self::delete_node_recursive)).
    pub fn delete_node(&mut self, id: &NodeId) -> Result<(), AddressSpaceError> {
        self.note_role_deleted(id);
        let node = self
            .nodes
            .remove(id)
            .ok_or_else(|| AddressSpaceError::NodeNotFound(id.clone()))?;
        for r in &node.references {
            if let Some(other) = self.nodes.get_mut(&r.target) {
                other.references.retain(|o| {
                    !(o.target == *id && o.reference_type == r.reference_type && o.is_forward != r.is_forward)
                });
            }
        }
        self.forget_node(id);
        Ok(())
    }

    /// Drops everything attached to the NodeId of a deleted node: another node may get it.
    pub(crate) fn forget_node(&mut self, id: &NodeId) {
        self.supertypes.remove(id);
        self.supertypes.retain(|_, parent| parent != id);
        self.watchers.get_mut().remove(id);
        self.security.remove(id);
        self.alarms.forget(id);
        self.events.structure_changed();
        self.observers.remove(id);
        self.user_values.remove(id);
    }

    /// The node and, recursively, its aggregated children (`HasComponent`, `HasProperty` and
    /// other `Aggregates` subtypes) that have no other parent, parents first.
    pub(crate) fn deleted_with(&self, id: &NodeId) -> Vec<NodeId> {
        let mut stack = vec![id];
        let mut seen: HashSet<&NodeId> = HashSet::from([id]);
        let mut order = Vec::new();
        while let Some(cur) = stack.pop() {
            let Some(node) = self.nodes.get(cur) else {
                continue;
            };
            for r in &node.references {
                if r.is_forward
                    && self.is_subtype_of(&r.reference_type, &ids::AGGREGATES)
                    && !seen.contains(&r.target)
                {
                    let parents = self.nodes.get(&r.target).map_or(0, |t| {
                        t.references
                            .iter()
                            .filter(|x| {
                                !x.is_forward
                                    && self.is_subtype_of(&x.reference_type, &ids::HIERARCHICAL_REFERENCES)
                            })
                            .count()
                    });
                    if parents <= 1 {
                        seen.insert(&r.target);
                        stack.push(&r.target);
                    }
                }
            }
            order.push(cur.clone());
        }
        order
    }

    /// Delete a node and, recursively, its aggregated children (`HasComponent`,
    /// `HasProperty` and other `Aggregates` subtypes) that have no other parent.
    pub fn delete_node_recursive(&mut self, id: &NodeId) -> Result<(), AddressSpaceError> {
        for n in self.deleted_with(id).iter().rev().filter(|n| *n != id) {
            let _ = self.delete_node(n);
        }
        self.delete_node(id)
    }

    // ----------------------------------------------------------------- types

    /// The parent type of a type node (inverse `HasSubtype`).
    pub fn supertype(&self, type_id: &NodeId) -> Option<&NodeId> {
        self.supertypes.get(type_id)
    }

    /// `true` if `type_id` is `base` or a (transitive) subtype of it. Works for reference
    /// types, data types, object types and variable types. Uses the cached parent map: cost
    /// is proportional to the depth of the hierarchy.
    pub fn is_subtype_of(&self, type_id: &NodeId, base: &NodeId) -> bool {
        let mut cur = type_id;
        for _ in 0..MAX_TYPE_DEPTH {
            if cur == base {
                return true;
            }
            match self.supertypes.get(cur) {
                Some(p) => cur = p,
                None => return false,
            }
        }
        false
    }

    /// The `Default Binary` encoding node of a data type.
    pub fn binary_encoding_of(&self, data_type: &NodeId) -> Option<&NodeId> {
        let node = self.nodes.get(data_type)?;
        node.forward_targets(ids::HAS_ENCODING).find(|t| {
            self.nodes
                .get(*t)
                .is_some_and(|e| e.browse_name.name.as_str() == ids::DEFAULT_BINARY)
        })
    }

    /// The data type of an encoding node (inverse `HasEncoding`), or `id` itself when it is
    /// a DataType node.
    pub fn data_type_of_encoding(&self, id: &NodeId) -> Option<&NodeId> {
        let node = self.nodes.get(id)?;
        if node.node_class() == NodeClass::DataType {
            return Some(&node.node_id);
        }
        node.inverse_targets(ids::HAS_ENCODING).next()
    }

    /// Browse-name lookup among the forward hierarchical children of a node.
    pub fn find_child(
        &self,
        parent: &NodeId,
        browse_name: &opcua_rs_types::QualifiedName,
    ) -> Option<&NodeId> {
        let node = self.nodes.get(parent)?;
        node.references
            .iter()
            .filter(|r| r.is_forward && self.is_subtype_of(&r.reference_type, &ids::HIERARCHICAL_REFERENCES))
            .map(|r| &r.target)
            .find(|t| self.nodes.get(*t).is_some_and(|n| &n.browse_name == browse_name))
    }

    /// A reference type node id from its browse name (`"HasComponent"`, `"1:MyRef"`).
    pub fn reference_type_by_name(&self, name: &opcua_rs_types::QualifiedName) -> Option<NodeId> {
        if name.namespace_index == 0
            && let Some(id) = opcua_rs_types::ReferenceTypeId::from_name(name.name.as_str())
        {
            return Some(id.node_id());
        }
        self.nodes
            .values()
            .find(|n| n.node_class() == NodeClass::ReferenceType && &n.browse_name == name)
            .map(|n| n.node_id.clone())
    }

    // ----------------------------------------------------------------- values

    /// The current value of a variable (stored value or getter result, no access check, no
    /// index range). Calls the getter of bound variables.
    pub fn current_value(&self, id: &NodeId) -> Option<DataValue> {
        match &self.nodes.get(id)?.kind {
            NodeKind::Variable(v) => Some(match &v.value {
                VariableValue::Static(dv) => dv.clone(),
                VariableValue::Bound { get, .. } => get(),
            }),
            NodeKind::VariableType(t) => Some(t.value.clone()),
            _ => None,
        }
    }

    /// The getter / setter of a bound variable, so that a caller can release the address
    /// space lock before calling them.
    pub fn value_binding(&self, id: &NodeId) -> Option<(ValueGetter, Option<ValueSetter>)> {
        match &self.nodes.get(id)?.kind {
            NodeKind::Variable(v) => match &v.value {
                VariableValue::Bound { get, set } => Some((get.clone(), set.clone())),
                VariableValue::Static(_) => None,
            },
            _ => None,
        }
    }

    /// Bind a variable to callbacks (node-opcua `variable.bindVariable({ get, set })`).
    pub fn bind_variable(
        &mut self,
        id: &NodeId,
        get: ValueGetter,
        set: Option<ValueSetter>,
    ) -> Result<(), AddressSpaceError> {
        match self.nodes.get_mut(id).map(|n| &mut n.kind) {
            Some(NodeKind::Variable(v)) => {
                v.value = VariableValue::Bound { get, set };
                Ok(())
            }
            Some(_) => Err(AddressSpaceError::InvalidNodeClass(id.clone())),
            None => Err(AddressSpaceError::NodeNotFound(id.clone())),
        }
    }

    /// Computes the value of a variable for the user reading it. It replaces the stored or bound
    /// value in [`read`](Self::read) only: [`current_value`](Self::current_value) still gives the
    /// other one.
    pub fn bind_user_value(
        &mut self,
        id: &NodeId,
        get: crate::node::UserValueGetter,
    ) -> Result<(), AddressSpaceError> {
        match self.nodes.get(id) {
            Some(n) if n.node_class() == NodeClass::Variable => {
                self.user_values.insert(id.clone(), get);
                Ok(())
            }
            Some(_) => Err(AddressSpaceError::InvalidNodeClass(id.clone())),
            None => Err(AddressSpaceError::NodeNotFound(id.clone())),
        }
    }

    /// Bind the implementation of a method (node-opcua `method.bindMethod(...)`). A handler
    /// bound on a method of an object type also serves the instances of that type whose
    /// method has no handler of its own.
    pub fn bind_method(&mut self, id: &NodeId, handler: MethodHandler) -> Result<(), AddressSpaceError> {
        match self.nodes.get_mut(id).map(|n| &mut n.kind) {
            Some(NodeKind::Method(m)) => {
                m.handler = Some(handler);
                Ok(())
            }
            Some(_) => Err(AddressSpaceError::InvalidNodeClass(id.clone())),
            None => Err(AddressSpaceError::NodeNotFound(id.clone())),
        }
    }

    /// A receiver notified of every value set through [`write`](Self::write) or
    /// [`set_value`](Self::set_value) (change-driven monitored items). The receiver starts
    /// with the current value. `None` if the node is not a variable.
    ///
    /// Values of bound variables change without the address space knowing it: they are only
    /// notified when written through Write / `set_value`; sample them otherwise
    /// ([`Node::is_bound`]).
    pub fn watch_value(&self, id: &NodeId) -> Option<watch::Receiver<DataValue>> {
        let node = self.nodes.get(id)?;
        if node.node_class() != NodeClass::Variable {
            return None;
        }
        let mut watchers = self.watchers.lock();
        if let Some(tx) = watchers.get(id) {
            return Some(tx.subscribe());
        }
        let current = self.current_value(id).unwrap_or_default();
        let (tx, rx) = watch::channel(current);
        watchers.insert(id.clone(), tx);
        Some(rx)
    }

    pub(crate) fn notify(&mut self, id: &NodeId, value: &DataValue) {
        if let Some(observer) = self.observers.get(id) {
            observer(value);
        }
        let watchers = self.watchers.get_mut();
        if let Some(tx) = watchers.get(id) {
            if tx.receiver_count() == 0 {
                watchers.remove(id);
            } else {
                tx.send_replace(value.clone());
            }
        }
        if self.alarms.is_input(id) {
            self.on_alarm_input(id, value);
        }
    }

    /// Server-side value update: no access level or type check. Missing timestamps are set to
    /// now. Watchers are notified. On a bound variable the binding is kept and the value is
    /// only forwarded to the watchers (use it to push changes of bound sources).
    pub fn set_value(&mut self, id: &NodeId, mut value: DataValue) -> StatusCode {
        let now = DateTime::now();
        value.source_timestamp.get_or_insert(now);
        value.server_timestamp.get_or_insert(now);
        match self.nodes.get_mut(id).map(|n| &mut n.kind) {
            Some(NodeKind::Variable(v)) => {
                if let VariableValue::Static(dv) = &mut v.value {
                    *dv = value.clone();
                }
            }
            Some(NodeKind::VariableType(t)) => {
                t.value = value;
                return StatusCode::GOOD;
            }
            Some(_) => return StatusCode::BAD_NODE_CLASS_INVALID,
            None => return StatusCode::BAD_NODE_ID_UNKNOWN,
        }
        self.notify(id, &value);
        StatusCode::GOOD
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]
    use super::*;

    #[test]
    fn address_space_is_send_sync() {
        fn check<T: Send + Sync>() {}
        check::<AddressSpace>();
    }
}
