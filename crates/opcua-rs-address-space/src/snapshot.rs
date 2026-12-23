//! Compact binary snapshot of an address space, used to embed the preprocessed standard
//! nodeset (`ns0.bin`, generated from `schemas/Opc.Ua.NodeSet2.xml` by
//! `cargo run -p opcua-rs-address-space --example generate_ns0`).
//!
//! Layout (all values with the OPC UA binary encoding of opcua-rs-types):
//! `MAGIC`, namespace URIs (`String[]`), node count (`UInt32`), then per node: node class
//! (`Byte`), NodeId, BrowseName, DisplayName, Description, WriteMask, UserWriteMask, the
//! node class attributes, and the references (`UInt32` count, then reference type NodeId,
//! `Boolean` forward, target NodeId). Both directions of every reference are stored so that
//! decoding needs no index rebuilding beyond the supertype map. Version 2 appends the
//! security section: `UInt32` count, then per node NodeId, RolePermissions
//! (`RolePermissionType[]`, null when absent), `Int32` AccessRestrictions (-1 when absent);
//! then the DefaultRolePermissions (`UInt32` count, then `UInt16` namespace index and
//! `RolePermissionType[]`).
//!
//! Namespace snapshots (companion models, see
//! [`AddressSpace::to_namespace_snapshot`]) use `NS_MAGIC`, then the namespace URIs, the
//! `UInt16` index of the model namespace in that table, the required model URIs
//! (`String[]`), and the same node and security sections restricted to the model namespace.
//! Loading one remaps every namespace index to the target address space.

use std::collections::{HashMap, HashSet};

use opcua_rs_types::{
    AccessLevelType, AccessRestrictionType, ArrayValues, BinaryDecode, BinaryEncode, DataValue, Decoder,
    DecodingOptions, EncodingError, ExpandedNodeId, ExtensionObject, ExtensionObjectBody, LocalizedText,
    NodeClass, NodeId, QualifiedName, RolePermissionType, StructureDefinition, UaString, Variant,
};

use crate::address_space::{AddressSpace, NodeHasher};
use crate::error::AddressSpaceError;
use crate::ids;
use crate::node::{
    DataTypeAttributes, MethodAttributes, Node, NodeKind, ObjectAttributes, ObjectTypeAttributes, Reference,
    ReferenceTypeAttributes, VariableAttributes, VariableTypeAttributes, VariableValue, ViewAttributes,
};
use crate::security::NodeSecurity;
use crate::xml::NodesetLoadSummary;

/// The preprocessed namespace 0.
pub(crate) const NS0_SNAPSHOT: &[u8] = include_bytes!("ns0.bin");

const MAGIC_V1: &[u8; 8] = b"OPCUAAS\x01";
const MAGIC: &[u8; 8] = b"OPCUAAS\x02";
const NS_MAGIC: &[u8; 8] = b"OPCUANS\x01";

fn snapshot_value(dv: &DataValue) -> DataValue {
    DataValue {
        value: dv.value.clone(),
        status: dv.status,
        ..Default::default()
    }
}

fn enc<T: BinaryEncode + ?Sized>(v: &T, out: &mut Vec<u8>) -> Result<(), AddressSpaceError> {
    v.encode(out).map_err(AddressSpaceError::from)
}

fn encode_node(n: &Node, out: &mut Vec<u8>) -> Result<(), AddressSpaceError> {
    let class = u8::try_from(n.node_class().as_i32()).unwrap_or(0);
    enc(&class, out)?;
    enc(&n.node_id, out)?;
    enc(&n.browse_name, out)?;
    enc(&n.display_name, out)?;
    enc(&n.description, out)?;
    enc(&n.write_mask, out)?;
    enc(&n.user_write_mask, out)?;
    match &n.kind {
        NodeKind::Object(o) => enc(&o.event_notifier, out)?,
        NodeKind::Variable(v) => {
            let value = match &v.value {
                VariableValue::Static(dv) => snapshot_value(dv),
                VariableValue::Bound { .. } => DataValue::default(),
            };
            enc(&value, out)?;
            enc(&v.data_type, out)?;
            enc(&v.value_rank, out)?;
            enc(&v.array_dimensions, out)?;
            enc(&v.access_level.0, out)?;
            enc(&v.user_access_level.0, out)?;
            enc(&v.minimum_sampling_interval, out)?;
            enc(&v.historizing, out)?;
        }
        NodeKind::Method(m) => {
            enc(&m.executable, out)?;
            enc(&m.user_executable, out)?;
        }
        NodeKind::ObjectType(t) => enc(&t.is_abstract, out)?,
        NodeKind::VariableType(t) => {
            enc(&snapshot_value(&t.value), out)?;
            enc(&t.data_type, out)?;
            enc(&t.value_rank, out)?;
            enc(&t.array_dimensions, out)?;
            enc(&t.is_abstract, out)?;
        }
        NodeKind::ReferenceType(t) => {
            enc(&t.is_abstract, out)?;
            enc(&t.symmetric, out)?;
            enc(&t.inverse_name.is_some(), out)?;
            if let Some(i) = &t.inverse_name {
                enc(i, out)?;
            }
        }
        NodeKind::DataType(t) => {
            enc(&t.is_abstract, out)?;
            enc(t.definition.as_ref().unwrap_or(&ExtensionObject::null()), out)?;
        }
        NodeKind::View(v) => {
            enc(&v.contains_no_loops, out)?;
            enc(&v.event_notifier, out)?;
        }
    }
    enc(&u32::try_from(n.references.len()).unwrap_or(u32::MAX), out)?;
    for r in &n.references {
        enc(&r.reference_type, out)?;
        enc(&r.is_forward, out)?;
        enc(&r.target, out)?;
    }
    Ok(())
}

fn decode_node(dec: &mut Decoder<'_>) -> Result<Node, EncodingError> {
    let class: u8 = dec.decode()?;
    let node_id: NodeId = dec.decode()?;
    let browse_name: QualifiedName = dec.decode()?;
    let display_name: LocalizedText = dec.decode()?;
    let description: LocalizedText = dec.decode()?;
    let write_mask: u32 = dec.decode()?;
    let user_write_mask: u32 = dec.decode()?;
    let class = NodeClass::try_from(i32::from(class))?;
    let kind = match class {
        NodeClass::Object => NodeKind::Object(ObjectAttributes {
            event_notifier: dec.decode()?,
        }),
        NodeClass::Variable => NodeKind::Variable(VariableAttributes {
            value: VariableValue::Static(dec.decode()?),
            data_type: dec.decode()?,
            value_rank: dec.decode()?,
            array_dimensions: dec.decode()?,
            access_level: AccessLevelType(dec.decode()?),
            user_access_level: AccessLevelType(dec.decode()?),
            minimum_sampling_interval: dec.decode()?,
            historizing: dec.decode()?,
        }),
        NodeClass::Method => NodeKind::Method(MethodAttributes {
            executable: dec.decode()?,
            user_executable: dec.decode()?,
            handler: None,
        }),
        NodeClass::ObjectType => NodeKind::ObjectType(ObjectTypeAttributes {
            is_abstract: dec.decode()?,
        }),
        NodeClass::VariableType => NodeKind::VariableType(VariableTypeAttributes {
            value: dec.decode()?,
            data_type: dec.decode()?,
            value_rank: dec.decode()?,
            array_dimensions: dec.decode()?,
            is_abstract: dec.decode()?,
        }),
        NodeClass::ReferenceType => {
            let is_abstract = dec.decode()?;
            let symmetric = dec.decode()?;
            let has_inverse: bool = dec.decode()?;
            let inverse_name = if has_inverse { Some(dec.decode()?) } else { None };
            NodeKind::ReferenceType(ReferenceTypeAttributes {
                is_abstract,
                symmetric,
                inverse_name,
            })
        }
        NodeClass::DataType => {
            let is_abstract = dec.decode()?;
            let definition: ExtensionObject = dec.decode()?;
            NodeKind::DataType(DataTypeAttributes {
                is_abstract,
                definition: (!definition.is_null()).then_some(definition),
            })
        }
        NodeClass::View => NodeKind::View(ViewAttributes {
            contains_no_loops: dec.decode()?,
            event_notifier: dec.decode()?,
        }),
        NodeClass::Unspecified => return Err(EncodingError::InvalidData("unspecified node class")),
    };
    let count: u32 = dec.decode()?;
    let count = usize::try_from(count).map_err(|_| EncodingError::InvalidData("reference count"))?;
    if count > dec.remaining() {
        return Err(EncodingError::InvalidData("reference count"));
    }
    let mut references = Vec::with_capacity(count);
    for _ in 0..count {
        references.push(Reference {
            reference_type: dec.decode()?,
            is_forward: dec.decode()?,
            target: dec.decode()?,
        });
    }
    Ok(Node {
        node_id,
        browse_name,
        display_name,
        description,
        write_mask,
        user_write_mask,
        references,
        kind,
    })
}

fn encode_security(
    entries: &[(&NodeId, &NodeSecurity)],
    defaults: &[(u16, &Vec<RolePermissionType>)],
    out: &mut Vec<u8>,
) -> Result<(), AddressSpaceError> {
    enc(&u32::try_from(entries.len()).unwrap_or(u32::MAX), out)?;
    for (id, s) in entries {
        enc(*id, out)?;
        enc(&s.role_permissions, out)?;
        enc(&s.access_restrictions.map_or(-1i32, |r| i32::from(r.0)), out)?;
    }
    enc(&u32::try_from(defaults.len()).unwrap_or(u32::MAX), out)?;
    for (ns, list) in defaults {
        enc(ns, out)?;
        enc(&Some((*list).clone()), out)?;
    }
    Ok(())
}

type SecuritySection = (Vec<(NodeId, NodeSecurity)>, Vec<(u16, Vec<RolePermissionType>)>);

fn decode_security(dec: &mut Decoder<'_>) -> Result<SecuritySection, EncodingError> {
    let count =
        usize::try_from(dec.decode::<u32>()?).map_err(|_| EncodingError::InvalidData("security count"))?;
    if count > dec.remaining() {
        return Err(EncodingError::InvalidData("security count"));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let id: NodeId = dec.decode()?;
        let role_permissions: Option<Vec<RolePermissionType>> = dec.decode()?;
        let r: i32 = dec.decode()?;
        let access_restrictions = u16::try_from(r).ok().map(AccessRestrictionType);
        entries.push((
            id,
            NodeSecurity {
                role_permissions,
                access_restrictions,
                explicit: false,
            },
        ));
    }
    let count =
        usize::try_from(dec.decode::<u32>()?).map_err(|_| EncodingError::InvalidData("defaults count"))?;
    if count > dec.remaining() {
        return Err(EncodingError::InvalidData("defaults count"));
    }
    let mut defaults = Vec::with_capacity(count);
    for _ in 0..count {
        let ns: u16 = dec.decode()?;
        let list: Option<Vec<RolePermissionType>> = dec.decode()?;
        defaults.push((ns, list.unwrap_or_default()));
    }
    Ok((entries, defaults))
}

fn decode_nodes(dec: &mut Decoder<'_>) -> Result<Vec<Node>, EncodingError> {
    let count: u32 = dec.decode()?;
    let count = usize::try_from(count).unwrap_or(0);
    if count > dec.remaining() {
        return Err(EncodingError::InvalidData("node count"));
    }
    let mut nodes = Vec::with_capacity(count);
    for _ in 0..count {
        nodes.push(decode_node(dec)?);
    }
    Ok(nodes)
}

/// Decoding options of snapshots: trusted, possibly large local data (embedded nodesets).
fn snapshot_options() -> DecodingOptions {
    DecodingOptions {
        max_message_size: usize::MAX,
        max_decoded_memory: usize::MAX,
        ..Default::default()
    }
}

/// Header of a namespace snapshot ([`AddressSpace::to_namespace_snapshot`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NamespaceSnapshotInfo {
    /// URI of the model namespace.
    pub namespace_uri: String,
    /// Namespace table of the address space the snapshot was taken from.
    pub namespace_uris: Vec<String>,
    /// URIs of the required models (other than namespace 0), in load order.
    pub required_models: Vec<String>,
    /// Number of nodes.
    pub node_count: usize,
}

fn decode_ns_header(dec: &mut Decoder<'_>) -> Result<(Vec<String>, u16, Vec<String>), AddressSpaceError> {
    let uris: Option<Vec<UaString>> = BinaryDecode::decode(dec)?;
    let uris: Vec<String> = uris
        .unwrap_or_default()
        .into_iter()
        .map(|u| u.as_str().to_owned())
        .collect();
    let model: u16 = dec.decode()?;
    let required: Option<Vec<UaString>> = BinaryDecode::decode(dec)?;
    let required = required
        .unwrap_or_default()
        .into_iter()
        .map(|u| u.as_str().to_owned())
        .collect();
    if usize::from(model) >= uris.len() || model == 0 {
        return Err(EncodingError::InvalidData("model namespace index").into());
    }
    Ok((uris, model, required))
}

impl AddressSpace {
    /// Serialize the whole address space into the compact snapshot format (deterministic:
    /// nodes sorted by NodeId). Value bindings, method handlers and value timestamps are not
    /// saved.
    pub fn to_snapshot(&self) -> Result<Vec<u8>, AddressSpaceError> {
        let mut out = Vec::with_capacity(1 << 20);
        out.extend_from_slice(MAGIC);
        let uris: Vec<UaString> = self.namespaces.iter().map(UaString::from).collect();
        enc(&Some(uris), &mut out)?;
        let mut ids: Vec<&NodeId> = self.nodes.keys().collect();
        ids.sort();
        enc(&u32::try_from(ids.len()).unwrap_or(u32::MAX), &mut out)?;
        for id in ids {
            if let Some(n) = self.nodes.get(id) {
                encode_node(n, &mut out)?;
            }
        }
        let mut security: Vec<(&NodeId, &NodeSecurity)> = self.security.iter().collect();
        security.sort_by(|a, b| a.0.cmp(b.0));
        let mut defaults: Vec<(u16, &Vec<RolePermissionType>)> = self
            .default_role_permissions
            .iter()
            .map(|(k, v)| (*k, v))
            .collect();
        defaults.sort_by_key(|(k, _)| *k);
        encode_security(&security, &defaults, &mut out)?;
        Ok(out)
    }

    /// Restore an address space saved with [`to_snapshot`](Self::to_snapshot).
    pub fn from_snapshot(bytes: &[u8]) -> Result<AddressSpace, AddressSpaceError> {
        decode_snapshot(bytes)
    }

    /// Serialize the nodes of one namespace (a companion model loaded from its nodeset) into
    /// a namespace snapshot, loadable into another address space with
    /// [`load_namespace_snapshot`](Self::load_namespace_snapshot). `required_models` lists
    /// the URIs of the models it depends on (informational, in load order). Deterministic.
    pub fn to_namespace_snapshot(
        &self,
        namespace: u16,
        required_models: &[String],
    ) -> Result<Vec<u8>, AddressSpaceError> {
        if namespace == 0 || usize::from(namespace) >= self.namespaces.len() {
            return Err(AddressSpaceError::NamespaceUnknown(namespace));
        }
        let mut out = Vec::with_capacity(1 << 18);
        out.extend_from_slice(NS_MAGIC);
        let uris: Vec<UaString> = self.namespaces.iter().map(UaString::from).collect();
        enc(&Some(uris), &mut out)?;
        enc(&namespace, &mut out)?;
        let required: Vec<UaString> = required_models.iter().map(UaString::from).collect();
        enc(&Some(required), &mut out)?;
        let mut ids: Vec<&NodeId> = self.nodes.keys().filter(|id| id.namespace == namespace).collect();
        ids.sort();
        enc(&u32::try_from(ids.len()).unwrap_or(u32::MAX), &mut out)?;
        for id in ids {
            if let Some(n) = self.nodes.get(id) {
                encode_node(n, &mut out)?;
            }
        }
        let mut security: Vec<(&NodeId, &NodeSecurity)> = self
            .security
            .iter()
            .filter(|(id, _)| id.namespace == namespace)
            .collect();
        security.sort_by(|a, b| a.0.cmp(b.0));
        let defaults: Vec<(u16, &Vec<RolePermissionType>)> = self
            .default_role_permissions
            .get(&namespace)
            .map(|v| (namespace, v))
            .into_iter()
            .collect();
        encode_security(&security, &defaults, &mut out)?;
        Ok(out)
    }

    /// Read the header of a namespace snapshot.
    pub fn namespace_snapshot_info(bytes: &[u8]) -> Result<NamespaceSnapshotInfo, AddressSpaceError> {
        let body = bytes
            .strip_prefix(NS_MAGIC.as_slice())
            .ok_or(AddressSpaceError::Encoding(EncodingError::InvalidData(
                "bad namespace snapshot magic",
            )))?;
        let opts = snapshot_options();
        let mut dec = Decoder::new(body, &opts);
        let (uris, model, required_models) = decode_ns_header(&mut dec)?;
        let node_count = usize::try_from(dec.decode::<u32>()?).unwrap_or(0);
        Ok(NamespaceSnapshotInfo {
            namespace_uri: uris.get(usize::from(model)).cloned().unwrap_or_default(),
            namespace_uris: uris,
            required_models,
            node_count,
        })
    }

    /// Load a namespace snapshot (node-opcua `generateAddressSpace` with a preprocessed
    /// nodeset). The namespaces of the snapshot are registered and every namespace index
    /// (node ids, browse names, references, data types, values, extension object type ids
    /// and the NodeIds / QualifiedNames inside decoded namespace 0 structures and inside
    /// companion structures whose DataTypeDefinition is known) is remapped to this address
    /// space. Nodes are validated (`NodeIdExists`) before the address space is modified.
    /// References to nodes of other namespaces are completed on those nodes.
    pub fn load_namespace_snapshot(&mut self, bytes: &[u8]) -> Result<NodesetLoadSummary, AddressSpaceError> {
        let body = bytes
            .strip_prefix(NS_MAGIC.as_slice())
            .ok_or(AddressSpaceError::Encoding(EncodingError::InvalidData(
                "bad namespace snapshot magic",
            )))?;
        let opts = snapshot_options();
        let mut dec = Decoder::new(body, &opts);
        let (uris, _model, _required) = decode_ns_header(&mut dec)?;
        let mut nodes = decode_nodes(&mut dec)?;
        let (mut security, mut defaults) = decode_security(&mut dec)?;
        if !dec.is_empty() {
            return Err(EncodingError::TrailingBytes(dec.remaining()).into());
        }
        // namespace table of the snapshot -> this address space
        let mut map: Vec<u16> = Vec::with_capacity(uris.len());
        for (i, uri) in uris.iter().enumerate() {
            map.push(if i == 0 { 0 } else { self.register_namespace(uri) });
        }
        let identity = map.iter().enumerate().all(|(i, m)| usize::from(*m) == i);
        let remap = Remap { map: &map };
        let mut warnings = Vec::new();
        if !identity {
            for n in &mut nodes {
                remap.node(n)?;
            }
            for (id, s) in &mut security {
                remap.node_id(id)?;
                if let Some(list) = &mut s.role_permissions {
                    for rp in list {
                        remap.node_id(&mut rp.role_id)?;
                    }
                }
            }
            for (ns, list) in &mut defaults {
                *ns = remap.ns(*ns)?;
                for rp in list {
                    remap.node_id(&mut rp.role_id)?;
                }
            }
        }
        let new_ids: HashSet<NodeId, NodeHasher> = nodes.iter().map(|n| n.node_id.clone()).collect();
        if new_ids.len() != nodes.len() {
            return Err(EncodingError::InvalidData("duplicated node in namespace snapshot").into());
        }
        if let Some(n) = nodes.iter().find(|n| self.nodes.contains_key(&n.node_id)) {
            return Err(AddressSpaceError::NodeIdExists(n.node_id.clone()));
        }
        // insert, then complete the references to existing nodes
        let mut external: Vec<(NodeId, Reference)> = Vec::new();
        for n in &nodes {
            for r in &n.references {
                if !new_ids.contains(&r.target) {
                    external.push((n.node_id.clone(), r.clone()));
                }
            }
        }
        let count = nodes.len();
        let mut binary_values: Vec<NodeId> = Vec::new();
        for n in nodes {
            if !identity && has_binary_body(&n) {
                binary_values.push(n.node_id.clone());
            }
            self.insert_raw(n);
        }
        // existing nodes may hold dangling references to the new nodes (models loaded out of
        // order): do not duplicate them. Long reference lists (type nodes) are indexed once.
        let mut indexed: HashMap<NodeId, HashSet<(NodeId, bool, NodeId), NodeHasher>, NodeHasher> =
            HashMap::default();
        for (source, r) in external {
            let Some(target) = self.nodes.get_mut(&r.target) else {
                continue; // reference to a node of a model that is not loaded
            };
            let back = Reference {
                reference_type: r.reference_type.clone(),
                is_forward: !r.is_forward,
                target: source.clone(),
            };
            let exists = if target.references.len() <= 32 {
                target.references.contains(&back)
            } else {
                indexed
                    .entry(r.target.clone())
                    .or_insert_with(|| {
                        target
                            .references
                            .iter()
                            .filter(|x| new_ids.contains(&x.target))
                            .map(|x| (x.reference_type.clone(), x.is_forward, x.target.clone()))
                            .collect()
                    })
                    .contains(&(back.reference_type.clone(), back.is_forward, back.target.clone()))
            };
            if !exists {
                target.references.push(back);
            }
            if r.reference_type == ids::HAS_SUBTYPE && r.is_forward {
                self.supertypes.insert(r.target.clone(), source);
            }
        }
        for (id, s) in security {
            if !s.is_empty() {
                self.security.insert(id, s);
            }
        }
        for (ns, list) in defaults {
            self.default_role_permissions.insert(ns, list);
        }
        if !binary_values.is_empty() {
            warnings.extend(crate::dynamic::remap_binary_values(self, &binary_values, &map));
        }
        self.update_namespace_array();
        Ok(NodesetLoadSummary {
            nodes_added: count,
            namespace_indices: map.iter().skip(1).copied().collect(),
            warnings,
        })
    }
}

fn has_binary_body(n: &Node) -> bool {
    fn variant(v: &Variant) -> bool {
        match v {
            Variant::ExtensionObject(eo) => matches!(eo.body, ExtensionObjectBody::Binary(_)),
            Variant::Array(a) => match &a.values {
                ArrayValues::ExtensionObject(list) => list
                    .iter()
                    .any(|eo| matches!(eo.body, ExtensionObjectBody::Binary(_))),
                ArrayValues::Variant(list) => list.iter().any(variant),
                _ => false,
            },
            _ => false,
        }
    }
    match &n.kind {
        NodeKind::Variable(VariableAttributes {
            value: VariableValue::Static(dv),
            ..
        }) => dv.value.as_ref().is_some_and(variant),
        NodeKind::VariableType(t) => t.value.value.as_ref().is_some_and(variant),
        _ => false,
    }
}

/// Namespace index remapping of a loaded snapshot.
pub(crate) struct Remap<'a> {
    pub map: &'a [u16],
}

impl Remap<'_> {
    pub fn ns(&self, ns: u16) -> Result<u16, AddressSpaceError> {
        self.map
            .get(usize::from(ns))
            .copied()
            .ok_or_else(|| EncodingError::InvalidData("namespace index outside the snapshot table").into())
    }

    pub fn node_id(&self, id: &mut NodeId) -> Result<(), AddressSpaceError> {
        id.namespace = self.ns(id.namespace)?;
        Ok(())
    }

    fn qname(&self, q: &mut QualifiedName) -> Result<(), AddressSpaceError> {
        q.namespace_index = self.ns(q.namespace_index)?;
        Ok(())
    }

    fn expanded(&self, e: &mut ExpandedNodeId) -> Result<(), AddressSpaceError> {
        if e.namespace_uri.is_null() && e.server_index == 0 {
            self.node_id(&mut e.node_id)?;
        }
        Ok(())
    }

    fn node(&self, n: &mut Node) -> Result<(), AddressSpaceError> {
        self.node_id(&mut n.node_id)?;
        self.qname(&mut n.browse_name)?;
        for r in &mut n.references {
            self.node_id(&mut r.reference_type)?;
            self.node_id(&mut r.target)?;
        }
        match &mut n.kind {
            NodeKind::Variable(v) => {
                self.node_id(&mut v.data_type)?;
                if let VariableValue::Static(dv) = &mut v.value
                    && let Some(x) = &mut dv.value
                {
                    self.variant(x, 0)?;
                }
            }
            NodeKind::VariableType(t) => {
                self.node_id(&mut t.data_type)?;
                if let Some(x) = &mut t.value.value {
                    self.variant(x, 0)?;
                }
            }
            NodeKind::DataType(d) => {
                if let Some(def) = &mut d.definition {
                    self.extension_object(def)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn variant(&self, v: &mut Variant, depth: usize) -> Result<(), AddressSpaceError> {
        if depth > 32 {
            return Err(AddressSpaceError::LimitExceeded("value nesting too deep".into()));
        }
        match v {
            Variant::NodeId(n) => self.node_id(n),
            Variant::ExpandedNodeId(e) => self.expanded(e),
            Variant::QualifiedName(q) => self.qname(q),
            Variant::ExtensionObject(eo) => self.extension_object(eo),
            Variant::DataValue(dv) => match &mut dv.value {
                Some(x) => self.variant(x, depth + 1),
                None => Ok(()),
            },
            Variant::Array(a) => match &mut a.values {
                ArrayValues::NodeId(l) => l.iter_mut().try_for_each(|n| self.node_id(n)),
                ArrayValues::ExpandedNodeId(l) => l.iter_mut().try_for_each(|e| self.expanded(e)),
                ArrayValues::QualifiedName(l) => l.iter_mut().try_for_each(|q| self.qname(q)),
                ArrayValues::ExtensionObject(l) => l.iter_mut().try_for_each(|eo| self.extension_object(eo)),
                ArrayValues::Variant(l) => l.iter_mut().try_for_each(|x| self.variant(x, depth + 1)),
                ArrayValues::DataValue(l) => l.iter_mut().try_for_each(|dv| match &mut dv.value {
                    Some(x) => self.variant(x, depth + 1),
                    None => Ok(()),
                }),
                _ => Ok(()),
            },
            _ => Ok(()),
        }
    }

    /// Type id and the NodeIds of the decoded namespace 0 structures found in nodesets.
    fn extension_object(&self, eo: &mut ExtensionObject) -> Result<(), AddressSpaceError> {
        self.node_id(&mut eo.type_id)?;
        let ExtensionObjectBody::Decoded(body) = &mut eo.body else {
            return Ok(());
        };
        let any = body.as_any_mut();
        if let Some(a) = any.downcast_mut::<opcua_rs_types::Argument>() {
            self.node_id(&mut a.data_type)?;
        } else if let Some(d) = any.downcast_mut::<StructureDefinition>() {
            self.node_id(&mut d.default_encoding_id)?;
            self.node_id(&mut d.base_data_type)?;
            for f in d.fields.iter_mut().flatten() {
                self.node_id(&mut f.data_type)?;
            }
        } else if let Some(rp) = any.downcast_mut::<RolePermissionType>() {
            self.node_id(&mut rp.role_id)?;
        }
        Ok(())
    }
}

pub(crate) fn decode_snapshot(bytes: &[u8]) -> Result<AddressSpace, AddressSpaceError> {
    let (body, v2) = if let Some(b) = bytes.strip_prefix(MAGIC.as_slice()) {
        (b, true)
    } else if let Some(b) = bytes.strip_prefix(MAGIC_V1.as_slice()) {
        (b, false)
    } else {
        return Err(AddressSpaceError::Encoding(EncodingError::InvalidData(
            "bad snapshot magic",
        )));
    };
    let opts = snapshot_options();
    let mut dec = Decoder::new(body, &opts);
    let uris: Option<Vec<UaString>> = BinaryDecode::decode(&mut dec)?;
    let nodes = decode_nodes(&mut dec)?;
    let mut space = AddressSpace::new_empty();
    space.namespaces = uris
        .unwrap_or_default()
        .into_iter()
        .map(|u| u.as_str().to_owned())
        .collect();
    if space.namespaces.is_empty() {
        space.namespaces.push(crate::ids::OPC_UA_NAMESPACE.to_owned());
    }
    space.nodes.reserve(nodes.len());
    for node in nodes {
        space.insert_raw(node);
    }
    if v2 {
        let (security, defaults) = decode_security(&mut dec)?;
        for (id, s) in security {
            if !s.is_empty() {
                space.security.insert(id, s);
            }
        }
        for (ns, list) in defaults {
            space.default_role_permissions.insert(ns, list);
        }
    }
    if !dec.is_empty() {
        return Err(EncodingError::TrailingBytes(dec.remaining()).into());
    }
    Ok(space)
}
