//! Compact binary snapshot of an address space, used to embed the preprocessed standard
//! nodeset (`ns0.bin`, generated from `schemas/Opc.Ua.NodeSet2.xml` by
//! `cargo run -p opcua-rs-address-space --example generate_ns0`).
//!
//! Layout (all values with the OPC UA binary encoding of opcua-rs-types):
//! `MAGIC`, namespace URIs (`String[]`), node count (`UInt32`), then per node: node class
//! (`Byte`), NodeId, BrowseName, DisplayName, Description, WriteMask, UserWriteMask, the
//! node class attributes, and the references (`UInt32` count, then reference type NodeId,
//! `Boolean` forward, target NodeId). Both directions of every reference are stored so that
//! decoding needs no index rebuilding beyond the supertype map.

use opcua_rs_types::{
    AccessLevelType, BinaryDecode, BinaryEncode, DataValue, Decoder, DecodingOptions, EncodingError,
    ExtensionObject, LocalizedText, NodeClass, NodeId, QualifiedName, UaString,
};

use crate::address_space::AddressSpace;
use crate::error::AddressSpaceError;
use crate::node::{
    DataTypeAttributes, MethodAttributes, Node, NodeKind, ObjectAttributes, ObjectTypeAttributes, Reference,
    ReferenceTypeAttributes, VariableAttributes, VariableTypeAttributes, VariableValue, ViewAttributes,
};

/// The preprocessed namespace 0.
pub(crate) const NS0_SNAPSHOT: &[u8] = include_bytes!("ns0.bin");

const MAGIC: &[u8; 8] = b"OPCUAAS\x01";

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
        Ok(out)
    }

    /// Restore an address space saved with [`to_snapshot`](Self::to_snapshot).
    pub fn from_snapshot(bytes: &[u8]) -> Result<AddressSpace, AddressSpaceError> {
        decode_snapshot(bytes)
    }
}

pub(crate) fn decode_snapshot(bytes: &[u8]) -> Result<AddressSpace, AddressSpaceError> {
    let body = bytes
        .strip_prefix(MAGIC.as_slice())
        .ok_or(AddressSpaceError::Encoding(EncodingError::InvalidData(
            "bad snapshot magic",
        )))?;
    let opts = DecodingOptions {
        max_message_size: usize::MAX,
        // trusted, possibly large local data (the embedded standard namespace)
        max_decoded_memory: usize::MAX,
        ..Default::default()
    };
    let mut dec = Decoder::new(body, &opts);
    let uris: Option<Vec<UaString>> = BinaryDecode::decode(&mut dec)?;
    let count: u32 = dec.decode()?;
    let count = usize::try_from(count).unwrap_or(0);
    if count > dec.remaining() {
        return Err(EncodingError::InvalidData("node count").into());
    }
    let mut space = AddressSpace::new_empty();
    space.namespaces = uris
        .unwrap_or_default()
        .into_iter()
        .map(|u| u.as_str().to_owned())
        .collect();
    if space.namespaces.is_empty() {
        space.namespaces.push(crate::ids::OPC_UA_NAMESPACE.to_owned());
    }
    space.nodes.reserve(count);
    for _ in 0..count {
        let node = decode_node(&mut dec)?;
        space.insert_raw(node);
    }
    if !dec.is_empty() {
        return Err(EncodingError::TrailingBytes(dec.remaining()).into());
    }
    Ok(space)
}
