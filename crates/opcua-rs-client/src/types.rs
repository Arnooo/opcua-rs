//! Custom structures of a server (node-opcua `ExtraDataTypeManager`,
//! `node-opcua-client-dynamic-extension-object`): the data types are browsed, their
//! `DataTypeDefinition` attributes read into a [`TypeDictionary`], and extension objects
//! decoded with it.
//!
//! The dictionary is loaded at the first use, kept for the session, and dropped when the
//! session is recreated (the namespaces of a restarted server may have changed). Everything
//! read from the server is bounded: number of data types, references per type, and the limits
//! of the dynamic decoder.
//!
//! Servers older than OPC UA 1.04 without `DataTypeDefinition` (XML type dictionaries only)
//! are not supported: their structures stay [`ExtensionObject`]s.

use std::collections::HashSet;
use std::sync::Arc;

use opcua_rs_address_space::dynamic::{DynamicStructure, DynamicValue, TypeDictionary};
use opcua_rs_types::{
    ArrayValues, AttributeId, BrowseDescription, BrowseDirection, BrowseResultMask, DataTypeId, DataValue,
    EnumDefinition, ExtensionObject, NodeClass, NodeId, ReadValueId, ReferenceDescription, ReferenceTypeId,
    StatusCode, StructureDefinition, TimestampsToReturn, Variant,
};

use crate::crawler::value_size;
use crate::error::{ClientError, ClientResult};
use crate::pseudo_session::reference_size;
use crate::session::Session;

/// Data types read from a server at most.
pub const MAX_DATA_TYPES: usize = 20_000;
/// References of one data type followed at most.
const MAX_REFERENCES_PER_TYPE: usize = 10_000;
/// Nodes per Browse request.
const BROWSE_BATCH: usize = 100;
/// Attributes per Read request.
const READ_BATCH: usize = 500;

/// Takes the size of something read from the server from what the data types may use.
fn charge(room: &mut usize, size: usize) -> ClientResult<()> {
    match room.checked_sub(size) {
        Some(left) => {
            *room = left;
            Ok(())
        }
        None => {
            tracing::warn!("the data types of the server are too large");
            Err(ClientError::Status(StatusCode::BAD_ENCODING_LIMITS_EXCEEDED))
        }
    }
}

struct DataTypeNode {
    id: NodeId,
    name: String,
}

impl Session {
    /// The data types of the server, for decoding and building its custom structures (cached,
    /// see [`refresh_type_dictionary`](Self::refresh_type_dictionary)).
    pub async fn type_dictionary(&self) -> ClientResult<Arc<TypeDictionary>> {
        // concurrent callers wait for one download
        let mut cached = self.inner().types.lock().await;
        let session_id = self.session_id();
        if let Some((id, d)) = &*cached
            && *id == session_id
        {
            return Ok(d.clone());
        }
        let d = Arc::new(self.load_types().await?);
        *cached = Some((session_id, d.clone()));
        Ok(d)
    }

    /// Reads the data types again (after a model change of the server).
    pub async fn refresh_type_dictionary(&self) -> ClientResult<Arc<TypeDictionary>> {
        *self.inner().types.lock().await = None;
        self.type_dictionary().await
    }

    /// Decodes a custom structure with the types of the server.
    pub async fn decode_extension_object(&self, eo: &ExtensionObject) -> ClientResult<DynamicStructure> {
        let d = self.type_dictionary().await?;
        Ok(d.decode_extension_object(eo, &self.inner().decoding)?)
    }

    /// Converts a value to its dynamic form: extension objects are decoded with the types of
    /// the server, other values are returned as [`DynamicValue::Scalar`].
    pub async fn decode_variant(&self, value: &Variant) -> ClientResult<DynamicValue> {
        match value {
            Variant::ExtensionObject(eo) => Ok(DynamicValue::Structure(Box::new(
                self.decode_extension_object(eo).await?,
            ))),
            Variant::Array(a) => match &a.values {
                ArrayValues::ExtensionObject(list) => {
                    let d = self.type_dictionary().await?;
                    let decoding = &self.inner().decoding;
                    let items: Result<Vec<DynamicValue>, _> = list
                        .iter()
                        .map(|eo| {
                            d.decode_extension_object(eo, decoding)
                                .map(|s| DynamicValue::Structure(Box::new(s)))
                        })
                        .collect();
                    Ok(match (&a.dimensions, items?) {
                        (Some(dims), values) if dims.len() > 1 => DynamicValue::Matrix {
                            dimensions: dims
                                .iter()
                                .map(|d| i32::try_from(*d).unwrap_or(i32::MAX))
                                .collect(),
                            values,
                        },
                        (_, values) => DynamicValue::Array(values),
                    })
                }
                _ => Ok(DynamicValue::Scalar(value.clone())),
            },
            _ => Ok(DynamicValue::Scalar(value.clone())),
        }
    }

    /// Reads the Value of a node and decodes the structures in it. A bad status of the value
    /// becomes [`ClientError::Status`].
    pub async fn read_dynamic_value(&self, node: &NodeId) -> ClientResult<DynamicValue> {
        let dv = self.read_value(node).await?;
        if dv.status().is_bad() {
            return Err(ClientError::Status(dv.status()));
        }
        match &dv.value {
            Some(v) => self.decode_variant(v).await,
            None => Ok(DynamicValue::Null),
        }
    }

    /// Encodes a structure with the types of the server and writes it to the Value of a node.
    pub async fn write_structure(&self, node: &NodeId, value: &DynamicStructure) -> ClientResult<StatusCode> {
        let eo = self.type_dictionary().await?.to_extension_object(value)?;
        self.write_value(node, eo).await
    }

    async fn load_types(&self) -> ClientResult<TypeDictionary> {
        let mut dictionary = TypeDictionary::new();
        // all the types together are limited like one message
        let mut room = self.inner().decoding.max_decoded_memory;
        let mut types: Vec<DataTypeNode> = Vec::new();
        let mut seen: HashSet<NodeId> = HashSet::new();
        let root: NodeId = DataTypeId::BaseDataType.into();
        seen.insert(root.clone());
        let mut frontier = vec![root];
        while !frontier.is_empty() {
            let mut next = Vec::new();
            for batch in frontier.chunks(BROWSE_BATCH) {
                for (parent, references) in batch.iter().zip(self.browse_types(batch, &mut room).await?) {
                    for r in references {
                        if r.node_id.server_index != 0 || !r.node_id.namespace_uri.is_null() {
                            continue;
                        }
                        let id = r.node_id.node_id;
                        if r.reference_type_id == ReferenceTypeId::HasEncoding {
                            if r.browse_name.name.as_str() == "Default Binary" {
                                dictionary.add_encoding(id, parent.clone());
                            }
                        } else if r.reference_type_id == ReferenceTypeId::HasSubtype
                            && r.node_class == NodeClass::DataType
                            && seen.insert(id.clone())
                        {
                            if types.len() >= MAX_DATA_TYPES {
                                tracing::warn!(limit = MAX_DATA_TYPES, "too many data types on the server");
                                return Err(ClientError::Status(StatusCode::BAD_ENCODING_LIMITS_EXCEEDED));
                            }
                            dictionary.add_subtype(id.clone(), parent.clone());
                            types.push(DataTypeNode {
                                id: id.clone(),
                                name: r.browse_name.name.as_str().to_owned(),
                            });
                            next.push(id);
                        }
                    }
                }
            }
            frontier = next;
        }
        for batch in types.chunks(READ_BATCH / 2) {
            let ids: Vec<ReadValueId> = batch
                .iter()
                .flat_map(|t| {
                    [AttributeId::DataTypeDefinition, AttributeId::IsAbstract]
                        .map(|a| ReadValueId::new(t.id.clone(), a))
                })
                .collect();
            let values = self.read_with(&ids, TimestampsToReturn::Neither, 0.0).await?;
            charge(&mut room, values.iter().map(value_size).sum())?;
            for (t, v) in batch.iter().zip(values.chunks(2)) {
                self.add_type(&mut dictionary, t, v);
            }
        }
        tracing::debug!(
            types = types.len(),
            structures = dictionary.structure_count(),
            "data types of the server read"
        );
        Ok(dictionary)
    }

    /// `values`: DataTypeDefinition and IsAbstract. Types without definition are normal
    /// (simple and abstract types, old servers).
    fn add_type(&self, dictionary: &mut TypeDictionary, t: &DataTypeNode, values: &[DataValue]) {
        let [definition, is_abstract] = values else {
            return;
        };
        if matches!(is_abstract.value, Some(Variant::Boolean(true))) {
            dictionary.set_abstract(t.id.clone(), true);
        }
        let Some(Variant::ExtensionObject(eo)) = &definition.value else {
            return;
        };
        let decoding = &self.inner().decoding;
        if let Ok(d) = eo.decode_inner::<StructureDefinition>(decoding) {
            dictionary.add_structure(t.id.clone(), &t.name, d);
        } else if let Ok(d) = eo.decode_inner::<EnumDefinition>(decoding) {
            dictionary.add_enum(t.id.clone(), &t.name, d);
        } else {
            tracing::debug!(data_type = %t.id, "DataTypeDefinition ignored: neither a structure nor an enumeration");
        }
    }

    /// Forward references of data types, continuation points followed. A type that cannot be
    /// browsed has none.
    async fn browse_types(
        &self,
        types: &[NodeId],
        room: &mut usize,
    ) -> ClientResult<Vec<Vec<ReferenceDescription>>> {
        let descriptions: Vec<BrowseDescription> = types
            .iter()
            .map(|id| BrowseDescription {
                node_id: id.clone(),
                browse_direction: BrowseDirection::Forward,
                reference_type_id: ReferenceTypeId::References.into(),
                include_subtypes: true,
                node_class_mask: 0,
                result_mask: BrowseResultMask::All.as_i32().unsigned_abs(),
            })
            .collect();
        let limit = self.inner().client.config.browse_max_references_per_node;
        let results = self.browse_raw(&descriptions, limit).await?;
        let mut out = Vec::with_capacity(results.len());
        for mut result in results {
            let mut references = Vec::new();
            loop {
                let page = result.references.take().unwrap_or_default();
                // an empty page with a continuation point could go on forever
                let progress = !page.is_empty();
                charge(room, page.iter().map(reference_size).sum())?;
                references.extend(page);
                let cp = result.continuation_point;
                if cp.as_bytes().is_empty() {
                    break;
                }
                let release = !progress || references.len() >= MAX_REFERENCES_PER_TYPE;
                let next = self.browse_next(std::slice::from_ref(&cp), release).await?;
                match next.into_iter().next() {
                    Some(r) if !release => result = r,
                    _ => break,
                }
            }
            out.push(references);
        }
        Ok(out)
    }
}
