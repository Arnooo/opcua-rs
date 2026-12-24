//! Runtime codec of structures known only by their `DataTypeDefinition` (port of
//! node-opcua `node-opcua-client-dynamic-extension-object`, model part).
//!
//! A [`TypeDictionary`] holds the `StructureDefinition` / `EnumDefinition` of data types —
//! built from an address space ([`TypeDictionary::from_address_space`]) or filled by a client
//! from the DataTypeDefinition attributes it browsed ([`TypeDictionary::add_structure`]...).
//! It decodes the binary body of an `ExtensionObject` into a generic [`DynamicStructure`]
//! tree and encodes it back. Structures with optional fields, unions, subtyped values,
//! arrays and matrices, nested (and recursive) custom structures, enumerations, abstract
//! fields (`Structure` ⇒ ExtensionObject, `BaseDataType` / `Number`... ⇒ Variant) are
//! supported.
//!
//! # Limits
//!
//! Decoding is bounded for untrusted input: string / array lengths, recursion depth and
//! decoded memory follow the [`DecodingOptions`] (the nested structures count towards
//! `max_recursion_depth`), and [`DynamicLimits`] caps the nesting depth and the total number
//! of decoded values. The decoder never panics; malformed input yields an
//! [`EncodingError`]. [`TypeDictionary::decode_body`] is the fuzz entry point.
//!
//! ```
//! use opcua_rs_address_space::dynamic::*;
//! use opcua_rs_types::*;
//!
//! let mut dict = TypeDictionary::new();
//! let point = NodeId::numeric(1, 3001);
//! dict.add_structure(point.clone(), "Point", StructureDefinition {
//!     default_encoding_id: NodeId::numeric(1, 3002),
//!     base_data_type: DataTypeId::Structure.into(),
//!     structure_type: StructureType::Structure,
//!     fields: Some(vec![
//!         StructureField { name: "X".into(), data_type: DataTypeId::Double.into(), value_rank: -1, ..Default::default() },
//!         StructureField { name: "Y".into(), data_type: DataTypeId::Double.into(), value_rank: -1, ..Default::default() },
//!     ]),
//! });
//! let mut s = DynamicStructure::new(point.clone());
//! s.set("X", DynamicValue::Scalar(Variant::Double(1.0)));
//! s.set("Y", DynamicValue::Scalar(Variant::Double(2.0)));
//! let eo = dict.to_extension_object(&s)?;
//! assert_eq!(eo.type_id, NodeId::numeric(1, 3002));
//! let back = dict.decode_extension_object(&eo, &DecodingOptions::default())?;
//! assert_eq!(back, s);
//! # Ok::<(), EncodingError>(())
//! ```

use std::collections::{HashMap, HashSet};

use opcua_rs_types::{
    BinaryDecode, BinaryEncode, ByteString, DataValue, DateTime, Decoder, DecodingOptions, DiagnosticInfo,
    EncodingError, EnumDefinition, ExpandedNodeId, ExtensionObject, ExtensionObjectBody, Guid, LocalizedText,
    NodeClass, NodeId, QualifiedName, StatusCode, StructureDefinition, StructureField, StructureType,
    UaString, Variant, VariantTypeId, XmlElement,
};

use crate::address_space::AddressSpace;
use crate::node::NodeKind;

/// Limits of the dynamic decoder, on top of the [`DecodingOptions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DynamicLimits {
    /// Maximum structure nesting depth (default 32).
    pub max_depth: usize,
    /// Maximum number of values decoded for one structure, all levels and array elements
    /// included (default 1 000 000).
    pub max_values: usize,
}

impl Default for DynamicLimits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_values: 1_000_000,
        }
    }
}

/// A value of a [`DynamicStructure`] field.
#[derive(Debug, Clone, PartialEq)]
pub enum DynamicValue {
    /// Null array (length -1).
    Null,
    /// A built-in scalar (`Variant::Int32`...). For fields of an abstract built-in type
    /// (`BaseDataType`, `Number`...) the decoded Variant itself; for fields of the abstract
    /// `Structure` type whose encoding is unknown, a `Variant::ExtensionObject`.
    Scalar(Variant),
    /// An enumeration value.
    Enum(i32),
    /// A nested structure.
    Structure(Box<DynamicStructure>),
    /// A one-dimensional array.
    Array(Vec<DynamicValue>),
    /// A multi-dimensional array (ValueRank > 1): dimensions and flattened values.
    Matrix {
        /// Length of each dimension.
        dimensions: Vec<i32>,
        /// Values, the last dimension varying fastest.
        values: Vec<DynamicValue>,
    },
}

/// A field of a [`DynamicStructure`].
#[derive(Debug, Clone, PartialEq)]
pub struct DynamicField {
    /// Field name (as in the StructureDefinition).
    pub name: String,
    /// Value.
    pub value: DynamicValue,
}

/// A structure decoded from its DataTypeDefinition.
///
/// `fields` holds the fields in definition order. Absent optional fields are not present;
/// a union holds its selected field only (none for the null union).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DynamicStructure {
    /// The DataType node of the structure.
    pub data_type: NodeId,
    /// The fields.
    pub fields: Vec<DynamicField>,
}

impl DynamicStructure {
    /// An empty structure of `data_type`.
    pub fn new(data_type: NodeId) -> Self {
        Self {
            data_type,
            fields: Vec::new(),
        }
    }

    /// The value of a field.
    pub fn get(&self, name: &str) -> Option<&DynamicValue> {
        self.fields.iter().find(|f| f.name == name).map(|f| &f.value)
    }

    /// Set (or add) a field.
    pub fn set(&mut self, name: &str, value: DynamicValue) {
        match self.fields.iter_mut().find(|f| f.name == name) {
            Some(f) => f.value = value,
            None => self.fields.push(DynamicField {
                name: name.to_owned(),
                value,
            }),
        }
    }

    /// Remove a field (optional field absent / union reset).
    pub fn remove(&mut self, name: &str) -> Option<DynamicValue> {
        let i = self.fields.iter().position(|f| f.name == name)?;
        Some(self.fields.remove(i).value)
    }
}

/// Encoding family of a field data type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldKind {
    Builtin(VariantTypeId),
    /// Abstract built-in (BaseDataType, Number, Integer, UInteger): encoded as Variant.
    Variant,
    Enum,
    /// Abstract structure (Structure itself or an abstract subtype): ExtensionObject.
    ExtensionObject,
    /// Concrete structure with a definition: encoded inline.
    Structure,
}

#[derive(Debug, Clone)]
struct StructInfo {
    name: String,
    definition: StructureDefinition,
}

/// Definitions of the data types used by the dynamic codec.
#[derive(Debug, Clone, Default)]
pub struct TypeDictionary {
    structures: HashMap<NodeId, StructInfo>,
    enums: HashMap<NodeId, (String, EnumDefinition)>,
    /// binary encoding id -> data type
    encodings: HashMap<NodeId, NodeId>,
    /// data type -> supertype
    supertypes: HashMap<NodeId, NodeId>,
    abstract_types: HashSet<NodeId>,
    limits: DynamicLimits,
}

fn invalid(msg: &'static str) -> EncodingError {
    EncodingError::InvalidData(msg)
}

fn mismatch() -> EncodingError {
    EncodingError::Encoding("dynamic value does not match the field data type")
}

struct DecodeState {
    values: usize,
    /// Bytes of the names and type ids copied from the definitions.
    names: usize,
}

impl TypeDictionary {
    /// An empty dictionary (namespace 0 built-in types are always known).
    pub fn new() -> Self {
        Self::default()
    }

    /// Every DataType of an address space (namespace 0 and companion models): structure and
    /// enumeration definitions, binary encodings, supertypes and abstract flags.
    pub fn from_address_space(space: &AddressSpace) -> Self {
        let mut d = Self::new();
        for n in space.nodes() {
            let NodeKind::DataType(attrs) = &n.kind else {
                continue;
            };
            if attrs.is_abstract {
                d.abstract_types.insert(n.node_id.clone());
            }
            if let Some(p) = space.supertype(&n.node_id) {
                d.supertypes.insert(n.node_id.clone(), p.clone());
            }
            if let Some(enc) = space.binary_encoding_of(&n.node_id) {
                d.encodings.insert(enc.clone(), n.node_id.clone());
            }
            let Some(def) = &attrs.definition else { continue };
            if let Some(s) = def.inner_as::<StructureDefinition>() {
                d.structures.insert(
                    n.node_id.clone(),
                    StructInfo {
                        name: n.browse_name.name.as_str().to_owned(),
                        definition: s.clone(),
                    },
                );
            } else if let Some(e) = def.inner_as::<EnumDefinition>() {
                d.enums.insert(
                    n.node_id.clone(),
                    (n.browse_name.name.as_str().to_owned(), e.clone()),
                );
            }
        }
        d
    }

    /// Set the limits of the decoder.
    pub fn set_limits(&mut self, limits: DynamicLimits) {
        self.limits = limits;
    }

    /// The limits of the decoder.
    pub fn limits(&self) -> DynamicLimits {
        self.limits
    }

    /// Add a structure (`definition.default_encoding_id` is registered as its binary
    /// encoding when not null; `definition.base_data_type` as its supertype).
    pub fn add_structure(&mut self, data_type: NodeId, name: &str, definition: StructureDefinition) {
        if !definition.default_encoding_id.is_null() {
            self.encodings
                .insert(definition.default_encoding_id.clone(), data_type.clone());
        }
        if !definition.base_data_type.is_null() {
            self.supertypes
                .insert(data_type.clone(), definition.base_data_type.clone());
        } else {
            self.supertypes
                .insert(data_type.clone(), opcua_rs_types::DataTypeId::Structure.into());
        }
        self.structures.insert(
            data_type,
            StructInfo {
                name: name.to_owned(),
                definition,
            },
        );
    }

    /// Add an enumeration.
    pub fn add_enum(&mut self, data_type: NodeId, name: &str, definition: EnumDefinition) {
        self.supertypes
            .entry(data_type.clone())
            .or_insert_with(|| opcua_rs_types::DataTypeId::Enumeration.into());
        self.enums.insert(data_type, (name.to_owned(), definition));
    }

    /// Declare `data_type` as a subtype of `supertype` (simple types such as a custom
    /// `String` alias, option sets, abstract structures...).
    pub fn add_subtype(&mut self, data_type: NodeId, supertype: NodeId) {
        self.supertypes.insert(data_type, supertype);
    }

    /// Mark a data type as abstract (fields of an abstract structure type are encoded as
    /// ExtensionObject).
    pub fn set_abstract(&mut self, data_type: NodeId, is_abstract: bool) {
        if is_abstract {
            self.abstract_types.insert(data_type);
        } else {
            self.abstract_types.remove(&data_type);
        }
    }

    /// Register the binary encoding id of a data type.
    pub fn add_encoding(&mut self, encoding_id: NodeId, data_type: NodeId) {
        self.encodings.insert(encoding_id, data_type);
    }

    /// The StructureDefinition of a data type.
    pub fn structure_definition(&self, data_type: &NodeId) -> Option<&StructureDefinition> {
        self.structures.get(data_type).map(|s| &s.definition)
    }

    /// The EnumDefinition of a data type.
    pub fn enum_definition(&self, data_type: &NodeId) -> Option<&EnumDefinition> {
        self.enums.get(data_type).map(|e| &e.1)
    }

    /// The name of a data type registered as structure or enumeration.
    pub fn type_name(&self, data_type: &NodeId) -> Option<&str> {
        self.structures
            .get(data_type)
            .map(|s| s.name.as_str())
            .or_else(|| self.enums.get(data_type).map(|e| e.0.as_str()))
    }

    /// The name of an enumeration value.
    pub fn enum_value_name(&self, data_type: &NodeId, value: i32) -> Option<&str> {
        self.enums
            .get(data_type)?
            .1
            .fields
            .as_ref()?
            .iter()
            .find(|f| f.value == i64::from(value))
            .map(|f| f.name.as_str())
    }

    /// The data type of a binary encoding id.
    pub fn data_type_of_encoding(&self, encoding_id: &NodeId) -> Option<&NodeId> {
        self.encodings.get(encoding_id)
    }

    /// The binary encoding id of a structure.
    pub fn binary_encoding_of(&self, data_type: &NodeId) -> Option<NodeId> {
        if let Some(s) = self.structures.get(data_type)
            && !s.definition.default_encoding_id.is_null()
        {
            return Some(s.definition.default_encoding_id.clone());
        }
        self.encodings
            .iter()
            .filter(|(_, dt)| *dt == data_type)
            .map(|(enc, _)| enc.clone())
            .min()
    }

    /// Number of structures known.
    pub fn structure_count(&self) -> usize {
        self.structures.len()
    }

    fn field_kind(&self, data_type: &NodeId) -> Result<FieldKind, EncodingError> {
        let mut cur = data_type;
        for _ in 0..64 {
            if let Some(n) = cur.as_ns0_numeric() {
                match n {
                    22 => {
                        let abstract_field = cur == data_type
                            || self.abstract_types.contains(data_type)
                            || !self.structures.contains_key(data_type);
                        return Ok(if abstract_field {
                            FieldKind::ExtensionObject
                        } else {
                            FieldKind::Structure
                        });
                    }
                    29 => return Ok(FieldKind::Enum),
                    24 | 26 | 27 | 28 => return Ok(FieldKind::Variant),
                    1..=21 | 23 | 25 => {
                        let t = u8::try_from(n).ok().and_then(VariantTypeId::from_u8);
                        return t
                            .map(FieldKind::Builtin)
                            .ok_or_else(|| invalid("bad built-in type"));
                    }
                    _ => {}
                }
            }
            if self.enums.contains_key(cur) {
                return Ok(FieldKind::Enum);
            }
            cur = match self.supertypes.get(cur) {
                Some(p) => p,
                None if self.structures.contains_key(cur) => {
                    return Ok(if self.abstract_types.contains(cur) {
                        FieldKind::ExtensionObject
                    } else {
                        FieldKind::Structure
                    });
                }
                None => return Err(invalid("unknown field data type")),
            };
        }
        Err(invalid("data type hierarchy too deep"))
    }

    // ------------------------------------------------------------------------ decoding

    /// Decode the body of an ExtensionObject. Binary bodies of known encodings are decoded
    /// with the definition; already decoded namespace 0 bodies are re-encoded and decoded
    /// (the dictionary then needs their definitions, e.g. from
    /// [`from_address_space`](Self::from_address_space)).
    pub fn decode_extension_object(
        &self,
        eo: &ExtensionObject,
        options: &DecodingOptions,
    ) -> Result<DynamicStructure, EncodingError> {
        let data_type = self
            .encodings
            .get(&eo.type_id)
            .cloned()
            .or_else(|| {
                self.structures
                    .contains_key(&eo.type_id)
                    .then(|| eo.type_id.clone())
            })
            .ok_or(invalid("unknown extension object encoding"))?;
        match &eo.body {
            ExtensionObjectBody::Binary(b) => self.decode_body(&data_type, b.as_bytes(), options),
            ExtensionObjectBody::Decoded(inner) => {
                let mut bytes = Vec::with_capacity(inner.dyn_byte_len());
                inner.dyn_encode(&mut bytes)?;
                self.decode_body(&data_type, &bytes, options)
            }
            ExtensionObjectBody::None => Err(invalid("extension object without body")),
            ExtensionObjectBody::Xml(_) => Err(invalid("XML extension object bodies are not supported")),
        }
    }

    /// Decode a binary structure body of `data_type` (fuzz entry point: bounded, never
    /// panics). Trailing bytes are an error.
    pub fn decode_body(
        &self,
        data_type: &NodeId,
        bytes: &[u8],
        options: &DecodingOptions,
    ) -> Result<DynamicStructure, EncodingError> {
        if bytes.len() > options.max_message_size {
            return Err(EncodingError::LimitExceeded {
                what: "structure body",
                length: bytes.len(),
                limit: options.max_message_size,
            });
        }
        let mut dec = Decoder::new(bytes, options);
        let s = self.decode_structure(data_type, &mut dec)?;
        if !dec.is_empty() {
            return Err(EncodingError::TrailingBytes(dec.remaining()));
        }
        Ok(s)
    }

    /// Decode a structure of `data_type` from a decoder (streaming variant of
    /// [`decode_body`](Self::decode_body)).
    pub fn decode_structure(
        &self,
        data_type: &NodeId,
        dec: &mut Decoder<'_>,
    ) -> Result<DynamicStructure, EncodingError> {
        let mut state = DecodeState { values: 0, names: 0 };
        self.decode_struct(data_type, dec, 0, &mut state)
    }

    /// Accounts for a name or a type id copied from a definition: they come from the peer too,
    /// and are repeated for every element of an array.
    fn count_name(
        state: &mut DecodeState,
        len: usize,
        options: &DecodingOptions,
    ) -> Result<(), EncodingError> {
        state.names = state.names.saturating_add(len);
        if state.names > options.max_decoded_memory {
            return Err(EncodingError::LimitExceeded {
                what: "dynamic structure names",
                length: state.names,
                limit: options.max_decoded_memory,
            });
        }
        Ok(())
    }

    fn count(&self, state: &mut DecodeState, n: usize) -> Result<(), EncodingError> {
        state.values = state.values.saturating_add(n);
        if state.values > self.limits.max_values {
            return Err(EncodingError::LimitExceeded {
                what: "dynamic structure values",
                length: state.values,
                limit: self.limits.max_values,
            });
        }
        Ok(())
    }

    fn decode_struct(
        &self,
        data_type: &NodeId,
        dec: &mut Decoder<'_>,
        depth: usize,
        state: &mut DecodeState,
    ) -> Result<DynamicStructure, EncodingError> {
        if depth > self.limits.max_depth {
            return Err(EncodingError::DepthExceeded(
                u32::try_from(depth).unwrap_or(u32::MAX),
            ));
        }
        let info = self
            .structures
            .get(data_type)
            .ok_or(invalid("no structure definition for data type"))?;
        let def = &info.definition;
        let fields = def.fields.as_deref().unwrap_or_default();
        let mut out = DynamicStructure::new(data_type.clone());
        self.count(state, 1)?;
        Self::count_name(state, data_type.byte_len(), dec.options())?;
        match def.structure_type {
            StructureType::Union | StructureType::UnionWithSubtypedValues => {
                let switch = u32::decode(dec)?;
                if switch == 0 {
                    return Ok(out);
                }
                let index = usize::try_from(switch - 1).map_err(|_| invalid("union switch"))?;
                let f = fields.get(index).ok_or(invalid("unknown union switch value"))?;
                let subtyped = def.structure_type == StructureType::UnionWithSubtypedValues && f.is_optional;
                let value = self.decode_field(f, subtyped, dec, depth, state)?;
                out.fields.push(DynamicField {
                    name: f.name.as_str().to_owned(),
                    value,
                });
            }
            StructureType::StructureWithOptionalFields => {
                let mask = u32::decode(dec)?;
                let mut bit = 0u32;
                for f in fields {
                    if f.is_optional {
                        let present = mask & 1u32.checked_shl(bit).unwrap_or(0) != 0;
                        bit += 1;
                        if !present {
                            continue;
                        }
                    }
                    let value = self.decode_field(f, false, dec, depth, state)?;
                    out.fields.push(DynamicField {
                        name: f.name.as_str().to_owned(),
                        value,
                    });
                }
            }
            StructureType::Structure | StructureType::StructureWithSubtypedValues => {
                let subtyped_struct = def.structure_type == StructureType::StructureWithSubtypedValues;
                for f in fields {
                    let value = self.decode_field(f, subtyped_struct && f.is_optional, dec, depth, state)?;
                    out.fields.push(DynamicField {
                        name: f.name.as_str().to_owned(),
                        value,
                    });
                }
            }
        }
        Ok(out)
    }

    fn effective_kind(&self, f: &StructureField, subtyped: bool) -> Result<FieldKind, EncodingError> {
        let kind = self.field_kind(&f.data_type)?;
        Ok(match (subtyped, kind) {
            (true, FieldKind::Structure) => FieldKind::ExtensionObject,
            (true, FieldKind::Builtin(_) | FieldKind::Enum) => FieldKind::Variant,
            (_, k) => k,
        })
    }

    fn decode_field(
        &self,
        f: &StructureField,
        subtyped: bool,
        dec: &mut Decoder<'_>,
        depth: usize,
        state: &mut DecodeState,
    ) -> Result<DynamicValue, EncodingError> {
        let kind = self.effective_kind(f, subtyped)?;
        Self::count_name(state, f.name.as_str().len(), dec.options())?;
        match f.value_rank {
            r if r > 1 => {
                let dims: Option<Vec<i32>> = dec.decode()?;
                let dims = dims.unwrap_or_default();
                let mut total: usize = 1;
                for d in &dims {
                    let d = usize::try_from(*d).map_err(|_| invalid("negative matrix dimension"))?;
                    total = total
                        .checked_mul(d)
                        .filter(|t| *t <= dec.options().max_array_length)
                        .ok_or(invalid("matrix too large"))?;
                }
                let n = dec.read_array_length()?.unwrap_or(0);
                if n != total {
                    return Err(invalid("matrix dimensions do not match the value count"));
                }
                let values = self.decode_elements(kind, &f.data_type, n, dec, depth, state)?;
                Ok(DynamicValue::Matrix {
                    dimensions: dims,
                    values,
                })
            }
            0 | 1 => match dec.read_array_length()? {
                None => Ok(DynamicValue::Null),
                Some(n) => Ok(DynamicValue::Array(self.decode_elements(
                    kind,
                    &f.data_type,
                    n,
                    dec,
                    depth,
                    state,
                )?)),
            },
            _ => self.decode_scalar(kind, &f.data_type, dec, depth, state),
        }
    }

    fn decode_elements(
        &self,
        kind: FieldKind,
        data_type: &NodeId,
        n: usize,
        dec: &mut Decoder<'_>,
        depth: usize,
        state: &mut DecodeState,
    ) -> Result<Vec<DynamicValue>, EncodingError> {
        if n > dec.remaining() {
            // every element takes at least one byte
            return Err(EncodingError::EndOfStream {
                needed: n,
                remaining: dec.remaining(),
            });
        }
        self.count(state, n)?;
        dec.charge_array::<DynamicValue>(n)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.decode_scalar(kind, data_type, dec, depth, state)?);
        }
        Ok(out)
    }

    fn decode_scalar(
        &self,
        kind: FieldKind,
        data_type: &NodeId,
        dec: &mut Decoder<'_>,
        depth: usize,
        state: &mut DecodeState,
    ) -> Result<DynamicValue, EncodingError> {
        self.count(state, 1)?;
        Ok(match kind {
            FieldKind::Builtin(t) => DynamicValue::Scalar(decode_builtin(t, dec)?),
            FieldKind::Enum => DynamicValue::Enum(i32::decode(dec)?),
            FieldKind::Variant => DynamicValue::Scalar(dec.with_nested(Variant::decode)?),
            FieldKind::ExtensionObject => {
                let eo: ExtensionObject = dec.with_nested(ExtensionObject::decode)?;
                self.decode_nested_extension_object(eo, dec.options(), depth, state)?
            }
            FieldKind::Structure => {
                let s = dec.with_nested(|d| self.decode_struct(data_type, d, depth + 1, state))?;
                DynamicValue::Structure(Box::new(s))
            }
        })
    }

    fn decode_nested_extension_object(
        &self,
        eo: ExtensionObject,
        options: &DecodingOptions,
        depth: usize,
        state: &mut DecodeState,
    ) -> Result<DynamicValue, EncodingError> {
        if let ExtensionObjectBody::Binary(b) = &eo.body
            && let Some(dt) = self.encodings.get(&eo.type_id)
            && self.structures.contains_key(dt)
        {
            let mut dec = Decoder::new(b.as_bytes(), options);
            let s = self.decode_struct(dt, &mut dec, depth + 1, state)?;
            if !dec.is_empty() {
                return Err(EncodingError::TrailingBytes(dec.remaining()));
            }
            return Ok(DynamicValue::Structure(Box::new(s)));
        }
        Ok(DynamicValue::Scalar(Variant::ExtensionObject(Box::new(eo))))
    }

    // ------------------------------------------------------------------------ encoding

    /// Encode a structure into an ExtensionObject with a binary body (type id: the binary
    /// encoding of its data type).
    pub fn to_extension_object(&self, s: &DynamicStructure) -> Result<ExtensionObject, EncodingError> {
        let encoding = self
            .binary_encoding_of(&s.data_type)
            .ok_or(EncodingError::Encoding("no binary encoding for the data type"))?;
        let mut body = Vec::new();
        self.encode_body(s, &mut body)?;
        Ok(ExtensionObject::from_binary(encoding, body))
    }

    /// Encode the binary body of a structure.
    pub fn encode_body(&self, s: &DynamicStructure, out: &mut Vec<u8>) -> Result<(), EncodingError> {
        self.encode_struct(s, out, 0)
    }

    fn encode_struct(
        &self,
        s: &DynamicStructure,
        out: &mut Vec<u8>,
        depth: usize,
    ) -> Result<(), EncodingError> {
        if depth > self.limits.max_depth {
            return Err(EncodingError::DepthExceeded(
                u32::try_from(depth).unwrap_or(u32::MAX),
            ));
        }
        let info = self
            .structures
            .get(&s.data_type)
            .ok_or(EncodingError::Encoding("no structure definition for data type"))?;
        let def = &info.definition;
        let fields = def.fields.as_deref().unwrap_or_default();
        if let Some(unknown) = s
            .fields
            .iter()
            .find(|v| !fields.iter().any(|f| f.name.as_str() == v.name))
        {
            let _ = unknown;
            return Err(EncodingError::Encoding("unknown field in dynamic structure"));
        }
        match def.structure_type {
            StructureType::Union | StructureType::UnionWithSubtypedValues => {
                if s.fields.len() > 1 {
                    return Err(EncodingError::Encoding("a union has at most one field"));
                }
                match s.fields.first() {
                    None => 0u32.encode(out)?,
                    Some(v) => {
                        let (i, f) = fields
                            .iter()
                            .enumerate()
                            .find(|(_, f)| f.name.as_str() == v.name)
                            .ok_or(EncodingError::Encoding("unknown union field"))?;
                        u32::try_from(i + 1)
                            .map_err(|_| EncodingError::Encoding("union too large"))?
                            .encode(out)?;
                        let subtyped =
                            def.structure_type == StructureType::UnionWithSubtypedValues && f.is_optional;
                        self.encode_field(f, subtyped, &v.value, out, depth)?;
                    }
                }
            }
            StructureType::StructureWithOptionalFields => {
                let mut mask = 0u32;
                let mut bit = 0u32;
                for f in fields {
                    if f.is_optional {
                        if s.get(f.name.as_str()).is_some() {
                            mask |= 1u32.checked_shl(bit).unwrap_or(0);
                        }
                        bit += 1;
                    }
                }
                mask.encode(out)?;
                for f in fields {
                    match s.get(f.name.as_str()) {
                        Some(v) => self.encode_field(f, false, v, out, depth)?,
                        None if f.is_optional => {}
                        None => return Err(EncodingError::Encoding("missing mandatory field")),
                    }
                }
            }
            StructureType::Structure | StructureType::StructureWithSubtypedValues => {
                let subtyped_struct = def.structure_type == StructureType::StructureWithSubtypedValues;
                for f in fields {
                    let v = s
                        .get(f.name.as_str())
                        .ok_or(EncodingError::Encoding("missing mandatory field"))?;
                    self.encode_field(f, subtyped_struct && f.is_optional, v, out, depth)?;
                }
            }
        }
        Ok(())
    }

    fn encode_field(
        &self,
        f: &StructureField,
        subtyped: bool,
        v: &DynamicValue,
        out: &mut Vec<u8>,
        depth: usize,
    ) -> Result<(), EncodingError> {
        let kind = self.effective_kind(f, subtyped)?;
        match (f.value_rank, v) {
            (r, DynamicValue::Matrix { dimensions, values }) if r > 1 => {
                Some(dimensions.clone()).encode(out)?;
                i32::try_from(values.len())
                    .map_err(|_| EncodingError::Encoding("array too long"))?
                    .encode(out)?;
                for x in values {
                    self.encode_scalar(kind, x, out, depth)?;
                }
                Ok(())
            }
            (r, DynamicValue::Null) if r >= 0 => (-1i32).encode(out),
            (0 | 1, DynamicValue::Array(values)) => {
                i32::try_from(values.len())
                    .map_err(|_| EncodingError::Encoding("array too long"))?
                    .encode(out)?;
                for x in values {
                    self.encode_scalar(kind, x, out, depth)?;
                }
                Ok(())
            }
            (r, _) if r >= 0 => Err(mismatch()),
            (_, v) => self.encode_scalar(kind, v, out, depth),
        }
    }

    fn encode_scalar(
        &self,
        kind: FieldKind,
        v: &DynamicValue,
        out: &mut Vec<u8>,
        depth: usize,
    ) -> Result<(), EncodingError> {
        match (kind, v) {
            (FieldKind::Builtin(t), DynamicValue::Scalar(x)) => encode_builtin(t, x, out),
            (FieldKind::Enum, DynamicValue::Enum(e)) => e.encode(out),
            (FieldKind::Enum, DynamicValue::Scalar(Variant::Int32(e))) => e.encode(out),
            (FieldKind::Variant, DynamicValue::Scalar(x)) => x.encode(out),
            (FieldKind::Variant, DynamicValue::Enum(e)) => Variant::Int32(*e).encode(out),
            (FieldKind::Variant, DynamicValue::Structure(s)) => {
                Variant::ExtensionObject(Box::new(self.to_extension_object(s)?)).encode(out)
            }
            (FieldKind::ExtensionObject, DynamicValue::Scalar(Variant::ExtensionObject(eo))) => {
                eo.encode(out)
            }
            (FieldKind::ExtensionObject, DynamicValue::Scalar(Variant::Empty)) => {
                ExtensionObject::null().encode(out)
            }
            (FieldKind::ExtensionObject, DynamicValue::Structure(s)) => {
                let encoding = self
                    .binary_encoding_of(&s.data_type)
                    .ok_or(EncodingError::Encoding("no binary encoding for the data type"))?;
                let mut body = Vec::new();
                self.encode_struct(s, &mut body, depth + 1)?;
                ExtensionObject::from_binary(encoding, body).encode(out)
            }
            (FieldKind::Structure, DynamicValue::Structure(s)) => self.encode_struct(s, out, depth + 1),
            _ => Err(mismatch()),
        }
    }
}

fn decode_builtin(t: VariantTypeId, dec: &mut Decoder<'_>) -> Result<Variant, EncodingError> {
    use VariantTypeId as T;
    Ok(match t {
        T::Null => Variant::Empty,
        T::Boolean => Variant::Boolean(dec.decode()?),
        T::SByte => Variant::SByte(dec.decode()?),
        T::Byte => Variant::Byte(dec.decode()?),
        T::Int16 => Variant::Int16(dec.decode()?),
        T::UInt16 => Variant::UInt16(dec.decode()?),
        T::Int32 => Variant::Int32(dec.decode()?),
        T::UInt32 => Variant::UInt32(dec.decode()?),
        T::Int64 => Variant::Int64(dec.decode()?),
        T::UInt64 => Variant::UInt64(dec.decode()?),
        T::Float => Variant::Float(dec.decode()?),
        T::Double => Variant::Double(dec.decode()?),
        T::String => Variant::String(dec.decode::<UaString>()?),
        T::DateTime => Variant::DateTime(dec.decode::<DateTime>()?),
        T::Guid => Variant::Guid(dec.decode::<Guid>()?),
        T::ByteString => Variant::ByteString(dec.decode::<ByteString>()?),
        T::XmlElement => Variant::XmlElement(dec.decode::<XmlElement>()?),
        T::NodeId => Variant::NodeId(Box::new(dec.decode::<NodeId>()?)),
        T::ExpandedNodeId => Variant::ExpandedNodeId(Box::new(dec.decode::<ExpandedNodeId>()?)),
        T::StatusCode => Variant::StatusCode(dec.decode::<StatusCode>()?),
        T::QualifiedName => Variant::QualifiedName(Box::new(dec.decode::<QualifiedName>()?)),
        T::LocalizedText => Variant::LocalizedText(Box::new(dec.decode::<LocalizedText>()?)),
        T::ExtensionObject => Variant::ExtensionObject(Box::new(dec.with_nested(ExtensionObject::decode)?)),
        T::DataValue => Variant::DataValue(Box::new(dec.with_nested(DataValue::decode)?)),
        T::Variant => dec.with_nested(Variant::decode)?,
        T::DiagnosticInfo => Variant::DiagnosticInfo(Box::new(dec.with_nested(DiagnosticInfo::decode)?)),
    })
}

fn encode_builtin(t: VariantTypeId, v: &Variant, out: &mut Vec<u8>) -> Result<(), EncodingError> {
    use VariantTypeId as T;
    match (t, v) {
        (T::Boolean, Variant::Boolean(x)) => x.encode(out),
        (T::SByte, Variant::SByte(x)) => x.encode(out),
        (T::Byte, Variant::Byte(x)) => x.encode(out),
        (T::Int16, Variant::Int16(x)) => x.encode(out),
        (T::UInt16, Variant::UInt16(x)) => x.encode(out),
        (T::Int32, Variant::Int32(x)) => x.encode(out),
        (T::UInt32, Variant::UInt32(x)) => x.encode(out),
        (T::Int64, Variant::Int64(x)) => x.encode(out),
        (T::UInt64, Variant::UInt64(x)) => x.encode(out),
        (T::Float, Variant::Float(x)) => x.encode(out),
        (T::Double, Variant::Double(x)) => x.encode(out),
        (T::String, Variant::String(x)) => x.encode(out),
        (T::DateTime, Variant::DateTime(x)) => x.encode(out),
        (T::Guid, Variant::Guid(x)) => x.encode(out),
        (T::ByteString, Variant::ByteString(x)) => x.encode(out),
        (T::XmlElement, Variant::XmlElement(x)) => x.encode(out),
        (T::NodeId, Variant::NodeId(x)) => x.encode(out),
        (T::ExpandedNodeId, Variant::ExpandedNodeId(x)) => x.encode(out),
        (T::StatusCode, Variant::StatusCode(x)) => x.encode(out),
        (T::QualifiedName, Variant::QualifiedName(x)) => x.encode(out),
        (T::LocalizedText, Variant::LocalizedText(x)) => x.encode(out),
        (T::ExtensionObject, Variant::ExtensionObject(x)) => x.encode(out),
        (T::DataValue, Variant::DataValue(x)) => x.encode(out),
        (T::Variant, x) => x.encode(out),
        (T::DiagnosticInfo, Variant::DiagnosticInfo(x)) => x.encode(out),
        // null values of the nullable built-ins
        (T::String, Variant::Empty) => UaString::null().encode(out),
        (T::ByteString, Variant::Empty) => ByteString::null().encode(out),
        (T::NodeId, Variant::Empty) => NodeId::NULL.encode(out),
        (T::ExtensionObject, Variant::Empty) => ExtensionObject::null().encode(out),
        _ => Err(mismatch()),
    }
}

// ---------------------------------------------------------------------------- remapping

fn remap_dynamic(v: &mut DynamicValue, map: &[u16], depth: usize) -> Result<(), EncodingError> {
    if depth > 64 {
        return Err(EncodingError::DepthExceeded(64));
    }
    let ns = |i: u16| {
        map.get(usize::from(i))
            .copied()
            .ok_or(invalid("namespace index outside the table"))
    };
    match v {
        DynamicValue::Null | DynamicValue::Enum(_) => Ok(()),
        DynamicValue::Scalar(x) => match x {
            Variant::NodeId(n) => {
                n.namespace = ns(n.namespace)?;
                Ok(())
            }
            Variant::ExpandedNodeId(e) if e.namespace_uri.is_null() => {
                e.node_id.namespace = ns(e.node_id.namespace)?;
                Ok(())
            }
            Variant::QualifiedName(q) => {
                q.namespace_index = ns(q.namespace_index)?;
                Ok(())
            }
            Variant::ExtensionObject(eo) => {
                eo.type_id.namespace = ns(eo.type_id.namespace)?;
                Ok(())
            }
            _ => Ok(()),
        },
        // the data types of decoded structures come from the (remapped) dictionary
        DynamicValue::Structure(s) => s
            .fields
            .iter_mut()
            .try_for_each(|f| remap_dynamic(&mut f.value, map, depth + 1)),
        DynamicValue::Array(list) | DynamicValue::Matrix { values: list, .. } => {
            list.iter_mut().try_for_each(|x| remap_dynamic(x, map, depth + 1))
        }
    }
}

/// Re-encode the binary companion structure values of freshly loaded snapshot nodes whose
/// namespace indexes were remapped (the NodeIds / QualifiedNames inside the bodies still
/// use the indexes of the snapshot). Returns warnings for the bodies left untouched.
pub(crate) fn remap_binary_values(space: &mut AddressSpace, nodes: &[NodeId], map: &[u16]) -> Vec<String> {
    let dict = TypeDictionary::from_address_space(space);
    let opts = DecodingOptions::default();
    let mut warnings = Vec::new();
    let recode = |eo: &mut ExtensionObject, warnings: &mut Vec<String>, node: &NodeId| {
        if !matches!(eo.body, ExtensionObjectBody::Binary(_)) {
            return;
        }
        let result = dict.decode_extension_object(eo, &opts).and_then(|mut s| {
            for f in &mut s.fields {
                remap_dynamic(&mut f.value, map, 0)?;
            }
            dict.to_extension_object(&s)
        });
        match result {
            Ok(x) => *eo = x,
            Err(e) => warnings.push(format!("value of {node}: structure not remapped ({e})")),
        }
    };
    for id in nodes {
        let value = match space.nodes.get_mut(id).map(|n| &mut n.kind) {
            Some(NodeKind::Variable(crate::node::VariableAttributes {
                value: crate::node::VariableValue::Static(dv),
                ..
            })) => dv.value.as_mut(),
            Some(NodeKind::VariableType(t)) => t.value.value.as_mut(),
            _ => None,
        };
        let Some(v) = value else { continue };
        match v {
            Variant::ExtensionObject(eo) => recode(eo, &mut warnings, id),
            Variant::Array(a) => {
                if let opcua_rs_types::ArrayValues::ExtensionObject(list) = &mut a.values {
                    for eo in list {
                        recode(eo, &mut warnings, id);
                    }
                }
            }
            _ => {}
        }
    }
    warnings
}

impl AddressSpace {
    /// A [`TypeDictionary`] of every data type of the address space
    /// ([`TypeDictionary::from_address_space`]).
    pub fn type_dictionary(&self) -> TypeDictionary {
        TypeDictionary::from_address_space(self)
    }

    /// `true` if `id` is a DataType node.
    pub fn is_data_type(&self, id: &NodeId) -> bool {
        self.find_node(id)
            .is_some_and(|n| n.node_class() == NodeClass::DataType)
    }
}
