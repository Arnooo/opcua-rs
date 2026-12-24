//! Conversion of UANodeSet XML values (Part 6 §5.3 XML encoding) into [`Variant`]s.
//!
//! Structures (extension object bodies) are converted to their *binary* encoding using the
//! `DataTypeDefinition` of their data type found in the address space, so that companion
//! specification types are supported as well as namespace 0 ones. Bodies of namespace 0
//! types are then decoded into the generated Rust structures.

use std::collections::HashMap;

use opcua_rs_types::{
    ArrayValues, BinaryEncode, ByteString, DataValue, DateTime, DecodingOptions, ExpandedNodeId,
    ExtensionObject, ExtensionObjectBody, Guid, LocalizedText, NodeId, QualifiedName, StatusCode,
    StructureDefinition, StructureType, UaString, Variant, VariantArray, VariantTypeId, XmlElement,
    decode_from_slice, encode_to_vec,
};

use super::dom::Element;
use crate::address_space::AddressSpace;
use crate::error::{AddressSpaceError, xml_err};

/// Maximum nesting of structures inside structures / variants.
const MAX_VALUE_DEPTH: usize = 16;

const BUILTIN_NAMES: [&str; 25] = [
    "Boolean",
    "SByte",
    "Byte",
    "Int16",
    "UInt16",
    "Int32",
    "UInt32",
    "Int64",
    "UInt64",
    "Float",
    "Double",
    "String",
    "DateTime",
    "Guid",
    "ByteString",
    "XmlElement",
    "NodeId",
    "ExpandedNodeId",
    "StatusCode",
    "QualifiedName",
    "LocalizedText",
    "ExtensionObject",
    "DataValue",
    "Variant",
    "DiagnosticInfo",
];

fn builtin_by_name(name: &str) -> Option<VariantTypeId> {
    let i = BUILTIN_NAMES.iter().position(|n| *n == name)?;
    VariantTypeId::from_u8(u8::try_from(i + 1).ok()?)
}

/// Context used to interpret node ids, names and structures of one nodeset file.
pub(crate) struct XmlCtx<'a> {
    pub space: &'a AddressSpace,
    /// file namespace index -> server namespace index.
    pub ns_map: &'a [u16],
    pub aliases: &'a HashMap<String, String>,
}

/// How a structure field is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldKind {
    Builtin(VariantTypeId),
    Struct,
    AbstractStruct,
    Enum,
    Variant,
}

impl XmlCtx<'_> {
    pub fn remap_ns(&self, ns: u16) -> Result<u16, AddressSpaceError> {
        self.ns_map
            .get(usize::from(ns))
            .copied()
            .ok_or_else(|| xml_err(format!("namespace index {ns} not declared in NamespaceUris")))
    }

    /// Parse a node id (alias, `i=..`, `ns=1;s=..`, `nsu=uri;i=..`) and remap its namespace.
    pub fn node_id(&self, s: &str) -> Result<NodeId, AddressSpaceError> {
        let s = s.trim();
        let s = self.aliases.get(s).map_or(s, String::as_str);
        if let Some(rest) = s.strip_prefix("nsu=") {
            let (uri, id) = rest
                .split_once(';')
                .ok_or_else(|| xml_err(format!("invalid node id {s}")))?;
            let ns = self
                .space
                .namespace_index(uri)
                .ok_or_else(|| xml_err(format!("unknown namespace URI in node id {s}")))?;
            let mut n: NodeId = id.parse().map_err(|_| xml_err(format!("invalid node id {s}")))?;
            n.namespace = ns;
            return Ok(n);
        }
        let mut n: NodeId = s.parse().map_err(|_| xml_err(format!("invalid node id {s}")))?;
        n.namespace = self.remap_ns(n.namespace)?;
        Ok(n)
    }

    /// Parse a `"1:Name"` browse name and remap its namespace.
    pub fn qualified_name(&self, s: &str) -> Result<QualifiedName, AddressSpaceError> {
        if let Some((ns, name)) = s.split_once(':')
            && let Ok(ns) = ns.parse::<u16>()
        {
            return Ok(QualifiedName::new(self.remap_ns(ns)?, name));
        }
        Ok(QualifiedName::new(0, s))
    }

    pub fn localized_text(&self, e: &Element) -> LocalizedText {
        let locale = e.attr("Locale").or_else(|| e.child_text("Locale"));
        let text = match e.child("Text") {
            Some(t) => t.text.clone(),
            None if e.children.is_empty() => e.text().to_owned(),
            None => String::new(),
        };
        LocalizedText {
            locale: locale.map_or_else(UaString::null, |l| {
                if l.is_empty() { UaString::null() } else { l.into() }
            }),
            text: text.into(),
        }
    }

    // ------------------------------------------------------------------ variants

    /// Parse the content of a `<Value>` element (its single child: `<Int32>`,
    /// `<ListOfString>`, `<ExtensionObject>`, `<Matrix>`...).
    pub fn value(&self, value_elem: &Element) -> Result<Variant, AddressSpaceError> {
        match value_elem.children.first() {
            Some(e) => self.variant(e, 0),
            None => Ok(Variant::Empty),
        }
    }

    fn variant(&self, e: &Element, depth: usize) -> Result<Variant, AddressSpaceError> {
        if depth > MAX_VALUE_DEPTH {
            return Err(AddressSpaceError::LimitExceeded("value nesting too deep".into()));
        }
        if let Some(t) = e.name.strip_prefix("ListOf") {
            let ty = builtin_by_name(t).ok_or_else(|| xml_err(format!("unknown value type {}", e.name)))?;
            let items = e
                .children
                .iter()
                .map(|c| self.scalar(ty, c, depth + 1))
                .collect::<Result<Vec<_>, _>>()?;
            return Ok(Variant::Array(Box::new(VariantArray::new(to_array(ty, items)?))));
        }
        if e.name == "Matrix" {
            let dims: Vec<u32> = match e.child("Dimensions") {
                Some(d) => d
                    .children
                    .iter()
                    .map(|c| {
                        c.text()
                            .parse::<u32>()
                            .map_err(|_| xml_err("invalid matrix dimension"))
                    })
                    .collect::<Result<_, _>>()?,
                None => Vec::new(),
            };
            let elements = e
                .child("Elements")
                .ok_or_else(|| xml_err("matrix without elements"))?;
            let first = elements.children.first().ok_or_else(|| xml_err("empty matrix"))?;
            let ty = builtin_by_name(&first.name).ok_or_else(|| xml_err("unknown matrix element type"))?;
            let items = elements
                .children
                .iter()
                .map(|c| self.scalar(ty, c, depth + 1))
                .collect::<Result<Vec<_>, _>>()?;
            return VariantArray::with_dimensions(to_array(ty, items)?, dims)
                .map(|a| Variant::Array(Box::new(a)))
                .map_err(AddressSpaceError::from);
        }
        let ty = builtin_by_name(&e.name).ok_or_else(|| xml_err(format!("unknown value type {}", e.name)))?;
        self.scalar(ty, e, depth)
    }

    /// Parse a scalar of built-in type `ty` whose XML content is the content of `e`.
    fn scalar(&self, ty: VariantTypeId, e: &Element, depth: usize) -> Result<Variant, AddressSpaceError> {
        use VariantTypeId as T;
        let text = e.text();
        let bad = |what: &str| xml_err(format!("invalid {what} value {text:?}"));
        Ok(match ty {
            T::Null => Variant::Empty,
            T::Boolean => Variant::Boolean(match text {
                "true" | "1" => true,
                "false" | "0" | "" => false,
                _ => return Err(bad("Boolean")),
            }),
            T::SByte => Variant::SByte(int_or_zero(text).map_err(|_| bad("SByte"))?),
            T::Byte => Variant::Byte(int_or_zero(text).map_err(|_| bad("Byte"))?),
            T::Int16 => Variant::Int16(int_or_zero(text).map_err(|_| bad("Int16"))?),
            T::UInt16 => Variant::UInt16(int_or_zero(text).map_err(|_| bad("UInt16"))?),
            T::Int32 => Variant::Int32(int_or_zero(text).map_err(|_| bad("Int32"))?),
            T::UInt32 => Variant::UInt32(int_or_zero(text).map_err(|_| bad("UInt32"))?),
            T::Int64 => Variant::Int64(int_or_zero(text).map_err(|_| bad("Int64"))?),
            T::UInt64 => Variant::UInt64(int_or_zero(text).map_err(|_| bad("UInt64"))?),
            T::Float => Variant::Float(parse_float::<f32>(text).map_err(|_| bad("Float"))?),
            T::Double => Variant::Double(parse_float::<f64>(text).map_err(|_| bad("Double"))?),
            T::String => Variant::String(e.text.clone().into()),
            T::DateTime => Variant::DateTime(if text.is_empty() {
                DateTime::null()
            } else {
                parse_date_time(text).ok_or_else(|| bad("DateTime"))?
            }),
            T::Guid => {
                let s = e.child_text("String").unwrap_or(text);
                Variant::Guid(if s.is_empty() {
                    Guid::default()
                } else {
                    s.parse().map_err(|_| bad("Guid"))?
                })
            }
            T::ByteString => Variant::ByteString(if e.text.is_empty() && e.children.is_empty() {
                ByteString::null()
            } else {
                ByteString::from(base64_decode(text).ok_or_else(|| bad("ByteString"))?)
            }),
            T::XmlElement => Variant::XmlElement(XmlElement::new(text)),
            T::NodeId => Variant::NodeId(Box::new(match e.child_text("Identifier") {
                Some(s) if !s.is_empty() => self.node_id(s)?,
                _ => NodeId::NULL,
            })),
            T::ExpandedNodeId => Variant::ExpandedNodeId(Box::new(match e.child_text("Identifier") {
                Some(s) if !s.is_empty() => ExpandedNodeId::new(self.node_id(s)?),
                _ => ExpandedNodeId::default(),
            })),
            T::StatusCode => Variant::StatusCode(match e.child_text("Code") {
                Some(c) => StatusCode::from_u32(int_or_zero(c).map_err(|_| bad("StatusCode"))?),
                None => StatusCode::GOOD,
            }),
            T::QualifiedName => {
                let ns = match e.child_text("NamespaceIndex") {
                    Some(n) => self.remap_ns(int_or_zero(n).map_err(|_| bad("NamespaceIndex"))?)?,
                    None => 0,
                };
                let name = e.child("Name").map(|n| n.text.clone()).unwrap_or_default();
                Variant::QualifiedName(Box::new(QualifiedName::new(ns, name)))
            }
            T::LocalizedText => Variant::LocalizedText(Box::new(self.localized_text(e))),
            T::ExtensionObject => Variant::ExtensionObject(Box::new(self.extension_object(e, depth + 1)?)),
            T::Variant => match e.child("Value").and_then(|v| v.children.first()) {
                Some(inner) => self.variant(inner, depth + 1)?,
                None => Variant::Empty,
            },
            T::DataValue => {
                let value = match e
                    .child("Value")
                    .and_then(|v| v.child("Value"))
                    .and_then(|v| v.children.first())
                {
                    Some(inner) => Some(self.variant(inner, depth + 1)?),
                    None => None,
                };
                Variant::DataValue(Box::new(DataValue {
                    value,
                    ..Default::default()
                }))
            }
            T::DiagnosticInfo => Variant::DiagnosticInfo(Box::default()),
        })
    }

    // ------------------------------------------------------------------ structures

    /// Parse an `<ExtensionObject>` (or a field element with `TypeId` / `Body` children).
    pub fn extension_object(&self, e: &Element, depth: usize) -> Result<ExtensionObject, AddressSpaceError> {
        if depth > MAX_VALUE_DEPTH {
            return Err(AddressSpaceError::LimitExceeded("value nesting too deep".into()));
        }
        let type_id = match e.child("TypeId").and_then(|t| t.child_text("Identifier")) {
            Some(s) if !s.is_empty() => self.node_id(s)?,
            _ => return Ok(ExtensionObject::null()),
        };
        let Some(body) = e.child("Body").and_then(|b| b.children.first()) else {
            return Ok(ExtensionObject {
                type_id,
                body: ExtensionObjectBody::None,
            });
        };
        let data_type = self
            .space
            .data_type_of_encoding(&type_id)
            .cloned()
            .ok_or_else(|| xml_err(format!("unknown extension object type {type_id}")))?;
        let binary_id = self
            .space
            .binary_encoding_of(&data_type)
            .cloned()
            .ok_or_else(|| xml_err(format!("data type {data_type} has no binary encoding")))?;
        let mut bytes = Vec::new();
        self.encode_structure(&data_type, Some(body), depth + 1, &mut bytes)?;
        let raw = ExtensionObject::from_binary(binary_id.clone(), bytes);
        if binary_id.namespace != 0 {
            return Ok(raw);
        }
        // decode namespace 0 bodies into the generated structures (validates the encoding)
        let opts = DecodingOptions::default();
        let decoded: ExtensionObject = decode_from_slice(&encode_to_vec(&raw)?, &opts)?;
        Ok(decoded)
    }

    fn structure_definition(&self, data_type: &NodeId) -> Result<&StructureDefinition, AddressSpaceError> {
        self.space
            .find_node(data_type)
            .and_then(|n| n.as_data_type())
            .and_then(|d| d.definition.as_ref())
            .and_then(|d| d.inner_as::<StructureDefinition>())
            .ok_or_else(|| xml_err(format!("no structure definition for data type {data_type}")))
    }

    fn field_kind(&self, data_type: &NodeId) -> Result<FieldKind, AddressSpaceError> {
        let mut cur = data_type;
        for _ in 0..64 {
            if let Some(n) = cur.as_ns0_numeric() {
                match n {
                    22 if cur == data_type => return Ok(FieldKind::AbstractStruct),
                    22 => return Ok(FieldKind::Struct),
                    29 => return Ok(FieldKind::Enum),
                    24 | 26 | 27 | 28 => return Ok(FieldKind::Variant),
                    1..=25 => {
                        let t = u8::try_from(n).ok().and_then(VariantTypeId::from_u8);
                        return t.map(FieldKind::Builtin).ok_or_else(|| xml_err("bad builtin"));
                    }
                    _ => {}
                }
            }
            cur = self
                .space
                .supertype(cur)
                .ok_or_else(|| xml_err(format!("cannot resolve the encoding of data type {data_type}")))?;
        }
        Err(xml_err(format!("data type hierarchy too deep for {data_type}")))
    }

    fn encode_structure(
        &self,
        data_type: &NodeId,
        e: Option<&Element>,
        depth: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), AddressSpaceError> {
        if depth > MAX_VALUE_DEPTH {
            return Err(AddressSpaceError::LimitExceeded(
                "structure nesting too deep".into(),
            ));
        }
        let def = self.structure_definition(data_type)?;
        let fields = def.fields.as_deref().unwrap_or_default();
        let child = |name: &str| e.and_then(|e| e.child(name));
        match def.structure_type {
            StructureType::Union => {
                let selected = fields
                    .iter()
                    .enumerate()
                    .find(|(_, f)| child(f.name.as_str()).is_some());
                match selected {
                    Some((i, f)) => {
                        u32::try_from(i + 1).unwrap_or(0).encode(out)?;
                        self.encode_field(&f.data_type, f.value_rank, child(f.name.as_str()), depth, out)?;
                    }
                    None => 0u32.encode(out)?,
                }
            }
            StructureType::StructureWithOptionalFields => {
                let mut mask = 0u32;
                let mut bit = 0;
                for f in fields {
                    if f.is_optional {
                        if child(f.name.as_str()).is_some() {
                            mask |= 1u32.checked_shl(bit).unwrap_or(0);
                        }
                        bit += 1;
                    }
                }
                mask.encode(out)?;
                for f in fields {
                    let c = child(f.name.as_str());
                    if f.is_optional && c.is_none() {
                        continue;
                    }
                    self.encode_field(&f.data_type, f.value_rank, c, depth, out)?;
                }
            }
            _ => {
                for f in fields {
                    self.encode_field(&f.data_type, f.value_rank, child(f.name.as_str()), depth, out)?;
                }
            }
        }
        Ok(())
    }

    fn encode_field(
        &self,
        data_type: &NodeId,
        value_rank: i32,
        e: Option<&Element>,
        depth: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), AddressSpaceError> {
        let kind = self.field_kind(data_type)?;
        if value_rank >= 0 {
            match e {
                None => (-1i32).encode(out)?,
                Some(e) => {
                    i32::try_from(e.children.len())
                        .map_err(|_| AddressSpaceError::LimitExceeded("array too long".into()))?
                        .encode(out)?;
                    for item in &e.children {
                        self.encode_scalar_field(kind, data_type, Some(item), depth, out)?;
                    }
                }
            }
            return Ok(());
        }
        self.encode_scalar_field(kind, data_type, e, depth, out)
    }

    fn encode_scalar_field(
        &self,
        kind: FieldKind,
        data_type: &NodeId,
        e: Option<&Element>,
        depth: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), AddressSpaceError> {
        match kind {
            FieldKind::Builtin(t) => {
                let v = match e {
                    Some(e) => self.scalar(t, e, depth + 1)?,
                    None => default_scalar(t),
                };
                encode_scalar_body(&v, out)
            }
            FieldKind::Enum => {
                let v = match e.map(Element::text) {
                    Some(t) if !t.is_empty() => {
                        parse_enum(t).ok_or_else(|| xml_err(format!("invalid enum value {t}")))?
                    }
                    _ => 0,
                };
                v.encode(out).map_err(AddressSpaceError::from)
            }
            FieldKind::Variant => {
                let v = match e.and_then(|e| e.child("Value")).and_then(|v| v.children.first()) {
                    Some(inner) => self.variant(inner, depth + 1)?,
                    None => Variant::Empty,
                };
                v.encode(out).map_err(AddressSpaceError::from)
            }
            FieldKind::AbstractStruct => {
                let eo = match e {
                    Some(e) => self.extension_object(e, depth + 1)?,
                    None => ExtensionObject::null(),
                };
                eo.encode(out).map_err(AddressSpaceError::from)
            }
            FieldKind::Struct => self.encode_structure(data_type, e, depth + 1, out),
        }
    }
}

fn int_or_zero<T: std::str::FromStr + Default>(s: &str) -> Result<T, T::Err> {
    if s.is_empty() { Ok(T::default()) } else { s.parse() }
}

fn parse_float<T: std::str::FromStr>(s: &str) -> Result<T, T::Err> {
    match s {
        "" => "0".parse(),
        "INF" => "inf".parse(),
        "-INF" => "-inf".parse(),
        _ => s.parse(),
    }
}

/// `"Running_0"` or `"0"`.
pub(crate) fn parse_enum(s: &str) -> Option<i32> {
    s.parse()
        .ok()
        .or_else(|| s.rsplit_once('_').and_then(|(_, n)| n.parse().ok()))
}

fn default_scalar(t: VariantTypeId) -> Variant {
    use VariantTypeId as T;
    match t {
        T::Boolean => Variant::Boolean(false),
        T::SByte => Variant::SByte(0),
        T::Byte => Variant::Byte(0),
        T::Int16 => Variant::Int16(0),
        T::UInt16 => Variant::UInt16(0),
        T::Int32 => Variant::Int32(0),
        T::UInt32 => Variant::UInt32(0),
        T::Int64 => Variant::Int64(0),
        T::UInt64 => Variant::UInt64(0),
        T::Float => Variant::Float(0.0),
        T::Double => Variant::Double(0.0),
        T::String => Variant::String(UaString::null()),
        T::DateTime => Variant::DateTime(DateTime::null()),
        T::Guid => Variant::Guid(Guid::default()),
        T::ByteString => Variant::ByteString(ByteString::null()),
        T::XmlElement => Variant::XmlElement(XmlElement(UaString::null())),
        T::NodeId => Variant::NodeId(Box::default()),
        T::ExpandedNodeId => Variant::ExpandedNodeId(Box::default()),
        T::StatusCode => Variant::StatusCode(StatusCode::GOOD),
        T::QualifiedName => Variant::QualifiedName(Box::default()),
        T::LocalizedText => Variant::LocalizedText(Box::default()),
        T::ExtensionObject => Variant::ExtensionObject(Box::default()),
        T::DataValue => Variant::DataValue(Box::default()),
        T::DiagnosticInfo => Variant::DiagnosticInfo(Box::default()),
        T::Variant | T::Null => Variant::Empty,
    }
}

/// Binary encoding of the value inside a scalar variant (without the variant header).
fn encode_scalar_body(v: &Variant, out: &mut Vec<u8>) -> Result<(), AddressSpaceError> {
    match v {
        Variant::Empty => Ok(()),
        Variant::Boolean(x) => x.encode(out),
        Variant::SByte(x) => x.encode(out),
        Variant::Byte(x) => x.encode(out),
        Variant::Int16(x) => x.encode(out),
        Variant::UInt16(x) => x.encode(out),
        Variant::Int32(x) => x.encode(out),
        Variant::UInt32(x) => x.encode(out),
        Variant::Int64(x) => x.encode(out),
        Variant::UInt64(x) => x.encode(out),
        Variant::Float(x) => x.encode(out),
        Variant::Double(x) => x.encode(out),
        Variant::String(x) => x.encode(out),
        Variant::DateTime(x) => x.encode(out),
        Variant::Guid(x) => x.encode(out),
        Variant::ByteString(x) => x.encode(out),
        Variant::XmlElement(x) => x.encode(out),
        Variant::NodeId(x) => x.encode(out),
        Variant::ExpandedNodeId(x) => x.encode(out),
        Variant::StatusCode(x) => x.encode(out),
        Variant::QualifiedName(x) => x.encode(out),
        Variant::LocalizedText(x) => x.encode(out),
        Variant::ExtensionObject(x) => x.encode(out),
        Variant::DataValue(x) => x.encode(out),
        Variant::DiagnosticInfo(x) => x.encode(out),
        Variant::Array(_) => return Err(xml_err("array where a scalar is expected")),
    }
    .map_err(AddressSpaceError::from)
}

/// Build a typed array from scalars of type `ty`.
fn to_array(ty: VariantTypeId, items: Vec<Variant>) -> Result<ArrayValues, AddressSpaceError> {
    macro_rules! plain {
        ($v:ident) => {
            ArrayValues::$v(
                items
                    .into_iter()
                    .map(|x| match x {
                        Variant::$v(y) => Ok(y),
                        _ => Err(xml_err("mixed array element types")),
                    })
                    .collect::<Result<_, _>>()?,
            )
        };
    }
    macro_rules! boxed {
        ($v:ident) => {
            ArrayValues::$v(
                items
                    .into_iter()
                    .map(|x| match x {
                        Variant::$v(y) => Ok(*y),
                        _ => Err(xml_err("mixed array element types")),
                    })
                    .collect::<Result<_, _>>()?,
            )
        };
    }
    use VariantTypeId as T;
    Ok(match ty {
        T::Null => return Err(xml_err("array of null")),
        T::Boolean => plain!(Boolean),
        T::SByte => plain!(SByte),
        T::Byte => plain!(Byte),
        T::Int16 => plain!(Int16),
        T::UInt16 => plain!(UInt16),
        T::Int32 => plain!(Int32),
        T::UInt32 => plain!(UInt32),
        T::Int64 => plain!(Int64),
        T::UInt64 => plain!(UInt64),
        T::Float => plain!(Float),
        T::Double => plain!(Double),
        T::String => plain!(String),
        T::DateTime => plain!(DateTime),
        T::Guid => plain!(Guid),
        T::ByteString => plain!(ByteString),
        T::XmlElement => plain!(XmlElement),
        T::NodeId => boxed!(NodeId),
        T::ExpandedNodeId => boxed!(ExpandedNodeId),
        T::StatusCode => plain!(StatusCode),
        T::QualifiedName => boxed!(QualifiedName),
        T::LocalizedText => boxed!(LocalizedText),
        T::ExtensionObject => boxed!(ExtensionObject),
        T::DataValue => boxed!(DataValue),
        T::DiagnosticInfo => boxed!(DiagnosticInfo),
        T::Variant => ArrayValues::Variant(items),
    })
}

/// Standard base64 (RFC 4648) decoder ignoring whitespace.
pub(crate) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        }))
    }
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let data = clean
        .strip_suffix(b"==")
        .or_else(|| clean.strip_suffix(b"="))
        .unwrap_or(&clean);
    let mut out = Vec::with_capacity(data.len() * 3 / 4);
    for chunk in data.chunks(4) {
        let mut acc = 0u32;
        for &c in chunk {
            acc = (acc << 6) | val(c)?;
        }
        match chunk.len() {
            4 => {
                let [_, a, b, c] = acc.to_be_bytes();
                out.extend_from_slice(&[a, b, c]);
            }
            3 => {
                let [_, _, a, b] = (acc >> 2).to_be_bytes();
                out.extend_from_slice(&[a, b]);
            }
            2 => {
                let [.., a] = (acc >> 4).to_be_bytes();
                out.push(a);
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Parse an ISO 8601 / xs:dateTime value (`2024-01-02T03:04:05.123Z`, offsets accepted,
/// no zone = UTC).
pub(crate) fn parse_date_time(s: &str) -> Option<DateTime> {
    let (date, time) = s.split_once('T').unwrap_or((s, "00:00:00"));
    let mut d = date.splitn(3, '-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    // bounded: no overflow in what follows
    if !(-9999..=9999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let (clock, offset_secs) = if let Some(c) = time.strip_suffix('Z') {
        (c, 0i64)
    } else if let Some(pos) = time.rfind(['+', '-']) {
        let (c, off) = time.split_at(pos);
        let sign = if off.starts_with('-') { -1 } else { 1 };
        let (oh, om) = off.get(1..)?.split_once(':')?;
        let (oh, om): (i64, i64) = (oh.parse().ok()?, om.parse().ok()?);
        if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
            return None;
        }
        (c, sign * (oh * 3600 + om * 60))
    } else {
        (time, 0)
    };
    let mut t = clock.splitn(3, ':');
    let h: i64 = t.next()?.parse().ok()?;
    let m: i64 = t.next()?.parse().ok()?;
    let sec_str = t.next().unwrap_or("0");
    let (sec, frac) = sec_str.split_once('.').unwrap_or((sec_str, ""));
    let sec: i64 = sec.parse().ok()?;
    // 24:00:00 and leap seconds are valid
    if !(0..=24).contains(&h) || !(0..=59).contains(&m) || !(0..=60).contains(&sec) {
        return None;
    }
    let mut frac_ticks = 0i64;
    for (i, c) in frac.bytes().take(7).enumerate() {
        if !c.is_ascii_digit() {
            return None;
        }
        frac_ticks += i64::from(c - b'0') * 10i64.pow(6 - u32::try_from(i).ok()?);
    }
    // days from civil (H. Hinnant)
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let unix = days * 86_400 + h * 3600 + m * 60 + sec - offset_secs;
    const EPOCH_DIFF_TICKS: i64 = 116_444_736_000_000_000;
    let ticks = unix
        .checked_mul(10_000_000)?
        .checked_add(EPOCH_DIFF_TICKS)?
        .checked_add(frac_ticks)?;
    Some(DateTime::from_ticks(ticks))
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
    fn base64() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGVsbG8h").unwrap(), b"hello!");
        assert_eq!(base64_decode("aGk=").unwrap(), b"hi");
        assert!(base64_decode("a$==").is_none());
    }

    #[test]
    fn date_times() {
        let d = parse_date_time("1970-01-01T00:00:00Z").unwrap();
        assert_eq!(d.to_unix_millis(), 0);
        for bad in [
            "9999999999999999-01-01T00:00:00Z",
            "2026-01-01T9223372036854775807:00:00Z",
            "2026-01-01T00:99:00Z",
            "2026-01-01T00:00:00+9223372036854775807:00",
            "2026-01-01T00:00:00-01:-5",
        ] {
            assert!(parse_date_time(bad).is_none(), "{bad}");
        }
        let d = parse_date_time("2026-07-30T00:00:01.5+01:00").unwrap();
        assert_eq!(d.to_unix_millis(), 1_785_369_601_500 - 3_600_000);
        assert!(parse_date_time("2026-13-01T00:00:00Z").is_none());
    }

    #[test]
    fn enums() {
        assert_eq!(parse_enum("Running_0"), Some(0));
        assert_eq!(parse_enum("7"), Some(7));
        assert_eq!(parse_enum("x"), None);
    }
}
