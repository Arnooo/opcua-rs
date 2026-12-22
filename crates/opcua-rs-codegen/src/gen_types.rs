//! Generation of structures and enumerations from a binary schema dictionary.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::Error;
use crate::bsd::{Dictionary, EnumType, Field, StructType, TypeRef};
use crate::names::{const_ident, doc, field_ident, type_ident};

macro_rules! w {
    ($o:expr) => { $o.push('\n') };
    ($o:expr, $($t:tt)*) => {{ $o.push_str(&format!($($t)*)); $o.push('\n'); }};
}

/// Built-in types implemented by hand in opcua-rs-types; their schema definitions are
/// skipped.
pub const BUILTIN_STRUCTS: &[&str] = &[
    "XmlElement",
    "TwoByteNodeId",
    "FourByteNodeId",
    "NumericNodeId",
    "StringNodeId",
    "GuidNodeId",
    "ByteStringNodeId",
    "NodeId",
    "ExpandedNodeId",
    "DiagnosticInfo",
    "QualifiedName",
    "LocalizedText",
    "DataValue",
    "ExtensionObject",
    "Variant",
];

/// Enumerations implemented by hand or without values.
pub const BUILTIN_ENUMS: &[&str] = &["NodeIdType", "Enumeration"];

/// Rust type of a built-in schema type.
fn builtin_rust_type(t: &TypeRef) -> Option<&'static str> {
    Some(match t.name.as_str() {
        "Boolean" => "bool",
        "SByte" => "i8",
        "Byte" => "u8",
        "Int16" => "i16",
        "UInt16" => "u16",
        "Int32" => "i32",
        "UInt32" => "u32",
        "Int64" => "i64",
        "UInt64" => "u64",
        "Float" => "f32",
        "Double" => "f64",
        "String" | "CharArray" => "UaString",
        "DateTime" => "DateTime",
        "Guid" => "Guid",
        "ByteString" => "ByteString",
        "XmlElement" => "XmlElement",
        "NodeId" => "NodeId",
        "ExpandedNodeId" => "ExpandedNodeId",
        "StatusCode" => "StatusCode",
        "QualifiedName" => "QualifiedName",
        "LocalizedText" => "LocalizedText",
        "ExtensionObject" => "ExtensionObject",
        "DataValue" => "DataValue",
        "Variant" => "Variant",
        "DiagnosticInfo" => "DiagnosticInfo",
        _ => return None,
    })
}

/// Ids of a structure, looked up in NodeIds.csv.
#[derive(Debug, Clone, Copy)]
pub struct StructIds {
    pub data_type: u32,
    pub binary_encoding: u32,
    pub json_encoding: Option<u32>,
}

#[derive(Debug, Clone)]
enum FieldTy {
    Scalar(String),
    Array(String),
}

#[derive(Debug, Clone)]
struct GenField {
    ident: String,
    /// Name in the schema (JSON member name).
    json_name: String,
    ty: FieldTy,
    /// Bit of the encoding mask for optional fields.
    optional_bit: Option<u32>,
    /// Field participates in a cycle of scalar fields: boxed.
    boxed: bool,
    /// Field participates in any type cycle: decoded one nesting level deeper.
    nested: bool,
}

impl GenField {
    fn rust_type(&self) -> String {
        let base = match &self.ty {
            FieldTy::Scalar(t) if self.boxed => format!("Box<{t}>"),
            FieldTy::Scalar(t) => t.clone(),
            FieldTy::Array(t) if self.optional_bit.is_some() => format!("Vec<{t}>"),
            FieldTy::Array(t) => format!("Option<Vec<{t}>>"),
        };
        if self.optional_bit.is_some() {
            format!("Option<{base}>")
        } else {
            base
        }
    }
}

#[derive(Debug, Clone)]
struct UnionArm {
    variant: String,
    /// Name in the schema (JSON member name).
    json_name: String,
    ty: FieldTy,
    value: u32,
    boxed: bool,
    nested: bool,
}

#[derive(Debug, Clone)]
enum Shape {
    Plain(Vec<GenField>),
    Optional { mask_bits: u32, fields: Vec<GenField> },
    Union(Vec<UnionArm>),
}

/// Analysed model of a dictionary, ready for emission.
pub struct Model<'a> {
    dict: &'a Dictionary,
    enums: BTreeMap<String, &'a EnumType>,
    structs: BTreeMap<String, &'a StructType>,
}

impl<'a> Model<'a> {
    pub fn new(dict: &'a Dictionary) -> Self {
        let enums = dict
            .enums
            .iter()
            .filter(|e| !BUILTIN_ENUMS.contains(&e.name.as_str()))
            .map(|e| (e.name.clone(), e))
            .collect();
        let structs = dict
            .structs
            .iter()
            .filter(|s| !BUILTIN_STRUCTS.contains(&s.name.as_str()))
            .map(|s| (s.name.clone(), s))
            .collect();
        Self { dict, enums, structs }
    }

    /// Structures to generate, in schema order.
    pub fn structs(&self) -> impl Iterator<Item = &'a StructType> + '_ {
        self.dict
            .structs
            .iter()
            .filter(|s| self.structs.contains_key(&s.name))
    }

    /// Enumerations to generate, in schema order.
    pub fn enums(&self) -> impl Iterator<Item = &'a EnumType> + '_ {
        self.dict
            .enums
            .iter()
            .filter(|e| self.enums.contains_key(&e.name))
    }

    fn rust_type(&self, t: &TypeRef) -> Result<String, Error> {
        let builtin = if t.prefix == "opc" || t.prefix == "ua" {
            builtin_rust_type(t)
        } else {
            None
        };
        if let Some(b) = builtin {
            return Ok(b.to_owned());
        }
        if self.structs.contains_key(&t.name) || self.enums.contains_key(&t.name) {
            return Ok(type_ident(&t.name));
        }
        Err(Error(format!(
            "unsupported type reference {}:{}",
            t.prefix, t.name
        )))
    }

    /// `true` if `target` is reachable from struct `from` through struct fields (only scalar
    /// fields when `scalar_only`).
    fn reaches(&self, from: &str, target: &str, scalar_only: bool, seen: &mut BTreeSet<String>) -> bool {
        if !seen.insert(from.to_owned()) {
            return false;
        }
        let Some(s) = self.structs.get(from) else {
            return false;
        };
        s.fields
            .iter()
            .filter(|f| !scalar_only || f.length_field.is_none())
            .any(|f| {
                self.structs.contains_key(&f.type_ref.name)
                    && (f.type_ref.name == target
                        || self.reaches(&f.type_ref.name, target, scalar_only, seen))
            })
    }

    /// (boxed, nested) for field `f` of struct `owner`.
    fn recursion(&self, owner: &str, f: &Field) -> (bool, bool) {
        let t = &f.type_ref.name;
        if !self.structs.contains_key(t) {
            return (false, false);
        }
        let nested = t == owner || self.reaches(t, owner, false, &mut BTreeSet::new());
        let boxed =
            f.length_field.is_none() && (t == owner || self.reaches(t, owner, true, &mut BTreeSet::new()));
        (boxed, nested)
    }

    fn shape(&self, s: &StructType) -> Result<Shape, Error> {
        let length_fields: BTreeSet<&str> = s
            .fields
            .iter()
            .filter_map(|f| f.length_field.as_deref())
            .collect();
        let is_union = s.base.as_ref().is_some_and(|b| b.name == "Union")
            || s.fields.iter().any(|f| f.switch_value.is_some());
        if is_union {
            let mut arms = Vec::new();
            for f in &s.fields {
                if f.name == "SwitchField" || length_fields.contains(f.name.as_str()) {
                    continue;
                }
                let value = f
                    .switch_value
                    .ok_or_else(|| Error(format!("union {} field {} has no SwitchValue", s.name, f.name)))?;
                let t = self.rust_type(&f.type_ref)?;
                let ty = if f.length_field.is_some() {
                    FieldTy::Array(t)
                } else {
                    FieldTy::Scalar(t)
                };
                let (boxed, nested) = self.recursion(&s.name, f);
                arms.push(UnionArm {
                    variant: type_ident(&f.name),
                    json_name: f.name.clone(),
                    ty,
                    value,
                    boxed,
                    nested,
                });
            }
            return Ok(Shape::Union(arms));
        }

        let mut bits: HashMap<&str, u32> = HashMap::new();
        let mut bit_pos = 0u32;
        let mut fields = Vec::new();
        let mut idents = BTreeSet::new();
        for f in &s.fields {
            if f.type_ref.prefix == "opc" && f.type_ref.name == "Bit" {
                bits.insert(f.name.as_str(), bit_pos);
                bit_pos += f.length.unwrap_or(1);
                continue;
            }
            if length_fields.contains(f.name.as_str()) {
                continue;
            }
            let optional_bit = match &f.switch_field {
                None => None,
                Some(sw) => Some(
                    *bits
                        .get(sw.as_str())
                        .ok_or_else(|| Error(format!("{}.{}: unknown switch field {sw}", s.name, f.name)))?,
                ),
            };
            let t = self.rust_type(&f.type_ref)?;
            let ty = if f.length_field.is_some() {
                FieldTy::Array(t)
            } else {
                FieldTy::Scalar(t)
            };
            let (boxed, nested) = self.recursion(&s.name, f);
            if boxed && optional_bit.is_none() {
                return Err(Error(format!(
                    "{}.{}: mandatory recursive field cannot be encoded",
                    s.name, f.name
                )));
            }
            let ident = field_ident(&f.name);
            if !idents.insert(ident.clone()) {
                return Err(Error(format!("{}: duplicate field identifier {ident}", s.name)));
            }
            fields.push(GenField {
                ident,
                json_name: f.name.clone(),
                ty,
                optional_bit,
                boxed,
                nested,
            });
        }
        if bit_pos == 0 {
            Ok(Shape::Plain(fields))
        } else {
            if !matches!(bit_pos, 8 | 16 | 32) {
                return Err(Error(format!("{}: encoding mask of {bit_pos} bits", s.name)));
            }
            Ok(Shape::Optional {
                mask_bits: bit_pos,
                fields,
            })
        }
    }
}

fn doc_lines(out: &mut String, d: Option<&str>, fallback: &str) {
    match d {
        Some(d) if !d.trim().is_empty() => w!(out, "/// {}", doc(d)),
        _ => w!(out, "/// {fallback}"),
    }
}

fn emit_enum(out: &mut String, e: &EnumType) -> Result<(), Error> {
    let name = type_ident(&e.name);
    if e.option_set {
        let int = match e.bits {
            8 => "u8",
            16 => "u16",
            32 => "u32",
            64 => "u64",
            b => return Err(Error(format!("option set {} with {b} bits", e.name))),
        };
        doc_lines(
            out,
            e.doc.as_deref(),
            &format!("Option set `{}` (bit mask).", e.name),
        );
        w!(
            out,
            "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]"
        );
        w!(out, "pub struct {name}(pub {int});");
        w!(out);
        w!(out, "impl {name} {{");
        let mut seen = BTreeSet::new();
        for (v, value) in &e.values {
            let c = const_ident(v);
            if !seen.insert(c.clone()) {
                return Err(Error(format!("option set {}: duplicate constant {c}", e.name)));
            }
            w!(out, "    /// `{v}`");
            w!(out, "    pub const {c}: Self = Self({value});");
        }
        w!(out, "    /// The raw bits.");
        w!(out, "    pub const fn bits(self) -> {int} {{ self.0 }}");
        w!(out, "    /// Build from raw bits.");
        w!(
            out,
            "    pub const fn from_bits(bits: {int}) -> Self {{ Self(bits) }}"
        );
        w!(out, "    /// `true` if all bits of `other` are set.");
        w!(
            out,
            "    pub const fn contains(self, other: Self) -> bool {{ self.0 & other.0 == other.0 }}"
        );
        w!(out, "    /// `true` if no bit is set.");
        w!(out, "    pub const fn is_empty(self) -> bool {{ self.0 == 0 }}");
        w!(out, "    /// Set the bits of `other`.");
        w!(
            out,
            "    pub fn insert(&mut self, other: Self) {{ self.0 |= other.0; }}"
        );
        w!(out, "    /// Clear the bits of `other`.");
        w!(
            out,
            "    pub fn remove(&mut self, other: Self) {{ self.0 &= !other.0; }}"
        );
        w!(out, "}}");
        w!(out);
        w!(out, "impl std::ops::BitOr for {name} {{");
        w!(out, "    type Output = Self;");
        w!(
            out,
            "    fn bitor(self, rhs: Self) -> Self {{ Self(self.0 | rhs.0) }}"
        );
        w!(out, "}}");
        w!(out);
        w!(out, "impl std::ops::BitOrAssign for {name} {{");
        w!(
            out,
            "    fn bitor_assign(&mut self, rhs: Self) {{ self.0 |= rhs.0; }}"
        );
        w!(out, "}}");
        w!(out);
        w!(out, "impl std::ops::BitAnd for {name} {{");
        w!(out, "    type Output = Self;");
        w!(
            out,
            "    fn bitand(self, rhs: Self) -> Self {{ Self(self.0 & rhs.0) }}"
        );
        w!(out, "}}");
        w!(out);
        w!(out, "impl BinaryEncode for {name} {{");
        w!(out, "    fn byte_len(&self) -> usize {{ self.0.byte_len() }}");
        w!(
            out,
            "    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {{ self.0.encode(buf) }}"
        );
        w!(out, "}}");
        w!(out);
        w!(out, "impl BinaryDecode for {name} {{");
        w!(
            out,
            "    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {{ Ok(Self({int}::decode(dec)?)) }}"
        );
        w!(out, "}}");
        w!(out);
        w!(out, "impl JsonEncode for {name} {{");
        w!(
            out,
            "    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {{ self.0.json_encode(enc) }}"
        );
        w!(out, "    fn json_is_default(&self) -> bool {{ self.0 == 0 }}");
        w!(out, "}}");
        w!(out);
        w!(out, "impl JsonDecode for {name} {{");
        w!(
            out,
            "    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {{ Ok(Self({int}::json_decode(value, dec)?)) }}"
        );
        w!(out, "}}");
        w!(out);
        return Ok(());
    }

    if e.bits != 32 {
        return Err(Error(format!("enumeration {} with {} bits", e.name, e.bits)));
    }
    if e.values.is_empty() {
        return Err(Error(format!("enumeration {} has no value", e.name)));
    }
    let mut values = BTreeSet::new();
    for (v, value) in &e.values {
        if !values.insert(*value) {
            return Err(Error(format!(
                "enumeration {}: duplicate value {value} ({v})",
                e.name
            )));
        }
        if i32::try_from(*value).is_err() {
            return Err(Error(format!(
                "enumeration {}: value {value} out of range",
                e.name
            )));
        }
    }
    doc_lines(out, e.doc.as_deref(), &format!("Enumeration `{}`.", e.name));
    w!(
        out,
        "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]"
    );
    w!(out, "#[repr(i32)]");
    w!(out, "pub enum {name} {{");
    for (i, (v, value)) in e.values.iter().enumerate() {
        w!(out, "    /// `{v}` ({value})");
        if i == 0 {
            w!(out, "    #[default]");
        }
        w!(out, "    {} = {value},", type_ident(v));
    }
    w!(out, "}}");
    w!(out);
    w!(out, "impl {name} {{");
    w!(out, "    /// The numeric value.");
    w!(out, "    pub const fn as_i32(self) -> i32 {{ self as i32 }}");
    w!(out, "    /// The symbolic name.");
    w!(out, "    pub const fn name(self) -> &'static str {{");
    w!(out, "        match self {{");
    for (v, _) in &e.values {
        w!(out, "            Self::{} => \"{v}\",", type_ident(v));
    }
    w!(out, "        }}");
    w!(out, "    }}");
    w!(out, "}}");
    w!(out);
    w!(out, "impl TryFrom<i32> for {name} {{");
    w!(out, "    type Error = EncodingError;");
    w!(out, "    fn try_from(v: i32) -> Result<Self, EncodingError> {{");
    w!(out, "        match v {{");
    for (v, value) in &e.values {
        w!(out, "            {value} => Ok(Self::{}),", type_ident(v));
    }
    w!(
        out,
        "            _ => Err(EncodingError::InvalidEnumValue {{ type_name: \"{}\", value: v.into() }}),",
        e.name
    );
    w!(out, "        }}");
    w!(out, "    }}");
    w!(out, "}}");
    w!(out);
    w!(out, "impl From<{name}> for i32 {{");
    w!(out, "    fn from(v: {name}) -> Self {{ v as i32 }}");
    w!(out, "}}");
    w!(out);
    w!(out, "impl BinaryEncode for {name} {{");
    w!(out, "    fn byte_len(&self) -> usize {{ 4 }}");
    w!(
        out,
        "    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {{ (*self as i32).encode(buf) }}"
    );
    w!(out, "}}");
    w!(out);
    w!(out, "impl BinaryDecode for {name} {{");
    w!(
        out,
        "    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {{ Self::try_from(i32::decode(dec)?) }}"
    );
    w!(out, "}}");
    w!(out);
    w!(out, "impl JsonEncode for {name} {{");
    w!(
        out,
        "    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {{ json::encode_enum(enc, self.as_i32(), self.name()) }}"
    );
    w!(
        out,
        "    fn json_is_default(&self) -> bool {{ self.as_i32() == 0 && *self == Self::default() }}"
    );
    w!(out, "}}");
    w!(out);
    w!(out, "impl JsonDecode for {name} {{");
    w!(
        out,
        "    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {{ Self::try_from(json::decode_enum(value, dec)?) }}"
    );
    w!(out, "}}");
    w!(out);
    Ok(())
}

fn decode_expr(nested: bool) -> &'static str {
    if nested {
        "dec.with_nested(BinaryDecode::decode)?"
    } else {
        "dec.decode()?"
    }
}

fn emit_struct(
    out: &mut String,
    model: &Model<'_>,
    s: &StructType,
    ids: Option<StructIds>,
) -> Result<(), Error> {
    let name = type_ident(&s.name);
    let shape = model.shape(s)?;
    doc_lines(out, s.doc.as_deref(), &format!("Structure `{}`.", s.name));
    match &shape {
        Shape::Union(arms) => {
            w!(out, "#[derive(Debug, Clone, PartialEq, Default)]");
            w!(out, "pub enum {name} {{");
            w!(out, "    /// No field selected (switch value 0).");
            w!(out, "    #[default]");
            w!(out, "    Null,");
            for a in arms {
                let t = match &a.ty {
                    FieldTy::Scalar(t) if a.boxed => format!("Box<{t}>"),
                    FieldTy::Scalar(t) => t.clone(),
                    FieldTy::Array(t) => format!("Vec<{t}>"),
                };
                w!(out, "    /// Switch value {}.", a.value);
                w!(out, "    {}({t}),", a.variant);
            }
            w!(out, "}}");
            w!(out);
            w!(out, "impl BinaryEncode for {name} {{");
            w!(out, "    fn byte_len(&self) -> usize {{");
            w!(out, "        4 + match self {{");
            w!(out, "            Self::Null => 0,");
            for a in arms {
                if a.nested {
                    w!(
                        out,
                        "            Self::{}(v) => crate::encoding::nested_byte_len(|| v.byte_len()),",
                        a.variant
                    );
                } else {
                    w!(out, "            Self::{}(v) => v.byte_len(),", a.variant);
                }
            }
            w!(out, "        }}");
            w!(out, "    }}");
            w!(
                out,
                "    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {{"
            );
            w!(out, "        match self {{");
            w!(out, "            Self::Null => 0u32.encode(buf),");
            for a in arms {
                let guard = if a.nested {
                    "let _depth = crate::encoding::EncodeDepthGuard::enter()?; "
                } else {
                    ""
                };
                w!(
                    out,
                    "            Self::{}(v) => {{ {guard}{}u32.encode(buf)?; v.encode(buf) }}",
                    a.variant,
                    a.value
                );
            }
            w!(out, "        }}");
            w!(out, "    }}");
            w!(out, "}}");
            w!(out);
            w!(out, "impl BinaryDecode for {name} {{");
            w!(
                out,
                "    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {{"
            );
            w!(out, "        Ok(match u32::decode(dec)? {{");
            w!(out, "            0 => Self::Null,");
            for a in arms {
                w!(
                    out,
                    "            {} => Self::{}({}),",
                    a.value,
                    a.variant,
                    decode_expr(a.nested)
                );
            }
            w!(
                out,
                "            _ => return Err(EncodingError::InvalidData(\"unknown union switch value\")),"
            );
            w!(out, "        }})");
            w!(out, "    }}");
            w!(out, "}}");
            w!(out);
        }
        Shape::Plain(fields) | Shape::Optional { fields, .. } => {
            w!(out, "#[derive(Debug, Clone, PartialEq, Default)]");
            w!(out, "pub struct {name} {{");
            for f in fields {
                w!(out, "    pub {}: {},", f.ident, f.rust_type());
            }
            w!(out, "}}");
            w!(out);
            let mask = match &shape {
                Shape::Optional { mask_bits, .. } => Some(match mask_bits {
                    8 => "u8",
                    16 => "u16",
                    _ => "u32",
                }),
                _ => None,
            };
            w!(out, "impl BinaryEncode for {name} {{");
            w!(out, "    fn byte_len(&self) -> usize {{");
            if fields.is_empty() && mask.is_none() {
                w!(out, "        0");
            } else {
                let mut terms: Vec<String> = Vec::new();
                if let Some(m) = mask {
                    terms.push(format!(
                        "{}",
                        match m {
                            "u8" => 1,
                            "u16" => 2,
                            _ => 4,
                        }
                    ));
                }
                for f in fields {
                    let term = if f.optional_bit.is_some() {
                        format!("self.{}.as_ref().map_or(0, |v| v.byte_len())", f.ident)
                    } else {
                        format!("self.{}.byte_len()", f.ident)
                    };
                    if f.nested {
                        terms.push(format!("crate::encoding::nested_byte_len(|| {term})"));
                    } else {
                        terms.push(term);
                    }
                }
                w!(out, "        {}", terms.join(" + "));
            }
            w!(out, "    }}");
            let buf = if fields.is_empty() && mask.is_none() {
                "_buf"
            } else {
                "buf"
            };
            w!(
                out,
                "    fn encode<B: BufMut + ?Sized>(&self, {buf}: &mut B) -> EncodingResult<()> {{"
            );
            if let Some(m) = mask {
                w!(out, "        let mut mask: {m} = 0;");
                for f in fields {
                    if let Some(bit) = f.optional_bit {
                        w!(
                            out,
                            "        if self.{}.is_some() {{ mask |= 1 << {bit}; }}",
                            f.ident
                        );
                    }
                }
                w!(out, "        mask.encode(buf)?;");
            }
            for f in fields {
                let guard = if f.nested {
                    "let _depth = crate::encoding::EncodeDepthGuard::enter()?; "
                } else {
                    ""
                };
                if f.optional_bit.is_some() {
                    w!(
                        out,
                        "        if let Some(v) = &self.{} {{ {guard}v.encode(buf)?; }}",
                        f.ident
                    );
                } else if f.nested {
                    w!(out, "        {{ {guard}self.{}.encode(buf)?; }}", f.ident);
                } else {
                    w!(out, "        self.{}.encode(buf)?;", f.ident);
                }
            }
            w!(out, "        Ok(())");
            w!(out, "    }}");
            w!(out, "}}");
            w!(out);
            w!(out, "impl BinaryDecode for {name} {{");
            let dec = if fields.is_empty() && mask.is_none() {
                "_dec"
            } else {
                "dec"
            };
            w!(
                out,
                "    fn decode({dec}: &mut Decoder<'_>) -> EncodingResult<Self> {{"
            );
            if let Some(m) = mask {
                w!(out, "        let mask = {m}::decode(dec)?;");
                for f in fields {
                    match f.optional_bit {
                        Some(bit) => w!(
                            out,
                            "        let {} = if mask & (1 << {bit}) != 0 {{ Some({}) }} else {{ None }};",
                            f.ident,
                            decode_expr(f.nested)
                        ),
                        None => w!(out, "        let {} = {};", f.ident, decode_expr(f.nested)),
                    }
                }
                let names: Vec<&str> = fields.iter().map(|f| f.ident.as_str()).collect();
                w!(out, "        Ok(Self {{ {} }})", names.join(", "));
            } else if fields.is_empty() {
                w!(out, "        Ok(Self {{}})");
            } else {
                w!(out, "        Ok(Self {{");
                for f in fields {
                    w!(out, "            {}: {},", f.ident, decode_expr(f.nested));
                }
                w!(out, "        }})");
            }
            w!(out, "    }}");
            w!(out, "}}");
            w!(out);
        }
    }
    emit_struct_json(out, &name, &shape);
    if let Some(ids) = ids {
        w!(out, "impl UaStructure for {name} {{");
        w!(out, "    const TYPE_NAME: &'static str = \"{}\";", s.name);
        w!(
            out,
            "    fn data_type_id() -> NodeId {{ NodeId::numeric(0, {}) }}",
            ids.data_type
        );
        w!(
            out,
            "    fn binary_encoding_id() -> NodeId {{ NodeId::numeric(0, {}) }}",
            ids.binary_encoding
        );
        if let Some(j) = ids.json_encoding {
            w!(
                out,
                "    fn json_encoding_id() -> Option<NodeId> {{ Some(NodeId::numeric(0, {j})) }}"
            );
        }
        w!(
            out,
            "    fn json_encode_dyn(&self, enc: &mut JsonEncoder<'_>, fields_only: bool) -> Option<EncodingResult<()>> {{ Some(json::encode_fields_or_structure(self, enc, fields_only)) }}"
        );
        w!(out, "    fn supports_json() -> bool {{ true }}");
        w!(out, "}}");
        w!(out);
    }
    Ok(())
}

/// JSON encoding (Part 6, §5.4) of a structure or union.
fn emit_struct_json(out: &mut String, name: &str, shape: &Shape) {
    match shape {
        Shape::Union(arms) => emit_union_json(out, name, arms),
        Shape::Plain(fields) => emit_fields_json(out, name, fields, false),
        Shape::Optional { fields, .. } => emit_fields_json(out, name, fields, true),
    }
}

fn emit_union_json(out: &mut String, name: &str, arms: &[UnionArm]) {
    w!(out, "impl {name} {{");
    w!(
        out,
        "    fn json_arm(&self) -> Option<(u32, &'static str, &dyn JsonEncode)> {{"
    );
    w!(out, "        match self {{");
    w!(out, "            Self::Null => None,");
    for a in arms {
        w!(
            out,
            "            Self::{}(v) => Some(({}, \"{}\", v)),",
            a.variant,
            a.value,
            a.json_name
        );
    }
    w!(out, "        }}");
    w!(out, "    }}");
    w!(out, "}}");
    w!(out);
    w!(out, "impl JsonFields for {name} {{");
    w!(
        out,
        "    fn json_encode_fields(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {{ json::encode_union(enc, self.json_arm(), true) }}"
    );
    w!(out, "}}");
    w!(out);
    w!(out, "impl JsonEncode for {name} {{");
    w!(
        out,
        "    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {{ json::encode_union(enc, self.json_arm(), false) }}"
    );
    w!(
        out,
        "    fn json_is_default(&self) -> bool {{ matches!(self, Self::Null) }}"
    );
    w!(out, "}}");
    w!(out);
    w!(out, "impl JsonDecode for {name} {{");
    w!(
        out,
        "    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {{"
    );
    let table: Vec<String> = arms
        .iter()
        .map(|a| format!("({}, \"{}\")", a.value, a.json_name))
        .collect();
    w!(
        out,
        "        const ARMS: &[(u32, &str)] = &[{}];",
        table.join(", ")
    );
    w!(out, "        Ok(match json::union_arm(value, ARMS, dec)? {{");
    w!(out, "            None => Self::Null,");
    for a in arms {
        let expr = if a.nested {
            "dec.with_nested(|d| d.decode(v))?"
        } else {
            "dec.decode(v)?"
        };
        w!(
            out,
            "            Some(({}, v)) => Self::{}({expr}),",
            a.value,
            a.variant
        );
    }
    w!(
        out,
        "            Some(_) => return Err(EncodingError::InvalidData(\"unknown union switch value\")),"
    );
    w!(out, "        }})");
    w!(out, "    }}");
    w!(out, "}}");
    w!(out);
}

fn emit_fields_json(out: &mut String, name: &str, fields: &[GenField], optional: bool) {
    w!(out, "impl JsonFields for {name} {{");
    let enc = if fields.is_empty() && !optional {
        "_enc"
    } else {
        "enc"
    };
    w!(
        out,
        "    fn json_encode_fields(&self, {enc}: &mut JsonEncoder<'_>) -> EncodingResult<()> {{"
    );
    if optional {
        w!(out, "        let mut mask = 0u32;");
        for f in fields {
            if let Some(bit) = f.optional_bit {
                w!(
                    out,
                    "        if self.{}.is_some() {{ mask |= 1 << {bit}; }}",
                    f.ident
                );
            }
        }
        w!(out, "        json::encode_mask(enc, mask)?;");
    }
    for f in fields {
        if f.optional_bit.is_some() {
            w!(
                out,
                "        if let Some(v) = &self.{} {{ json::encode_optional(enc, \"{}\", v)?; }}",
                f.ident,
                f.json_name
            );
        } else {
            w!(out, "        enc.field(\"{}\", &self.{})?;", f.json_name, f.ident);
        }
    }
    w!(out, "        Ok(())");
    w!(out, "    }}");
    w!(out, "}}");
    w!(out);
    w!(out, "impl JsonEncode for {name} {{");
    w!(
        out,
        "    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {{ json::encode_structure(self, enc) }}"
    );
    let terms: Vec<String> = fields
        .iter()
        .map(|f| {
            if f.optional_bit.is_some() {
                format!("self.{}.is_none()", f.ident)
            } else {
                format!("self.{}.json_is_default()", f.ident)
            }
        })
        .collect();
    let body = if terms.is_empty() {
        "true".to_owned()
    } else {
        terms.join(" && ")
    };
    w!(out, "    fn json_is_default(&self) -> bool {{ {body} }}");
    w!(out, "}}");
    w!(out);
    w!(out, "impl JsonDecode for {name} {{");
    let dec = if fields.is_empty() { "_dec" } else { "dec" };
    w!(
        out,
        "    fn json_decode(value: &JsonValue<'_>, {dec}: &mut JsonDecoder<'_>) -> EncodingResult<Self> {{"
    );
    if fields.is_empty() {
        w!(out, "        json::structure_members(value)?;");
        w!(out, "        Ok(Self {{}})");
    } else {
        w!(out, "        let m = json::structure_members(value)?;");
        w!(out, "        Ok(Self {{");
        for f in fields {
            match f.optional_bit {
                Some(bit) => w!(
                    out,
                    "            {}: dec.optional_field(m, \"{}\", {bit}, {})?,",
                    f.ident,
                    f.json_name,
                    f.nested
                ),
                None if f.nested => w!(
                    out,
                    "            {}: dec.nested_field(m, \"{}\")?,",
                    f.ident,
                    f.json_name
                ),
                None => w!(
                    out,
                    "            {}: dec.field(m, \"{}\")?,",
                    f.ident,
                    f.json_name
                ),
            }
        }
        w!(out, "        }})");
    }
    w!(out, "    }}");
    w!(out, "}}");
    w!(out);
}

/// Generate the structures and enumerations file.
pub fn types_file(
    model: &Model<'_>,
    ids: &BTreeMap<String, StructIds>,
    fixture: bool,
    header: &str,
) -> Result<String, Error> {
    let mut out = String::new();
    out.push_str(header);
    w!(out, "#![allow(unused_imports)]");
    w!(
        out,
        "// a few schema names contain underscores (`PriorityValue_DSCP`)"
    );
    w!(out, "#![allow(non_camel_case_types)]");
    if fixture {
        w!(out, "#![allow(dead_code)]");
    }
    w!(out);
    w!(out, "use bytes::BufMut;");
    w!(out);
    w!(
        out,
        "use crate::encoding::{{BinaryDecode, BinaryEncode, Decoder, EncodingError, EncodingResult}};"
    );
    w!(
        out,
        "use crate::json::{{self, JsonDecode, JsonDecoder, JsonEncode, JsonEncoder, JsonFields, JsonValue}};"
    );
    w!(out, "use crate::{{");
    w!(
        out,
        "    ByteString, DataValue, DateTime, DiagnosticInfo, ExpandedNodeId, ExtensionObject, Guid, LocalizedText,"
    );
    w!(
        out,
        "    NodeId, QualifiedName, StatusCode, UaString, UaStructure, Variant, XmlElement,"
    );
    w!(out, "}};");
    w!(out);
    for e in model.enums() {
        emit_enum(&mut out, e)?;
    }
    for s in model.structs() {
        emit_struct(&mut out, model, s, ids.get(&s.name).copied())?;
    }
    Ok(out)
}

/// Generate the extension object registry (decode by binary encoding id).
pub fn registry_file(model: &Model<'_>, ids: &BTreeMap<String, StructIds>, header: &str) -> String {
    let mut entries: Vec<(u32, String, &str)> = model
        .structs()
        .filter_map(|s| {
            ids.get(&s.name)
                .map(|i| (i.binary_encoding, type_ident(&s.name), s.name.as_str()))
        })
        .collect();
    entries.sort();
    let mut out = String::new();
    out.push_str(header);
    w!(out, "use crate::ExtensionObject;");
    w!(out, "use crate::encoding::{{Decoder, EncodingResult}};");
    w!(out, "use crate::extension_object::{{DynEncodable, UaStructure}};");
    w!(out, "use crate::generated::types::*;");
    w!(out, "use crate::json::{{JsonDecode, JsonDecoder, JsonValue}};");
    w!(out);
    w!(
        out,
        "fn boxed<T: UaStructure>(dec: &mut Decoder<'_>) -> EncodingResult<Box<dyn DynEncodable>> {{"
    );
    w!(
        out,
        "    T::decode(dec).map(|v| Box::new(v) as Box<dyn DynEncodable>)"
    );
    w!(out, "}}");
    w!(out);
    w!(
        out,
        "/// Decode the body of an extension object whose type id is the namespace 0 binary encoding"
    );
    w!(
        out,
        "/// id `id`. Returns `None` if the id is not a known `DefaultBinary` encoding."
    );
    w!(out, "pub(crate) fn decode_by_encoding_id(");
    w!(out, "    id: u32,");
    w!(out, "    dec: &mut Decoder<'_>,");
    w!(out, ") -> Option<EncodingResult<Box<dyn DynEncodable>>> {{");
    w!(out, "    Some(match id {{");
    for (id, t, _) in &entries {
        w!(out, "        {id} => boxed::<{t}>(dec),");
    }
    w!(out, "        _ => return None,");
    w!(out, "    }})");
    w!(out, "}}");
    w!(out);
    let mut json_entries: Vec<(u32, String, String)> = model
        .structs()
        .filter_map(|s| {
            ids.get(&s.name).map(|i| {
                let mut alts = vec![i.data_type.to_string(), i.binary_encoding.to_string()];
                if let Some(j) = i.json_encoding {
                    alts.push(j.to_string());
                }
                (i.data_type, alts.join(" | "), type_ident(&s.name))
            })
        })
        .collect();
    json_entries.sort();
    w!(
        out,
        "fn json_boxed<T: UaStructure + JsonDecode>(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<ExtensionObject> {{"
    );
    w!(
        out,
        "    T::json_decode(value, dec).map(ExtensionObject::from_value)"
    );
    w!(out, "}}");
    w!(out);
    w!(
        out,
        "/// Decode the JSON body of an extension object whose type id is the namespace 0 DataType,"
    );
    w!(
        out,
        "/// `DefaultBinary` or `DefaultJson` encoding id `id`. Returns `None` for an unknown id."
    );
    w!(out, "pub(crate) fn json_decode_by_type_id(");
    w!(out, "    id: u32,");
    w!(out, "    value: &JsonValue<'_>,");
    w!(out, "    dec: &mut JsonDecoder<'_>,");
    w!(out, ") -> Option<EncodingResult<ExtensionObject>> {{");
    w!(out, "    Some(match id {{");
    for (_, alts, t) in &json_entries {
        w!(out, "        {alts} => json_boxed::<{t}>(value, dec),");
    }
    w!(out, "        _ => return None,");
    w!(out, "    }})");
    w!(out, "}}");
    w!(out);
    w!(
        out,
        "/// Name of the structure whose namespace 0 `DefaultBinary` encoding id is `id`."
    );
    w!(
        out,
        "pub fn type_name_by_encoding_id(id: u32) -> Option<&'static str> {{"
    );
    w!(out, "    Some(match id {{");
    for (id, _, n) in &entries {
        w!(out, "        {id} => \"{n}\",");
    }
    w!(out, "        _ => return None,");
    w!(out, "    }})");
    w!(out, "}}");
    out
}

/// Request and response structures (first field `RequestHeader` / `ResponseHeader`).
pub fn service_types(model: &Model<'_>) -> (Vec<String>, Vec<String>) {
    let mut req = Vec::new();
    let mut resp = Vec::new();
    for s in model.structs() {
        match s.fields.first().map(|f| f.type_ref.name.as_str()) {
            Some("RequestHeader") if s.name.ends_with("Request") => req.push(s.name.clone()),
            Some("ResponseHeader") if s.name.ends_with("Response") || s.name == "ServiceFault" => {
                resp.push(s.name.clone());
            }
            _ => {}
        }
    }
    (req, resp)
}
