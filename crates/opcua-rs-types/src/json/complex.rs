//! JSON encoding of Variant, DataValue, DiagnosticInfo and ExtensionObject (Part 6,
//! §5.4.2.13 - §5.4.2.17).

use std::borrow::Cow;

use super::builtins::base64_bytes;
use super::{JsonDecode, JsonDecoder, JsonEncode, JsonEncoder, JsonEncoding, JsonValue, member};
use crate::encoding::{Decoder, EncodingError, EncodingResult};
use crate::extension_object::DynEncodable;
use crate::{
    ArrayValues, ByteString, DataValue, DateTime, DiagnosticInfo, ExtensionObject, ExtensionObjectBody,
    NodeId, Variant, VariantArray, VariantTypeId, XmlElement,
};

fn invalid(what: &'static str) -> EncodingError {
    EncodingError::InvalidData(what)
}

type Members<'v, 't> = &'v [(Cow<'t, str>, JsonValue<'t>)];

// ---------------------------------------------------------------------------------------------
// Variant
// ---------------------------------------------------------------------------------------------

/// Applies `$body` to the vector inside any [`ArrayValues`] variant.
macro_rules! with_values {
    ($v:expr, $x:ident => $body:expr) => {
        match $v {
            ArrayValues::Boolean($x) => $body,
            ArrayValues::SByte($x) => $body,
            ArrayValues::Byte($x) => $body,
            ArrayValues::Int16($x) => $body,
            ArrayValues::UInt16($x) => $body,
            ArrayValues::Int32($x) => $body,
            ArrayValues::UInt32($x) => $body,
            ArrayValues::Int64($x) => $body,
            ArrayValues::UInt64($x) => $body,
            ArrayValues::Float($x) => $body,
            ArrayValues::Double($x) => $body,
            ArrayValues::String($x) => $body,
            ArrayValues::DateTime($x) => $body,
            ArrayValues::Guid($x) => $body,
            ArrayValues::ByteString($x) => $body,
            ArrayValues::XmlElement($x) => $body,
            ArrayValues::NodeId($x) => $body,
            ArrayValues::ExpandedNodeId($x) => $body,
            ArrayValues::StatusCode($x) => $body,
            ArrayValues::QualifiedName($x) => $body,
            ArrayValues::LocalizedText($x) => $body,
            ArrayValues::ExtensionObject($x) => $body,
            ArrayValues::DataValue($x) => $body,
            ArrayValues::Variant($x) => $body,
            ArrayValues::DiagnosticInfo($x) => $body,
        }
    };
}

/// The scalar value of a variant as a `&dyn JsonEncode` (`None` for Empty and arrays).
fn scalar(v: &Variant) -> Option<&dyn JsonEncode> {
    Some(match v {
        Variant::Empty | Variant::Array(_) => return None,
        Variant::Boolean(x) => x,
        Variant::SByte(x) => x,
        Variant::Byte(x) => x,
        Variant::Int16(x) => x,
        Variant::UInt16(x) => x,
        Variant::Int32(x) => x,
        Variant::UInt32(x) => x,
        Variant::Int64(x) => x,
        Variant::UInt64(x) => x,
        Variant::Float(x) => x,
        Variant::Double(x) => x,
        Variant::String(x) => x,
        Variant::DateTime(x) => x,
        Variant::Guid(x) => x,
        Variant::ByteString(x) => x,
        Variant::XmlElement(x) => x,
        Variant::NodeId(x) => x,
        Variant::ExpandedNodeId(x) => x,
        Variant::StatusCode(x) => x,
        Variant::QualifiedName(x) => x,
        Variant::LocalizedText(x) => x,
        Variant::ExtensionObject(x) => x,
        Variant::DataValue(x) => x,
        Variant::DiagnosticInfo(x) => x,
    })
}

fn write_elements(values: &ArrayValues, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
    with_values!(values, v => enc.array(v))
}

/// Nested arrays for the NonReversible matrix form (the last dimension varies fastest).
fn write_matrix(
    values: &ArrayValues,
    dims: &[u32],
    offset: usize,
    enc: &mut JsonEncoder<'_>,
) -> EncodingResult<()> {
    let Some((&first, rest)) = dims.split_first() else {
        return Ok(());
    };
    let stride = rest
        .iter()
        .try_fold(1usize, |acc, &d| acc.checked_mul(usize::try_from(d).ok()?))
        .ok_or(EncodingError::Encoding("array dimensions overflow"))?;
    enc.begin_array()?;
    for i in 0..usize::try_from(first).unwrap_or(0) {
        let start = offset + i * stride;
        if rest.is_empty() {
            with_values!(values, v => match v.get(start) {
                Some(x) => x.json_encode(enc)?,
                None => enc.write_null(),
            });
        } else {
            write_matrix(values, rest, start, enc)?;
        }
    }
    enc.end_array();
    Ok(())
}

/// The members of a 1.05 Variant (`UaType`, `Value`, `Dimensions`), into an open object.
fn write_variant_members(v: &Variant, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
    let compact = enc.encoding() == JsonEncoding::Compact;
    enc.member("UaType", &u32::from(v.type_id().as_u8()))?;
    match v {
        Variant::Empty => {
            if !compact {
                enc.key("Value");
                enc.write_null();
            }
        }
        Variant::Array(a) => {
            enc.key("Value");
            write_elements(&a.values, enc)?;
            if let Some(d) = &a.dimensions {
                enc.member("Dimensions", d)?;
            }
        }
        _ => {
            if let Some(x) = scalar(v)
                && !(compact && x.json_is_default())
            {
                enc.member("Value", x)?;
            }
        }
    }
    Ok(())
}

/// The NonReversible form: the bare value.
fn write_variant_bare(v: &Variant, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
    match v {
        Variant::Empty => {
            enc.write_null();
            Ok(())
        }
        Variant::Array(a) => match &a.dimensions {
            // without elements the dimensions prove nothing: 4 billion empty rows are possible
            Some(d) if d.len() > 1 && !a.values.is_empty() => write_matrix(&a.values, d, 0, enc),
            _ => write_elements(&a.values, enc),
        },
        _ => match scalar(v) {
            Some(x) => x.json_encode(enc),
            None => {
                enc.write_null();
                Ok(())
            }
        },
    }
}

impl JsonEncode for Variant {
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        if let Variant::Array(a) = self {
            a.validate()
                .map_err(|_| EncodingError::Encoding("array dimensions do not match"))?;
        }
        match enc.encoding() {
            JsonEncoding::NonReversible => write_variant_bare(self, enc),
            JsonEncoding::Reversible => {
                if self.is_empty() {
                    enc.write_null();
                    return Ok(());
                }
                enc.begin_object()?;
                enc.member("Type", &u32::from(self.type_id().as_u8()))?;
                enc.key("Body");
                match self {
                    Variant::Array(a) => {
                        write_elements(&a.values, enc)?;
                        if let Some(d) = &a.dimensions {
                            enc.member("Dimensions", d)?;
                        }
                    }
                    _ => match scalar(self) {
                        Some(x) => x.json_encode(enc)?,
                        None => enc.write_null(),
                    },
                }
                enc.end_object();
                Ok(())
            }
            JsonEncoding::Compact | JsonEncoding::Verbose => {
                enc.begin_object()?;
                write_variant_members(self, enc)?;
                enc.end_object();
                Ok(())
            }
        }
    }
    fn json_is_default(&self) -> bool {
        self.is_empty()
    }
}

fn decode_scalar(t: VariantTypeId, v: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Variant> {
    use VariantTypeId as T;
    Ok(match t {
        T::Null => Variant::Empty,
        T::Boolean => Variant::Boolean(dec.decode(v)?),
        T::SByte => Variant::SByte(dec.decode(v)?),
        T::Byte => Variant::Byte(dec.decode(v)?),
        T::Int16 => Variant::Int16(dec.decode(v)?),
        T::UInt16 => Variant::UInt16(dec.decode(v)?),
        T::Int32 => Variant::Int32(dec.decode(v)?),
        T::UInt32 => Variant::UInt32(dec.decode(v)?),
        T::Int64 => Variant::Int64(dec.decode(v)?),
        T::UInt64 => Variant::UInt64(dec.decode(v)?),
        T::Float => Variant::Float(dec.decode(v)?),
        T::Double => Variant::Double(dec.decode(v)?),
        T::String => Variant::String(dec.decode(v)?),
        T::DateTime => Variant::DateTime(dec.decode(v)?),
        T::Guid => Variant::Guid(dec.decode(v)?),
        T::ByteString => Variant::ByteString(dec.decode(v)?),
        T::XmlElement => Variant::XmlElement(dec.decode(v)?),
        T::NodeId => Variant::NodeId(dec.decode(v)?),
        T::ExpandedNodeId => Variant::ExpandedNodeId(dec.decode(v)?),
        T::StatusCode => Variant::StatusCode(dec.decode(v)?),
        T::QualifiedName => Variant::QualifiedName(dec.decode(v)?),
        T::LocalizedText => Variant::LocalizedText(dec.decode(v)?),
        T::ExtensionObject => Variant::ExtensionObject(dec.decode(v)?),
        T::DataValue => Variant::DataValue(dec.decode(v)?),
        T::DiagnosticInfo => Variant::DiagnosticInfo(dec.decode(v)?),
        T::Variant => return Err(invalid("scalar Variant inside a Variant")),
    })
}

fn decode_elements(
    t: VariantTypeId,
    v: &JsonValue<'_>,
    dec: &mut JsonDecoder<'_>,
) -> EncodingResult<ArrayValues> {
    use VariantTypeId as T;
    fn arr<T: JsonDecode + Default>(v: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Vec<T>> {
        Ok(dec.array(v)?.unwrap_or_default())
    }
    Ok(match t {
        T::Null => return Err(invalid("array of null variants")),
        T::Boolean => ArrayValues::Boolean(arr(v, dec)?),
        T::SByte => ArrayValues::SByte(arr(v, dec)?),
        T::Byte => ArrayValues::Byte(arr(v, dec)?),
        T::Int16 => ArrayValues::Int16(arr(v, dec)?),
        T::UInt16 => ArrayValues::UInt16(arr(v, dec)?),
        T::Int32 => ArrayValues::Int32(arr(v, dec)?),
        T::UInt32 => ArrayValues::UInt32(arr(v, dec)?),
        T::Int64 => ArrayValues::Int64(arr(v, dec)?),
        T::UInt64 => ArrayValues::UInt64(arr(v, dec)?),
        T::Float => ArrayValues::Float(arr(v, dec)?),
        T::Double => ArrayValues::Double(arr(v, dec)?),
        T::String => ArrayValues::String(arr(v, dec)?),
        T::DateTime => ArrayValues::DateTime(arr(v, dec)?),
        T::Guid => ArrayValues::Guid(arr(v, dec)?),
        T::ByteString => ArrayValues::ByteString(arr(v, dec)?),
        T::XmlElement => ArrayValues::XmlElement(arr(v, dec)?),
        T::NodeId => ArrayValues::NodeId(arr(v, dec)?),
        T::ExpandedNodeId => ArrayValues::ExpandedNodeId(arr(v, dec)?),
        T::StatusCode => ArrayValues::StatusCode(arr(v, dec)?),
        T::QualifiedName => ArrayValues::QualifiedName(arr(v, dec)?),
        T::LocalizedText => ArrayValues::LocalizedText(arr(v, dec)?),
        T::ExtensionObject => ArrayValues::ExtensionObject(arr(v, dec)?),
        T::DataValue => ArrayValues::DataValue(arr(v, dec)?),
        T::Variant => ArrayValues::Variant(arr(v, dec)?),
        T::DiagnosticInfo => ArrayValues::DiagnosticInfo(arr(v, dec)?),
    })
}

/// Decode the Variant members `type_key` / `value_key` / `Dimensions` of `m`.
fn decode_variant_members(
    m: Members<'_, '_>,
    type_key: &str,
    value_key: &str,
    dec: &mut JsonDecoder<'_>,
) -> EncodingResult<Variant> {
    let type_id: u32 = dec.field(m, type_key)?;
    let t = u8::try_from(type_id)
        .ok()
        .and_then(VariantTypeId::from_u8)
        .ok_or(invalid("unknown Variant type"))?;
    let value = member(m, value_key).unwrap_or(&JsonValue::Null);
    if let JsonValue::Array(_) = value {
        let values = decode_elements(t, value, dec)?;
        let dims = member(m, "Dimensions").or_else(|| member(m, "UaDimensions"));
        let dimensions: Option<Vec<u32>> = match dims {
            None => None,
            Some(d) => dec.array(d)?,
        };
        let dimensions = dimensions.filter(|d| !d.is_empty());
        let array = VariantArray { values, dimensions };
        array.validate()?;
        return Ok(Variant::Array(Box::new(array)));
    }
    decode_scalar(t, value, dec)
}

impl JsonDecode for Variant {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        dec.with_nested(|dec| match value {
            JsonValue::Null => Ok(Variant::Empty),
            JsonValue::Object(m) => {
                if member(m, "UaType").is_some() {
                    decode_variant_members(m, "UaType", "Value", dec)
                } else if member(m, "Type").is_some() {
                    decode_variant_members(m, "Type", "Body", dec)
                } else if m.is_empty() {
                    Ok(Variant::Empty)
                } else {
                    Err(invalid("Variant without UaType or Type (non-reversible form)"))
                }
            }
            _ => Err(invalid("Variant without UaType or Type (non-reversible form)")),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// DataValue
// ---------------------------------------------------------------------------------------------

impl JsonEncode for DataValue {
    /// 1.05: the Variant members followed by `Status`, `SourceTimestamp`,
    /// `SourcePicoseconds`, `ServerTimestamp`, `ServerPicoseconds`; 1.04: `Value` holds the
    /// Variant. A Good status is not written.
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        let _depth = crate::encoding::EncodeDepthGuard::enter()?;
        enc.begin_object()?;
        if let Some(v) = &self.value {
            if enc.encoding().is_105() {
                if let Variant::Array(a) = v {
                    a.validate()
                        .map_err(|_| EncodingError::Encoding("array dimensions do not match"))?;
                }
                write_variant_members(v, enc)?;
            } else {
                enc.member("Value", v)?;
            }
        }
        if let Some(s) = &self.status
            && !s.json_is_default()
        {
            enc.member("Status", s)?;
        }
        if let Some(t) = &self.source_timestamp {
            enc.member("SourceTimestamp", t)?;
        }
        if let Some(p) = &self.source_picoseconds {
            enc.member("SourcePicoseconds", p)?;
        }
        if let Some(t) = &self.server_timestamp {
            enc.member("ServerTimestamp", t)?;
        }
        if let Some(p) = &self.server_picoseconds {
            enc.member("ServerPicoseconds", p)?;
        }
        enc.end_object();
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        *self == DataValue::default()
    }
}

fn optional<T: JsonDecode + Default>(
    m: Members<'_, '_>,
    names: &[&str],
    dec: &mut JsonDecoder<'_>,
) -> EncodingResult<Option<T>> {
    match names.iter().find_map(|n| member(m, n)) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => dec.decode(v).map(Some),
    }
}

impl JsonDecode for DataValue {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        dec.with_nested(|dec| {
            let m = match value {
                JsonValue::Null => return Ok(DataValue::default()),
                JsonValue::Object(m) => m,
                _ => return Err(invalid("expected a JSON object for a DataValue")),
            };
            let value = if member(m, "UaType").is_some() {
                Some(dec.with_nested(|dec| decode_variant_members(m, "UaType", "Value", dec))?)
            } else {
                member(m, "Value")
                    .map(|v| Variant::json_decode(v, dec))
                    .transpose()?
            };
            Ok(DataValue {
                value,
                status: optional(m, &["Status", "StatusCode"], dec)?,
                source_timestamp: optional::<DateTime>(m, &["SourceTimestamp"], dec)?,
                source_picoseconds: optional(m, &["SourcePicoseconds", "SourcePicoSeconds"], dec)?,
                server_timestamp: optional::<DateTime>(m, &["ServerTimestamp"], dec)?,
                server_picoseconds: optional(m, &["ServerPicoseconds", "ServerPicoSeconds"], dec)?,
            })
        })
    }
}

// ---------------------------------------------------------------------------------------------
// DiagnosticInfo
// ---------------------------------------------------------------------------------------------

fn diag_member<T: JsonEncode>(enc: &mut JsonEncoder<'_>, name: &str, v: Option<&T>) -> EncodingResult<()> {
    match v {
        Some(v) => enc.member(name, v),
        None if enc.encoding() == JsonEncoding::Verbose => {
            enc.key(name);
            enc.write_null();
            Ok(())
        }
        None => Ok(()),
    }
}

impl JsonEncode for DiagnosticInfo {
    /// `{"SymbolicId","NamespaceUri","Locale","LocalizedText","AdditionalInfo",
    /// "InnerStatusCode","InnerDiagnosticInfo"}`: absent fields are omitted (`null` in Verbose).
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        let _depth = crate::encoding::EncodeDepthGuard::enter()?;
        enc.begin_object()?;
        diag_member(enc, "SymbolicId", self.symbolic_id.as_ref())?;
        diag_member(enc, "NamespaceUri", self.namespace_uri.as_ref())?;
        diag_member(enc, "Locale", self.locale.as_ref())?;
        diag_member(enc, "LocalizedText", self.localized_text.as_ref())?;
        diag_member(enc, "AdditionalInfo", self.additional_info.as_ref())?;
        diag_member(enc, "InnerStatusCode", self.inner_status_code.as_ref())?;
        diag_member(enc, "InnerDiagnosticInfo", self.inner_diagnostic_info.as_ref())?;
        enc.end_object();
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        self.is_null()
    }
}

impl JsonDecode for DiagnosticInfo {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        dec.with_nested(|dec| {
            let m = match value {
                JsonValue::Null => return Ok(DiagnosticInfo::null()),
                JsonValue::Object(m) => m,
                _ => return Err(invalid("expected a JSON object for a DiagnosticInfo")),
            };
            Ok(DiagnosticInfo {
                symbolic_id: optional(m, &["SymbolicId"], dec)?,
                namespace_uri: optional(m, &["NamespaceUri"], dec)?,
                locale: optional(m, &["Locale"], dec)?,
                localized_text: optional(m, &["LocalizedText"], dec)?,
                additional_info: optional(m, &["AdditionalInfo"], dec)?,
                inner_status_code: optional(m, &["InnerStatusCode"], dec)?,
                inner_diagnostic_info: optional::<DiagnosticInfo>(m, &["InnerDiagnosticInfo"], dec)?
                    .map(Box::new),
            })
        })
    }
}

// ---------------------------------------------------------------------------------------------
// ExtensionObject
// ---------------------------------------------------------------------------------------------

/// Encode a decoded structure body: `Ok(true)` when the structure supports JSON.
pub(crate) fn encode_dyn_structure(
    body: &dyn DynEncodable,
    enc: &mut JsonEncoder<'_>,
    fields_only: bool,
) -> EncodingResult<bool> {
    match body.dyn_json_encode(enc, fields_only) {
        Some(r) => r.map(|()| true),
        None => Ok(false),
    }
}

/// Binary body of a structure without JSON support.
fn binary_body(body: &dyn DynEncodable) -> EncodingResult<ByteString> {
    let mut buf = Vec::with_capacity(body.dyn_byte_len());
    body.dyn_encode(&mut buf)?;
    Ok(ByteString::from(buf))
}

/// A body that is not a JSON structure: `(encoding: 1 binary / 2 xml, text)`.
fn opaque_body(eo: &ExtensionObject) -> EncodingResult<Option<(u32, String)>> {
    Ok(match &eo.body {
        ExtensionObjectBody::None => None,
        ExtensionObjectBody::Binary(b) => Some((1, crate::base64::encode(b.as_bytes()))),
        ExtensionObjectBody::Xml(x) => Some((2, x.as_str().to_owned())),
        ExtensionObjectBody::Decoded(d) => {
            Some((1, crate::base64::encode(binary_body(d.as_ref())?.as_bytes())))
        }
    })
}

impl JsonEncode for ExtensionObject {
    /// * 1.05: `{"UaTypeId":"<DataType NodeId>",<fields>}` for structures with JSON support,
    ///   `{"UaTypeId":"<encoding NodeId>","UaEncoding":1|2,"UaBody":"<base64 | xml>"}`
    ///   otherwise;
    /// * Reversible: `{"TypeId":<DefaultJson encoding NodeId>,"Body":{..}}`, or with
    ///   `"Encoding":1|2` and a string body;
    /// * NonReversible: the body only.
    ///
    /// A null extension object is `null`.
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        let _depth = crate::encoding::EncodeDepthGuard::enter()?;
        if self.is_null() || matches!(self.body, ExtensionObjectBody::None) && self.type_id.is_null() {
            enc.write_null();
            return Ok(());
        }
        let decoded = match &self.body {
            ExtensionObjectBody::Decoded(d) if d.dyn_json_encoding_supported() => Some(d.as_ref()),
            _ => None,
        };
        match enc.encoding() {
            JsonEncoding::NonReversible => {
                if let Some(d) = decoded {
                    encode_dyn_structure(d, enc, false)?;
                    return Ok(());
                }
                match opaque_body(self)? {
                    Some((_, text)) => enc.write_str(&text),
                    None => enc.write_null(),
                }
                Ok(())
            }
            JsonEncoding::Reversible => {
                enc.begin_object()?;
                if let Some(d) = decoded {
                    let id = d.dyn_json_encoding_id().unwrap_or_else(|| self.type_id.clone());
                    enc.member("TypeId", &id)?;
                    enc.key("Body");
                    encode_dyn_structure(d, enc, false)?;
                } else {
                    enc.member("TypeId", &self.type_id)?;
                    if let Some((encoding, text)) = opaque_body(self)? {
                        enc.member("Encoding", &encoding)?;
                        enc.member("Body", text.as_str())?;
                    }
                }
                enc.end_object();
                Ok(())
            }
            JsonEncoding::Compact | JsonEncoding::Verbose => {
                enc.begin_object()?;
                if let Some(d) = decoded {
                    let id = d.dyn_data_type_id().unwrap_or_else(|| self.type_id.clone());
                    enc.member("UaTypeId", &id)?;
                    encode_dyn_structure(d, enc, true)?;
                } else {
                    enc.member("UaTypeId", &self.type_id)?;
                    if let Some((encoding, text)) = opaque_body(self)? {
                        enc.member("UaEncoding", &encoding)?;
                        enc.member("UaBody", text.as_str())?;
                    }
                }
                enc.end_object();
                Ok(())
            }
        }
    }
    fn json_is_default(&self) -> bool {
        self.is_null()
    }
}

/// The body of a binary-encoded extension object received as base64: decoded when the type
/// is known (like the binary decoder), kept as bytes otherwise.
fn binary_extension_object(
    type_id: NodeId,
    text: &str,
    dec: &mut JsonDecoder<'_>,
) -> EncodingResult<ExtensionObject> {
    let options = dec.options();
    let bytes = base64_bytes(text, options.max_byte_string_length, "extension object body")?;
    if let Some(id) = type_id.as_ns0_numeric() {
        let mut sub = Decoder::new(&bytes, options);
        if let Some(r) = crate::generated::registry::decode_by_encoding_id(id, &mut sub) {
            let body = r?;
            if !sub.is_empty() {
                return Err(EncodingError::TrailingBytes(sub.remaining()));
            }
            dec.charge(sub.charged())?;
            return Ok(ExtensionObject {
                type_id,
                body: ExtensionObjectBody::Decoded(body),
            });
        }
    }
    Ok(ExtensionObject {
        type_id,
        body: ExtensionObjectBody::Binary(ByteString::from(bytes)),
    })
}

fn is_known_type(type_id: &NodeId) -> bool {
    let options = crate::DecodingOptions::default();
    let ctx = super::JsonContext::default();
    let mut probe = JsonDecoder::new(&options, &ctx);
    type_id.as_ns0_numeric().is_some_and(|id| {
        crate::generated::registry::json_decode_by_type_id(id, &JsonValue::Object(Vec::new()), &mut probe)
            .is_some()
    })
}

fn decode_typed(
    type_id: NodeId,
    body: &JsonValue<'_>,
    dec: &mut JsonDecoder<'_>,
) -> EncodingResult<ExtensionObject> {
    if let Some(id) = type_id.as_ns0_numeric()
        && let Some(r) = crate::generated::registry::json_decode_by_type_id(id, body, dec)
    {
        return r;
    }
    Err(invalid("JSON body of an unknown structure type"))
}

fn decode_opaque(
    type_id: NodeId,
    encoding: u32,
    body: &JsonValue<'_>,
    dec: &mut JsonDecoder<'_>,
) -> EncodingResult<ExtensionObject> {
    match (encoding, body) {
        (_, JsonValue::Null) => Ok(ExtensionObject {
            type_id,
            body: ExtensionObjectBody::None,
        }),
        (1, JsonValue::String(s)) => binary_extension_object(type_id, s, dec),
        (2, JsonValue::String(_)) => Ok(ExtensionObject {
            type_id,
            body: ExtensionObjectBody::Xml(XmlElement::json_decode(body, dec)?),
        }),
        _ => Err(invalid("invalid extension object encoding")),
    }
}

impl JsonDecode for ExtensionObject {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        dec.with_nested(|dec| {
            let m = match value {
                JsonValue::Null => return Ok(ExtensionObject::null()),
                JsonValue::Object(m) => m,
                _ => return Err(invalid("expected a JSON object for an ExtensionObject")),
            };
            if let Some(t) = member(m, "UaTypeId") {
                let type_id: NodeId = dec.decode(t)?;
                let encoding: u32 = dec.field(m, "UaEncoding")?;
                return match (encoding, member(m, "UaBody")) {
                    // no member besides UaTypeId: an empty body of an unknown type
                    (0, None)
                        if m.iter().all(|(k, _)| k == "UaTypeId" || k == "UaEncoding")
                            && !is_known_type(&type_id) =>
                    {
                        Ok(ExtensionObject {
                            type_id,
                            body: ExtensionObjectBody::None,
                        })
                    }
                    (0, None) => decode_typed(type_id, value, dec),
                    // node-opcua before it followed 1.05 §5.4.2.16: the fields nested in UaBody
                    (0, Some(body @ JsonValue::Object(_))) => decode_typed(type_id, body, dec),
                    (e, Some(body)) => decode_opaque(type_id, e, body, dec),
                    (_, None) => decode_opaque(type_id, encoding, &JsonValue::Null, dec),
                };
            }
            if let Some(t) = member(m, "TypeId") {
                let type_id: NodeId = dec.decode(t)?;
                let encoding: u32 = dec.field(m, "Encoding")?;
                let body = member(m, "Body").unwrap_or(&JsonValue::Null);
                return match (encoding, body) {
                    (0, JsonValue::Null) => Ok(ExtensionObject {
                        type_id,
                        body: ExtensionObjectBody::None,
                    }),
                    (0, _) => decode_typed(type_id, body, dec),
                    (e, _) => decode_opaque(type_id, e, body, dec),
                };
            }
            if m.is_empty() {
                return Ok(ExtensionObject::null());
            }
            Err(invalid(
                "ExtensionObject without UaTypeId or TypeId (non-reversible form)",
            ))
        })
    }
}
