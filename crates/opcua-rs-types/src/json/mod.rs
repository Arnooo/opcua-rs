//! OPC UA JSON encoding (Part 6, §5.4). Port of node-opcua `node-opcua-json`.
//!
//! Every built-in type and every generated structure, union, enumeration and option set
//! implements [`JsonEncode`] and [`JsonDecode`].
//!
//! # Encodings
//!
//! The four encodings of node-opcua are supported ([`JsonEncoding`]):
//!
//! | | edition | Variant | NodeId | ExtensionObject |
//! |---|---|---|---|---|
//! | [`Compact`](JsonEncoding::Compact) (default) | 1.05 | `{"UaType":6,"Value":1}` | `"nsu=urn:x;i=1"` | `{"UaTypeId":"i=887",<fields>}` |
//! | [`Verbose`](JsonEncoding::Verbose) | 1.05 | same, every field written | same | same |
//! | [`Reversible`](JsonEncoding::Reversible) | 1.04 | `{"Type":6,"Body":1}` | `{"Id":1,"Namespace":1}` | `{"TypeId":{"Id":15376},"Body":{..}}` |
//! | [`NonReversible`](JsonEncoding::NonReversible) | 1.04 | `1` | `{"Id":1,"Namespace":"urn:x"}` | `{..}` |
//!
//! The decoder accepts the Compact, Verbose and Reversible forms (it recognises them from
//! the field names, like node-opcua); the NonReversible form drops type information and is
//! encode-only (a bare Variant value is rejected).
//!
//! Namespace and server indexes are mapped to URIs with the tables of a [`JsonContext`]
//! (index 0 of `namespace_uris` is the OPC UA namespace; an empty table maps nothing).
//!
//! # Limits
//!
//! Decoding is bounded by the same [`DecodingOptions`] as the binary decoder (see
//! [`JsonLimits`] for the JSON-specific derivation), including `max_decoded_memory` and the
//! global [`MemoryBudget`](crate::MemoryBudget). Encoding is bounded by
//! [`MAX_JSON_ENCODING_DEPTH`].
//!
//! # Example
//!
//! ```
//! use opcua_rs_types::json::{JsonContext, JsonEncoding, from_json_str, to_json_string};
//! use opcua_rs_types::{DecodingOptions, Variant};
//!
//! let ctx = JsonContext::default();
//! let json = to_json_string(&Variant::Int32(42), JsonEncoding::Compact, &ctx)?;
//! assert_eq!(json, r#"{"UaType":6,"Value":42}"#);
//! let back: Variant = from_json_str(&json, &DecodingOptions::default(), &ctx)?;
//! assert_eq!(back, Variant::Int32(42));
//! # Ok::<(), opcua_rs_types::EncodingError>(())
//! ```

mod builtins;
mod complex;
mod reader;
mod writer;

use std::borrow::Cow;

pub use reader::{JsonLimits, JsonValue, member};
pub use writer::{JsonEncoder, MAX_JSON_ENCODING_DEPTH};

use crate::encoding::{Decoder, DecodingOptions, EncodingError, EncodingResult, Reserved};

/// The URI of namespace 0.
pub const OPC_UA_NAMESPACE_URI: &str = "http://opcfoundation.org/UA/";

/// The JSON encoding to write (node-opcua `JsonEncodingScheme`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum JsonEncoding {
    /// 1.05 CompactEncoding: fields with default values are omitted.
    #[default]
    Compact,
    /// 1.05 VerboseEncoding: every field is written.
    Verbose,
    /// 1.04 reversible encoding (deprecated by 1.05).
    Reversible,
    /// 1.04 non-reversible encoding (deprecated by 1.05): values without type information,
    /// for consumers that are not OPC UA applications. Cannot be decoded.
    NonReversible,
}

impl JsonEncoding {
    /// `true` for the 1.05 encodings (Compact, Verbose).
    pub fn is_105(self) -> bool {
        matches!(self, Self::Compact | Self::Verbose)
    }
}

/// Namespace and server URI tables used to map indexes to URIs (and back).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JsonContext {
    /// The namespace array: `namespace_uris[i]` is the URI of namespace index `i` (index 0
    /// should be [`OPC_UA_NAMESPACE_URI`]). Indexes without entry are written as numbers.
    pub namespace_uris: Vec<String>,
    /// The server array: `server_uris[i]` is the URI of server index `i` (index 0 is the
    /// local server).
    pub server_uris: Vec<String>,
}

impl JsonContext {
    /// A context with the given namespace array and no server array.
    pub fn with_namespaces<S: Into<String>>(uris: impl IntoIterator<Item = S>) -> Self {
        Self {
            namespace_uris: uris.into_iter().map(Into::into).collect(),
            server_uris: Vec::new(),
        }
    }

    /// URI of namespace `index` (namespace 0 is always the OPC UA namespace).
    pub fn namespace_uri(&self, index: u16) -> Option<&str> {
        match self.namespace_uris.get(usize::from(index)) {
            Some(u) => Some(u),
            None if index == 0 => Some(OPC_UA_NAMESPACE_URI),
            None => None,
        }
    }

    /// Index of namespace `uri` (the OPC UA namespace is always 0).
    pub fn namespace_index(&self, uri: &str) -> Option<u16> {
        if uri == OPC_UA_NAMESPACE_URI {
            return Some(0);
        }
        self.namespace_uris
            .iter()
            .position(|u| u == uri)
            .and_then(|i| u16::try_from(i).ok())
    }

    /// URI of server `index`.
    pub fn server_uri(&self, index: u32) -> Option<&str> {
        usize::try_from(index)
            .ok()
            .and_then(|i| self.server_uris.get(i))
            .map(String::as_str)
    }

    /// Index of server `uri`.
    pub fn server_index(&self, uri: &str) -> Option<u32> {
        self.server_uris
            .iter()
            .position(|u| u == uri)
            .and_then(|i| u32::try_from(i).ok())
    }
}

/// A value that can be written in the OPC UA JSON encoding.
pub trait JsonEncode {
    /// Write the value (always writes exactly one JSON value).
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()>;

    /// `true` when the value is the default of its type, i.e. what an absent structure
    /// field decodes to: such fields are omitted by the Compact encoding.
    fn json_is_default(&self) -> bool {
        false
    }

    /// `true` for a null array (omitted by the 1.04 encodings).
    fn json_is_absent(&self) -> bool {
        false
    }
}

/// A value that can be read from the OPC UA JSON encoding.
pub trait JsonDecode: Sized {
    /// Read the value from a parsed JSON value. `null` is handled by the caller for
    /// structure fields and array elements (it decodes as `Default::default()`), but
    /// implementations should accept it where it has a meaning.
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self>;
}

/// Structures: write the fields into an object opened by the caller (used by
/// `ExtensionObject`, whose 1.05 form inserts `UaTypeId` among the fields).
pub trait JsonFields: JsonEncode {
    /// Write the fields (members) of the structure.
    fn json_encode_fields(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()>;
}

impl<T: JsonEncode + ?Sized> JsonEncode for &T {
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        (**self).json_encode(enc)
    }
    fn json_is_default(&self) -> bool {
        (**self).json_is_default()
    }
    fn json_is_absent(&self) -> bool {
        (**self).json_is_absent()
    }
}

impl<T: JsonEncode + ?Sized> JsonEncode for Box<T> {
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        (**self).json_encode(enc)
    }
    fn json_is_default(&self) -> bool {
        (**self).json_is_default()
    }
    fn json_is_absent(&self) -> bool {
        (**self).json_is_absent()
    }
}

impl<T: JsonDecode> JsonDecode for Box<T> {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        T::json_decode(value, dec).map(Box::new)
    }
}

/// `Vec<T>` (union arms, optional array fields): a JSON array.
impl<T: JsonEncode> JsonEncode for Vec<T> {
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        enc.array(self)
    }
    fn json_is_default(&self) -> bool {
        self.is_empty()
    }
}

impl<T: JsonDecode + Default> JsonDecode for Vec<T> {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        Ok(dec.array(value)?.unwrap_or_default())
    }
}

/// `Option<Vec<T>>` is the OPC UA array: `None` (null array) is written as `null`.
impl<T: JsonEncode> JsonEncode for Option<Vec<T>> {
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        match self {
            None => {
                enc.write_null();
                Ok(())
            }
            Some(v) => enc.array(v),
        }
    }
    fn json_is_default(&self) -> bool {
        self.is_none()
    }
    fn json_is_absent(&self) -> bool {
        self.is_none()
    }
}

impl<T: JsonDecode + Default> JsonDecode for Option<Vec<T>> {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        dec.array(value)
    }
}

/// Reads OPC UA values from a parsed JSON tree, enforcing [`DecodingOptions`].
#[derive(Debug)]
pub struct JsonDecoder<'a> {
    inner: Decoder<'a>,
    context: &'a JsonContext,
    depth: u32,
}

fn expected(what: &'static str) -> EncodingError {
    EncodingError::InvalidData(what)
}

impl<'a> JsonDecoder<'a> {
    /// A decoder with the limits of `options` and the tables of `context`.
    pub fn new(options: &'a DecodingOptions, context: &'a JsonContext) -> Self {
        Self {
            inner: Decoder::new(&[], options),
            context,
            depth: 0,
        }
    }

    /// The decoding limits.
    pub fn options(&self) -> &'a DecodingOptions {
        self.inner.options()
    }

    /// The namespace / server tables.
    pub fn context(&self) -> &'a JsonContext {
        self.context
    }

    /// The JSON reader limits derived from the options.
    pub fn limits(&self) -> JsonLimits {
        JsonLimits::from_options(self.inner.options())
    }

    /// Parse `text` into a tree, charging its memory (see [`JsonLimits`]).
    pub fn parse<'t>(&mut self, text: &'t str) -> EncodingResult<JsonValue<'t>> {
        let limits = self.limits();
        reader::parse(text, limits, &mut self.inner)
    }

    /// Account for `bytes` of decoded memory (see [`Decoder::charge`]).
    pub fn charge(&mut self, bytes: usize) -> EncodingResult<()> {
        self.inner.charge(bytes)
    }

    /// Memory charged so far.
    pub fn charged(&self) -> usize {
        self.inner.charged()
    }

    /// Run `f` one OPC UA nesting level deeper (`max_recursion_depth`, see
    /// [`Decoder::with_nested`]).
    pub fn with_nested<T>(&mut self, f: impl FnOnce(&mut Self) -> EncodingResult<T>) -> EncodingResult<T> {
        let max = self.inner.options().max_recursion_depth;
        if self.depth >= max {
            return Err(EncodingError::DepthExceeded(max));
        }
        self.inner.charge(DecodingOptions::NESTED_VALUE_COST)?;
        self.depth += 1;
        let r = f(self);
        self.depth -= 1;
        r
    }

    /// Current OPC UA nesting depth.
    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// Take the reservation made from the global memory budget.
    pub fn take_reservation(&mut self) -> crate::MemoryReservation {
        self.inner.take_reservation()
    }

    /// Decode `value`; `null` decodes as `T::default()`.
    pub fn decode<T: JsonDecode + Default>(&mut self, value: &JsonValue<'_>) -> EncodingResult<T> {
        if value.is_null() {
            Ok(T::default())
        } else {
            T::json_decode(value, self)
        }
    }

    /// The members of `value`, which must be an object.
    pub fn object<'v, 't>(
        &self,
        value: &'v JsonValue<'t>,
    ) -> EncodingResult<&'v [(Cow<'t, str>, JsonValue<'t>)]> {
        value.as_object().ok_or(expected("expected a JSON object"))
    }

    /// The structure field `name` of `members`: absent or `null` decodes as `T::default()`.
    pub fn field<T: JsonDecode + Default>(
        &mut self,
        members: &[(Cow<'_, str>, JsonValue<'_>)],
        name: &str,
    ) -> EncodingResult<T> {
        match member(members, name) {
            None => Ok(T::default()),
            Some(v) => self.decode(v),
        }
    }

    /// Like [`field`](Self::field), one nesting level deeper (recursive structure fields).
    pub fn nested_field<T: JsonDecode + Default>(
        &mut self,
        members: &[(Cow<'_, str>, JsonValue<'_>)],
        name: &str,
    ) -> EncodingResult<T> {
        self.with_nested(|d| d.field(members, name))
    }

    /// An optional structure field (`bit` of the encoding mask): with an `EncodingMask`
    /// member, present when its bit is set (absent value = default); without, present when
    /// the member is there and not `null`.
    pub fn optional_field<T: JsonDecode + Default>(
        &mut self,
        members: &[(Cow<'_, str>, JsonValue<'_>)],
        name: &str,
        bit: u32,
        nested: bool,
    ) -> EncodingResult<Option<T>> {
        let present = match member(members, "EncodingMask") {
            Some(m) => {
                let mask: u32 = self.decode(m)?;
                mask.checked_shr(bit).is_some_and(|m| m & 1 != 0)
            }
            None => member(members, name).is_some_and(|v| !v.is_null()),
        };
        if !present {
            return Ok(None);
        }
        if nested {
            self.nested_field(members, name).map(Some)
        } else {
            self.field(members, name).map(Some)
        }
    }

    /// A JSON array (or `null`) into a vector, checking `max_array_length` and charging the
    /// element memory.
    pub fn array<T: JsonDecode + Default>(
        &mut self,
        value: &JsonValue<'_>,
    ) -> EncodingResult<Option<Vec<T>>> {
        match value {
            JsonValue::Null => Ok(None),
            JsonValue::Array(items) => {
                let limit = self.options().max_array_length;
                if items.len() > limit {
                    return Err(EncodingError::LimitExceeded {
                        what: "array",
                        length: items.len(),
                        limit,
                    });
                }
                self.inner.charge_array::<T>(items.len())?;
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.decode(item)?);
                }
                Ok(Some(out))
            }
            _ => Err(expected("expected a JSON array")),
        }
    }
}

/// Encode `value` as JSON text.
pub fn to_json_string<T: JsonEncode + ?Sized>(
    value: &T,
    encoding: JsonEncoding,
    context: &JsonContext,
) -> EncodingResult<String> {
    let mut enc = JsonEncoder::new(encoding, context);
    value.json_encode(&mut enc)?;
    Ok(enc.into_string())
}

/// Decode a complete JSON document (UTF-8 text) with the limits of `options`.
pub fn from_json_str<T: JsonDecode>(
    text: &str,
    options: &DecodingOptions,
    context: &JsonContext,
) -> EncodingResult<T> {
    let mut dec = JsonDecoder::new(options, context);
    let tree = dec.parse(text)?;
    T::json_decode(&tree, &mut dec)
}

/// Decode a complete JSON document given as bytes (must be UTF-8).
pub fn from_json_slice<T: JsonDecode>(
    bytes: &[u8],
    options: &DecodingOptions,
    context: &JsonContext,
) -> EncodingResult<T> {
    if bytes.len() > options.max_message_size {
        return Err(EncodingError::LimitExceeded {
            what: "message",
            length: bytes.len(),
            limit: options.max_message_size,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| EncodingError::InvalidUtf8)?;
    from_json_str(text, options, context)
}

/// Like [`from_json_str`], returning the value with its reservation from the global
/// [`MemoryBudget`](crate::MemoryBudget) of `options` (tree memory, decoded memory and the
/// input length), see [`decode_reserved`](crate::decode_reserved).
pub fn from_json_reserved<T: JsonDecode>(
    text: &str,
    options: &DecodingOptions,
    context: &JsonContext,
) -> EncodingResult<Reserved<T>> {
    let mut dec = JsonDecoder::new(options, context);
    dec.inner.reserve_extra(text.len())?;
    let tree = dec.parse(text)?;
    let value = T::json_decode(&tree, &mut dec)?;
    Ok(Reserved {
        value,
        reservation: dec.take_reservation(),
    })
}

// -------------------------------------------------------------------------------------------
// Helpers for the generated code
// -------------------------------------------------------------------------------------------

/// Write an enumeration value: a number (Compact, Reversible) or `"<Name>_<value>"`
/// (Verbose, NonReversible), Part 6 §5.4 (enumerations).
pub fn encode_enum(enc: &mut JsonEncoder<'_>, value: i32, name: &str) -> EncodingResult<()> {
    match enc.encoding() {
        JsonEncoding::Compact | JsonEncoding::Reversible => enc.write_i64(value.into()),
        JsonEncoding::Verbose | JsonEncoding::NonReversible => {
            enc.write_display(format_args!("{name}_{value}"))
        }
    }
    Ok(())
}

/// Read an enumeration value: a number, a numeric string, or `"<Name>_<value>"`.
pub fn decode_enum(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<i32> {
    if let JsonValue::String(s) = value {
        let n = s.rsplit_once('_').map_or(s.as_ref(), |(_, n)| n);
        return n
            .parse()
            .map_err(|_| EncodingError::InvalidData("invalid enumeration string"));
    }
    i32::json_decode(value, dec)
}

/// Write a union in the shape of the current encoding (switch value `switch`, arm name
/// `name`, value written by `write`); `switch` 0 is the null union.
///
/// * Reversible: `{"SwitchField":n,"Value":v}`, `{}` for null;
/// * NonReversible: `v`, `null` for null;
/// * Compact: `{"SwitchField":n,"<Name>":v}`, `{}` for null;
/// * Verbose: `{"<Name>":v}`, `{}` for null.
pub fn encode_union(
    enc: &mut JsonEncoder<'_>,
    arm: Option<(u32, &str, &dyn JsonEncode)>,
    fields_only: bool,
) -> EncodingResult<()> {
    if enc.encoding() == JsonEncoding::NonReversible && !fields_only {
        return match arm {
            None => {
                enc.write_null();
                Ok(())
            }
            Some((_, _, v)) => v.json_encode(enc),
        };
    }
    if !fields_only {
        enc.begin_object()?;
    }
    if let Some((switch, name, v)) = arm {
        match enc.encoding() {
            JsonEncoding::Reversible => {
                enc.member("SwitchField", &switch)?;
                enc.member("Value", v)?;
            }
            JsonEncoding::Compact => {
                enc.member("SwitchField", &switch)?;
                enc.member(name, v)?;
            }
            JsonEncoding::Verbose | JsonEncoding::NonReversible => enc.member(name, v)?,
        }
    }
    if !fields_only {
        enc.end_object();
    }
    Ok(())
}

/// Find the arm of a union: `(switch value, value)` from `SwitchField` (+ `Value` or the arm
/// name), or from the first arm name present; `None` for the null union.
pub fn union_arm<'v, 't>(
    value: &'v JsonValue<'t>,
    arms: &[(u32, &str)],
    dec: &mut JsonDecoder<'_>,
) -> EncodingResult<Option<(u32, &'v JsonValue<'t>)>> {
    let members = match value {
        JsonValue::Null => return Ok(None),
        JsonValue::Object(m) => m,
        _ => return Err(expected("expected a JSON object for a union")),
    };
    if let Some(sw) = member(members, "SwitchField") {
        let switch: u32 = dec.decode(sw)?;
        if switch == 0 {
            return Ok(None);
        }
        let &(_, name) = arms
            .iter()
            .find(|(v, _)| *v == switch)
            .ok_or(EncodingError::InvalidData("unknown union switch value"))?;
        let v = member(members, name)
            .or_else(|| member(members, "Value"))
            .unwrap_or(&JsonValue::Null);
        return Ok(Some((switch, v)));
    }
    Ok(arms
        .iter()
        .find_map(|&(switch, name)| member(members, name).map(|v| (switch, v))))
}

/// Write the fields of a structure with optional fields: the `EncodingMask` member first
/// (Reversible and Compact only, Part 6 1.04 Table 33 / 1.05 Table 46).
pub fn encode_mask(enc: &mut JsonEncoder<'_>, mask: u32) -> EncodingResult<()> {
    if matches!(enc.encoding(), JsonEncoding::Reversible | JsonEncoding::Compact) {
        enc.member("EncodingMask", &mask)?;
    }
    Ok(())
}

/// Write a present optional field: Compact still omits a default value (the mask tells it
/// is present), the other encodings always write it.
pub fn encode_optional<T: JsonEncode + ?Sized>(
    enc: &mut JsonEncoder<'_>,
    name: &str,
    value: &T,
) -> EncodingResult<()> {
    if enc.encoding() == JsonEncoding::Compact && value.json_is_default() {
        return Ok(());
    }
    enc.member(name, value)
}

/// Decode a structure from an object (shared prologue of the generated decoders).
pub fn structure_members<'v, 't>(
    value: &'v JsonValue<'t>,
) -> EncodingResult<&'v [(Cow<'t, str>, JsonValue<'t>)]> {
    match value {
        JsonValue::Object(m) => Ok(m),
        _ => Err(expected("expected a JSON object for a structure")),
    }
}

/// Encode a structure: `{` fields `}` (NonReversible and the 1.04/1.05 forms alike).
pub fn encode_structure<T: JsonFields + ?Sized>(value: &T, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
    enc.begin_object()?;
    value.json_encode_fields(enc)?;
    enc.end_object();
    Ok(())
}

/// Encode a structure for [`UaStructure::json_encode_dyn`](crate::UaStructure::json_encode_dyn):
/// its fields only, or the whole structure.
pub fn encode_fields_or_structure<T: JsonFields + ?Sized>(
    value: &T,
    enc: &mut JsonEncoder<'_>,
    fields_only: bool,
) -> EncodingResult<()> {
    if fields_only {
        value.json_encode_fields(enc)
    } else {
        value.json_encode(enc)
    }
}
