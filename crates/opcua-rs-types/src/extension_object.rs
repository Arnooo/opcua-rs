//! `ExtensionObject` (Part 6, §5.2.2.15) and the traits implemented by structured types.
//! Port of node-opcua `node-opcua-extension-object` / `node-opcua-factory`.

use std::any::Any;
use std::fmt;

use bytes::BufMut;

use crate::encoding::{
    BinaryDecode, BinaryEncode, Decoder, DecodingOptions, EncodingError, EncodingResult, write_bytes,
    write_length,
};
use crate::{ByteString, NodeId, XmlElement};

/// A structured data type with well-known ids, which can travel in an [`ExtensionObject`].
///
/// Implemented by every generated structure that has a `DefaultBinary` encoding, and
/// implementable for custom (companion specification / vendor) structures.
pub trait UaStructure:
    BinaryEncode + BinaryDecode + Clone + PartialEq + fmt::Debug + Send + Sync + 'static
{
    /// Name of the type (`"ReadRequest"`).
    const TYPE_NAME: &'static str;

    /// NodeId of the DataType node.
    fn data_type_id() -> NodeId;

    /// NodeId of the `DefaultBinary` encoding object, written as the type id of
    /// extension objects and service messages.
    fn binary_encoding_id() -> NodeId;

    /// NodeId of the `DefaultJson` encoding object (the `TypeId` of the 1.04 reversible JSON
    /// form), if any. The default is `None` (the DataType id is used).
    fn json_encoding_id() -> Option<NodeId> {
        None
    }

    /// Encode `self` as JSON (`fields_only`: the members only, inside an object opened by
    /// the caller). The default (`None`) means "no JSON support": extension objects then
    /// carry the binary encoding as a base64 body (`UaEncoding` 1). Generated structures
    /// return `Some`; custom structures implementing [`JsonFields`](crate::json::JsonFields)
    /// can override it with `Some(json::encode_fields_or_structure(self, enc, fields_only))`.
    fn json_encode_dyn(
        &self,
        enc: &mut crate::json::JsonEncoder<'_>,
        fields_only: bool,
    ) -> Option<EncodingResult<()>> {
        let _ = (enc, fields_only);
        None
    }

    /// `true` if [`json_encode_dyn`](Self::json_encode_dyn) is implemented.
    fn supports_json() -> bool {
        false
    }
}

/// Object-safe view of a decoded structure stored in an [`ExtensionObject`].
///
/// Blanket-implemented for every [`UaStructure`]; use [`ExtensionObject::inner_as`] or
/// [`DynEncodable::as_any`] to get the concrete type back.
pub trait DynEncodable: Any + Send + Sync + fmt::Debug {
    /// Name of the type.
    fn type_name(&self) -> &'static str;
    /// NodeId of the `DefaultBinary` encoding.
    fn binary_encoding_id(&self) -> NodeId;
    /// Encoded size of the body.
    fn dyn_byte_len(&self) -> usize;
    /// Encode the body.
    fn dyn_encode(&self, buf: &mut dyn BufMut) -> EncodingResult<()>;
    /// Clone into a new box.
    fn clone_box(&self) -> Box<dyn DynEncodable>;
    /// Compare with another dynamic value (same concrete type and equal).
    fn dyn_eq(&self, other: &dyn DynEncodable) -> bool;
    /// Upcast to `Any` for downcasting.
    fn as_any(&self) -> &dyn Any;
    /// Upcast to `Any` (mutable).
    fn as_any_mut(&mut self) -> &mut dyn Any;
    /// Upcast a box to `Box<dyn Any>`.
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
    /// NodeId of the DataType (the `UaTypeId` of the 1.05 JSON form), if known.
    fn dyn_data_type_id(&self) -> Option<NodeId> {
        None
    }
    /// NodeId of the `DefaultJson` encoding, if any.
    fn dyn_json_encoding_id(&self) -> Option<NodeId> {
        None
    }
    /// `true` if [`dyn_json_encode`](Self::dyn_json_encode) is supported.
    fn dyn_json_encoding_supported(&self) -> bool {
        false
    }
    /// Encode as JSON (see [`UaStructure::json_encode_dyn`]); `None` without JSON support.
    fn dyn_json_encode(
        &self,
        enc: &mut crate::json::JsonEncoder<'_>,
        fields_only: bool,
    ) -> Option<EncodingResult<()>> {
        let _ = (enc, fields_only);
        None
    }
}

impl<T: UaStructure> DynEncodable for T {
    fn type_name(&self) -> &'static str {
        T::TYPE_NAME
    }
    fn binary_encoding_id(&self) -> NodeId {
        T::binary_encoding_id()
    }
    fn dyn_byte_len(&self) -> usize {
        self.byte_len()
    }
    fn dyn_encode(&self, mut buf: &mut dyn BufMut) -> EncodingResult<()> {
        self.encode(&mut buf)
    }
    fn clone_box(&self) -> Box<dyn DynEncodable> {
        Box::new(self.clone())
    }
    fn dyn_eq(&self, other: &dyn DynEncodable) -> bool {
        other.as_any().downcast_ref::<T>().is_some_and(|o| o == self)
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
    fn dyn_data_type_id(&self) -> Option<NodeId> {
        Some(T::data_type_id())
    }
    fn dyn_json_encoding_id(&self) -> Option<NodeId> {
        T::json_encoding_id()
    }
    fn dyn_json_encoding_supported(&self) -> bool {
        T::supports_json()
    }
    fn dyn_json_encode(
        &self,
        enc: &mut crate::json::JsonEncoder<'_>,
        fields_only: bool,
    ) -> Option<EncodingResult<()>> {
        self.json_encode_dyn(enc, fields_only)
    }
}

impl Clone for Box<dyn DynEncodable> {
    fn clone(&self) -> Self {
        self.clone_box()
    }
}

impl PartialEq for Box<dyn DynEncodable> {
    fn eq(&self, other: &Self) -> bool {
        self.dyn_eq(other.as_ref())
    }
}

/// The body of an [`ExtensionObject`].
#[derive(Debug, Clone, PartialEq, Default)]
pub enum ExtensionObjectBody {
    /// No body.
    #[default]
    None,
    /// Binary body that was not decoded (unknown type id), kept as is.
    Binary(ByteString),
    /// XML body.
    Xml(XmlElement),
    /// Decoded structure.
    Decoded(Box<dyn DynEncodable>),
}

/// A structure serialized with its type id, used wherever the data type is only known at
/// runtime (Variant values, filters, identity tokens, notification data...).
///
/// When decoding, bodies whose type id is a namespace-0 `DefaultBinary` encoding known to
/// the generated registry are decoded into [`ExtensionObjectBody::Decoded`]; other bodies
/// stay as raw [`ExtensionObjectBody::Binary`] (bounded by `max_byte_string_length`) and
/// can be decoded later with [`ExtensionObject::decode_inner`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ExtensionObject {
    /// Type id: the NodeId of the encoding object (e.g. `ReadValueId_Encoding_DefaultBinary`).
    pub type_id: NodeId,
    /// Body.
    pub body: ExtensionObjectBody,
}

const BODY_NONE: u8 = 0x00;
const BODY_BINARY: u8 = 0x01;
const BODY_XML: u8 = 0x02;

impl ExtensionObject {
    /// The null extension object (null type id, no body).
    pub const fn null() -> Self {
        Self {
            type_id: NodeId::NULL,
            body: ExtensionObjectBody::None,
        }
    }

    /// `true` for a null type id without body.
    pub fn is_null(&self) -> bool {
        self.type_id.is_null() && matches!(self.body, ExtensionObjectBody::None)
    }

    /// Wrap a structure (cloned) with its `DefaultBinary` encoding id.
    pub fn from_message<T: UaStructure>(value: &T) -> Self {
        Self::from_value(value.clone())
    }

    /// Wrap a structure with its `DefaultBinary` encoding id.
    pub fn from_value<T: UaStructure>(value: T) -> Self {
        Self {
            type_id: T::binary_encoding_id(),
            body: ExtensionObjectBody::Decoded(Box::new(value)),
        }
    }

    /// An extension object with an undecoded binary body.
    pub fn from_binary(type_id: NodeId, body: impl Into<ByteString>) -> Self {
        Self {
            type_id,
            body: ExtensionObjectBody::Binary(body.into()),
        }
    }

    /// A reference to the decoded body if it is a `T`.
    pub fn inner_as<T: UaStructure>(&self) -> Option<&T> {
        match &self.body {
            ExtensionObjectBody::Decoded(b) => b.as_any().downcast_ref::<T>(),
            _ => None,
        }
    }

    /// Get the body as a `T`: downcasts a decoded body, or decodes a binary body whose type id
    /// is `T`'s binary encoding id (this is how custom types are decoded).
    ///
    /// Fails with `InvalidData` if the body is empty, XML or of another type.
    pub fn decode_inner<T: UaStructure>(&self, options: &DecodingOptions) -> EncodingResult<T> {
        match &self.body {
            ExtensionObjectBody::Decoded(b) => b
                .as_any()
                .downcast_ref::<T>()
                .cloned()
                .ok_or(EncodingError::InvalidData("extension object type mismatch")),
            ExtensionObjectBody::Binary(bytes) => {
                if self.type_id != T::binary_encoding_id() {
                    return Err(EncodingError::InvalidData("extension object type mismatch"));
                }
                let mut dec = Decoder::new(bytes.as_bytes(), options);
                dec.with_nested(T::decode)
            }
            ExtensionObjectBody::None | ExtensionObjectBody::Xml(_) => {
                Err(EncodingError::InvalidData("extension object has no binary body"))
            }
        }
    }

    /// Take the decoded body if it is a `T`, otherwise give `self` back.
    pub fn into_inner<T: UaStructure>(self) -> Result<T, Self> {
        match self.body {
            ExtensionObjectBody::Decoded(b) if b.as_any().is::<T>() => match b.into_any().downcast::<T>() {
                Ok(v) => Ok(*v),
                // unreachable: checked with `is` above
                Err(_) => Err(Self::null()),
            },
            body => Err(Self {
                type_id: self.type_id,
                body,
            }),
        }
    }
}

impl BinaryEncode for ExtensionObject {
    fn byte_len(&self) -> usize {
        self.type_id.byte_len()
            + 1
            + match &self.body {
                ExtensionObjectBody::None => 0,
                ExtensionObjectBody::Binary(b) => b.byte_len(),
                ExtensionObjectBody::Xml(x) => x.byte_len(),
                ExtensionObjectBody::Decoded(d) => 4 + crate::encoding::nested_byte_len(|| d.dyn_byte_len()),
            }
    }

    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        self.type_id.encode(buf)?;
        match &self.body {
            ExtensionObjectBody::None => write_bytes(buf, &[BODY_NONE]),
            ExtensionObjectBody::Binary(b) => {
                write_bytes(buf, &[BODY_BINARY])?;
                b.encode(buf)
            }
            ExtensionObjectBody::Xml(x) => {
                write_bytes(buf, &[BODY_XML])?;
                x.encode(buf)
            }
            ExtensionObjectBody::Decoded(d) => {
                let _depth = crate::encoding::EncodeDepthGuard::enter()?;
                write_bytes(buf, &[BODY_BINARY])?;
                write_length(buf, Some(d.dyn_byte_len()))?;
                let mut out: &mut B = buf;
                d.dyn_encode(&mut out)
            }
        }
    }
}

impl BinaryDecode for ExtensionObject {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        dec.with_nested(|dec| {
            let type_id = NodeId::decode(dec)?;
            let body = match dec.read_u8()? {
                BODY_NONE => ExtensionObjectBody::None,
                BODY_BINARY => {
                    let limit = dec.options().max_byte_string_length;
                    match dec.read_length("extension object body", limit)? {
                        None => ExtensionObjectBody::None,
                        Some(n) => {
                            let bytes = dec.read_bytes(n)?;
                            decode_body(dec, &type_id, bytes)?
                        }
                    }
                }
                BODY_XML => ExtensionObjectBody::Xml(XmlElement::decode(dec)?),
                _ => {
                    return Err(EncodingError::InvalidData(
                        "invalid extension object encoding byte",
                    ));
                }
            };
            Ok(Self { type_id, body })
        })
    }
}

fn decode_body(dec: &mut Decoder<'_>, type_id: &NodeId, bytes: &[u8]) -> EncodingResult<ExtensionObjectBody> {
    if let Some(id) = type_id.as_ns0_numeric() {
        let mut sub = dec.sub_decoder(bytes);
        if let Some(decoded) = crate::generated::registry::decode_by_encoding_id(id, &mut sub) {
            // the body's allocations count against the limit of the whole message
            dec.charge(sub.charged().saturating_sub(dec.charged()))?;
            return decoded.map(ExtensionObjectBody::Decoded);
        }
    }
    Ok(ExtensionObjectBody::Binary(ByteString::from(bytes)))
}
