//! `Variant` built-in type (Part 6, §5.2.2.16). Port of node-opcua `node-opcua-variant`.

use std::fmt;

use bytes::BufMut;

use crate::encoding::{
    BinaryDecode, BinaryEncode, Decoder, EncodingError, EncodingResult, prealloc_len, write_bytes,
    write_length,
};
use crate::{
    ByteString, DataValue, DateTime, DiagnosticInfo, ExpandedNodeId, ExtensionObject, Guid, LocalizedText,
    NodeId, QualifiedName, StatusCode, UaString, XmlElement,
};

/// Built-in type ids, as found in the low 6 bits of a Variant encoding byte (node-opcua
/// `DataType`). The numeric values are also the namespace 0 DataType node ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[repr(u8)]
pub enum VariantTypeId {
    /// No value.
    #[default]
    Null = 0,
    /// `Boolean`
    Boolean = 1,
    /// `SByte`
    SByte = 2,
    /// `Byte`
    Byte = 3,
    /// `Int16`
    Int16 = 4,
    /// `UInt16`
    UInt16 = 5,
    /// `Int32`
    Int32 = 6,
    /// `UInt32`
    UInt32 = 7,
    /// `Int64`
    Int64 = 8,
    /// `UInt64`
    UInt64 = 9,
    /// `Float`
    Float = 10,
    /// `Double`
    Double = 11,
    /// `String`
    String = 12,
    /// `DateTime`
    DateTime = 13,
    /// `Guid`
    Guid = 14,
    /// `ByteString`
    ByteString = 15,
    /// `XmlElement`
    XmlElement = 16,
    /// `NodeId`
    NodeId = 17,
    /// `ExpandedNodeId`
    ExpandedNodeId = 18,
    /// `StatusCode`
    StatusCode = 19,
    /// `QualifiedName`
    QualifiedName = 20,
    /// `LocalizedText`
    LocalizedText = 21,
    /// `ExtensionObject`
    ExtensionObject = 22,
    /// `DataValue`
    DataValue = 23,
    /// `Variant` (only allowed as array element type)
    Variant = 24,
    /// `DiagnosticInfo`
    DiagnosticInfo = 25,
}

/// Alias using the node-opcua name.
pub type DataType = VariantTypeId;

impl VariantTypeId {
    /// The type id for an encoding byte value (low 6 bits), if defined.
    pub fn from_u8(v: u8) -> Option<Self> {
        use VariantTypeId::*;
        Some(match v {
            0 => Null,
            1 => Boolean,
            2 => SByte,
            3 => Byte,
            4 => Int16,
            5 => UInt16,
            6 => Int32,
            7 => UInt32,
            8 => Int64,
            9 => UInt64,
            10 => Float,
            11 => Double,
            12 => String,
            13 => DateTime,
            14 => Guid,
            15 => ByteString,
            16 => XmlElement,
            17 => NodeId,
            18 => ExpandedNodeId,
            19 => StatusCode,
            20 => QualifiedName,
            21 => LocalizedText,
            22 => ExtensionObject,
            23 => DataValue,
            24 => Variant,
            25 => DiagnosticInfo,
            _ => return None,
        })
    }

    /// The numeric value.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// The namespace 0 DataType node (`i=1` Boolean ... `i=25` DiagnosticInfo, `i=24`
    /// BaseDataType for Variant, `i=0` for Null).
    pub fn data_type_id(self) -> NodeId {
        NodeId::numeric(0, u32::from(self.as_u8()))
    }
}

impl TryFrom<u8> for VariantTypeId {
    type Error = EncodingError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        Self::from_u8(v).ok_or(EncodingError::InvalidEnumValue {
            type_name: "VariantTypeId",
            value: v.into(),
        })
    }
}

/// A value of any built-in type, or an array of such values.
///
/// Heap-allocated variants are boxed so that a `Variant` stays 32 bytes.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Variant {
    /// No value (null variant).
    #[default]
    Empty,
    /// `Boolean`
    Boolean(bool),
    /// `SByte`
    SByte(i8),
    /// `Byte`
    Byte(u8),
    /// `Int16`
    Int16(i16),
    /// `UInt16`
    UInt16(u16),
    /// `Int32`
    Int32(i32),
    /// `UInt32`
    UInt32(u32),
    /// `Int64`
    Int64(i64),
    /// `UInt64`
    UInt64(u64),
    /// `Float`
    Float(f32),
    /// `Double`
    Double(f64),
    /// `String`
    String(UaString),
    /// `DateTime`
    DateTime(DateTime),
    /// `Guid`
    Guid(Guid),
    /// `ByteString`
    ByteString(ByteString),
    /// `XmlElement`
    XmlElement(XmlElement),
    /// `NodeId`
    NodeId(Box<NodeId>),
    /// `ExpandedNodeId`
    ExpandedNodeId(Box<ExpandedNodeId>),
    /// `StatusCode`
    StatusCode(StatusCode),
    /// `QualifiedName`
    QualifiedName(Box<QualifiedName>),
    /// `LocalizedText`
    LocalizedText(Box<LocalizedText>),
    /// `ExtensionObject`
    ExtensionObject(Box<ExtensionObject>),
    /// `DataValue`
    DataValue(Box<DataValue>),
    /// `DiagnosticInfo`
    DiagnosticInfo(Box<DiagnosticInfo>),
    /// One- or multi-dimensional array.
    Array(Box<VariantArray>),
}

/// The elements of a Variant array, stored as a typed vector.
#[derive(Debug, Clone, PartialEq)]
pub enum ArrayValues {
    /// `Boolean[]`
    Boolean(Vec<bool>),
    /// `SByte[]`
    SByte(Vec<i8>),
    /// `Byte[]`
    Byte(Vec<u8>),
    /// `Int16[]`
    Int16(Vec<i16>),
    /// `UInt16[]`
    UInt16(Vec<u16>),
    /// `Int32[]`
    Int32(Vec<i32>),
    /// `UInt32[]`
    UInt32(Vec<u32>),
    /// `Int64[]`
    Int64(Vec<i64>),
    /// `UInt64[]`
    UInt64(Vec<u64>),
    /// `Float[]`
    Float(Vec<f32>),
    /// `Double[]`
    Double(Vec<f64>),
    /// `String[]`
    String(Vec<UaString>),
    /// `DateTime[]`
    DateTime(Vec<DateTime>),
    /// `Guid[]`
    Guid(Vec<Guid>),
    /// `ByteString[]`
    ByteString(Vec<ByteString>),
    /// `XmlElement[]`
    XmlElement(Vec<XmlElement>),
    /// `NodeId[]`
    NodeId(Vec<NodeId>),
    /// `ExpandedNodeId[]`
    ExpandedNodeId(Vec<ExpandedNodeId>),
    /// `StatusCode[]`
    StatusCode(Vec<StatusCode>),
    /// `QualifiedName[]`
    QualifiedName(Vec<QualifiedName>),
    /// `LocalizedText[]`
    LocalizedText(Vec<LocalizedText>),
    /// `ExtensionObject[]`
    ExtensionObject(Vec<ExtensionObject>),
    /// `DataValue[]`
    DataValue(Vec<DataValue>),
    /// `Variant[]`
    Variant(Vec<Variant>),
    /// `DiagnosticInfo[]`
    DiagnosticInfo(Vec<DiagnosticInfo>),
}

/// Applies `$body` to the vector inside any [`ArrayValues`] variant.
macro_rules! with_array {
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

/// Encodes fixed-size numeric elements (little endian) through a 512-byte stack block: one
/// capacity check and one copy per block instead of per element (same bytes as encoding the
/// elements one by one; `BufferFull` before writing anything when the buffer is too small).
fn encode_le_elements<T, B: BufMut + ?Sized, const N: usize>(
    values: &[T],
    buf: &mut B,
    to_le: impl Fn(&T) -> [u8; N],
) -> EncodingResult<()> {
    const BLOCK: usize = 512;
    let total = values
        .len()
        .checked_mul(N)
        .ok_or(EncodingError::Encoding("array too large"))?;
    crate::encoding::ensure_capacity(buf, total)?;
    let mut block = [0u8; BLOCK];
    for chunk in values.chunks((BLOCK / N).max(1)) {
        for (dst, v) in block.as_chunks_mut::<N>().0.iter_mut().zip(chunk) {
            *dst = to_le(v);
        }
        let used = block.get(..chunk.len() * N).ok_or(EncodingError::BufferFull)?;
        buf.put_slice(used);
    }
    Ok(())
}

fn decode_elems<T: BinaryDecode>(dec: &mut Decoder<'_>, n: usize) -> EncodingResult<Vec<T>> {
    dec.charge_array::<T>(n)?;
    let mut v = Vec::with_capacity(prealloc_len::<T>(n));
    for _ in 0..n {
        v.push(T::decode(dec)?);
    }
    Ok(v)
}

impl ArrayValues {
    /// The element type.
    pub fn type_id(&self) -> VariantTypeId {
        use VariantTypeId as T;
        match self {
            Self::Boolean(_) => T::Boolean,
            Self::SByte(_) => T::SByte,
            Self::Byte(_) => T::Byte,
            Self::Int16(_) => T::Int16,
            Self::UInt16(_) => T::UInt16,
            Self::Int32(_) => T::Int32,
            Self::UInt32(_) => T::UInt32,
            Self::Int64(_) => T::Int64,
            Self::UInt64(_) => T::UInt64,
            Self::Float(_) => T::Float,
            Self::Double(_) => T::Double,
            Self::String(_) => T::String,
            Self::DateTime(_) => T::DateTime,
            Self::Guid(_) => T::Guid,
            Self::ByteString(_) => T::ByteString,
            Self::XmlElement(_) => T::XmlElement,
            Self::NodeId(_) => T::NodeId,
            Self::ExpandedNodeId(_) => T::ExpandedNodeId,
            Self::StatusCode(_) => T::StatusCode,
            Self::QualifiedName(_) => T::QualifiedName,
            Self::LocalizedText(_) => T::LocalizedText,
            Self::ExtensionObject(_) => T::ExtensionObject,
            Self::DataValue(_) => T::DataValue,
            Self::Variant(_) => T::Variant,
            Self::DiagnosticInfo(_) => T::DiagnosticInfo,
        }
    }

    /// Number of elements.
    pub fn len(&self) -> usize {
        with_array!(self, v => v.len())
    }

    /// `true` when there are no elements.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// An empty array of the given element type (`None` for `Null`).
    pub fn empty(type_id: VariantTypeId) -> Option<Self> {
        let mut dec = Decoder::new(&[], &NO_LIMITS);
        Self::decode_elements(type_id, 0, &mut dec).ok()
    }

    /// Element `i` as a scalar [`Variant`].
    pub fn get(&self, i: usize) -> Option<Variant> {
        Some(match self {
            Self::Boolean(v) => Variant::Boolean(*v.get(i)?),
            Self::SByte(v) => Variant::SByte(*v.get(i)?),
            Self::Byte(v) => Variant::Byte(*v.get(i)?),
            Self::Int16(v) => Variant::Int16(*v.get(i)?),
            Self::UInt16(v) => Variant::UInt16(*v.get(i)?),
            Self::Int32(v) => Variant::Int32(*v.get(i)?),
            Self::UInt32(v) => Variant::UInt32(*v.get(i)?),
            Self::Int64(v) => Variant::Int64(*v.get(i)?),
            Self::UInt64(v) => Variant::UInt64(*v.get(i)?),
            Self::Float(v) => Variant::Float(*v.get(i)?),
            Self::Double(v) => Variant::Double(*v.get(i)?),
            Self::String(v) => Variant::String(v.get(i)?.clone()),
            Self::DateTime(v) => Variant::DateTime(*v.get(i)?),
            Self::Guid(v) => Variant::Guid(*v.get(i)?),
            Self::ByteString(v) => Variant::ByteString(v.get(i)?.clone()),
            Self::XmlElement(v) => Variant::XmlElement(v.get(i)?.clone()),
            Self::NodeId(v) => Variant::NodeId(Box::new(v.get(i)?.clone())),
            Self::ExpandedNodeId(v) => Variant::ExpandedNodeId(Box::new(v.get(i)?.clone())),
            Self::StatusCode(v) => Variant::StatusCode(*v.get(i)?),
            Self::QualifiedName(v) => Variant::QualifiedName(Box::new(v.get(i)?.clone())),
            Self::LocalizedText(v) => Variant::LocalizedText(Box::new(v.get(i)?.clone())),
            Self::ExtensionObject(v) => Variant::ExtensionObject(Box::new(v.get(i)?.clone())),
            Self::DataValue(v) => Variant::DataValue(Box::new(v.get(i)?.clone())),
            Self::Variant(v) => v.get(i)?.clone(),
            Self::DiagnosticInfo(v) => Variant::DiagnosticInfo(Box::new(v.get(i)?.clone())),
        })
    }

    fn elements_byte_len(&self) -> usize {
        with_array!(self, v => v.iter().map(BinaryEncode::byte_len).sum::<usize>())
    }

    fn encode_elements<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        match self {
            Self::SByte(v) => encode_le_elements(v, buf, |x| x.to_le_bytes()),
            Self::Byte(v) => write_bytes(buf, v),
            Self::Int16(v) => encode_le_elements(v, buf, |x| x.to_le_bytes()),
            Self::UInt16(v) => encode_le_elements(v, buf, |x| x.to_le_bytes()),
            Self::Int32(v) => encode_le_elements(v, buf, |x| x.to_le_bytes()),
            Self::UInt32(v) => encode_le_elements(v, buf, |x| x.to_le_bytes()),
            Self::Int64(v) => encode_le_elements(v, buf, |x| x.to_le_bytes()),
            Self::UInt64(v) => encode_le_elements(v, buf, |x| x.to_le_bytes()),
            Self::Float(v) => encode_le_elements(v, buf, |x| x.to_le_bytes()),
            Self::Double(v) => encode_le_elements(v, buf, |x| x.to_le_bytes()),
            _ => with_array!(self, v => {
                for x in v {
                    x.encode(buf)?;
                }
                Ok(())
            }),
        }
    }

    fn decode_elements(type_id: VariantTypeId, n: usize, dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        use VariantTypeId as T;
        Ok(match type_id {
            T::Null => return Err(EncodingError::InvalidData("array of null variants")),
            T::Boolean => Self::Boolean(decode_elems(dec, n)?),
            T::SByte => Self::SByte(decode_elems(dec, n)?),
            T::Byte => Self::Byte(decode_elems(dec, n)?),
            T::Int16 => Self::Int16(decode_elems(dec, n)?),
            T::UInt16 => Self::UInt16(decode_elems(dec, n)?),
            T::Int32 => Self::Int32(decode_elems(dec, n)?),
            T::UInt32 => Self::UInt32(decode_elems(dec, n)?),
            T::Int64 => Self::Int64(decode_elems(dec, n)?),
            T::UInt64 => Self::UInt64(decode_elems(dec, n)?),
            T::Float => Self::Float(decode_elems(dec, n)?),
            T::Double => Self::Double(decode_elems(dec, n)?),
            T::String => Self::String(decode_elems(dec, n)?),
            T::DateTime => Self::DateTime(decode_elems(dec, n)?),
            T::Guid => Self::Guid(decode_elems(dec, n)?),
            T::ByteString => Self::ByteString(decode_elems(dec, n)?),
            T::XmlElement => Self::XmlElement(decode_elems(dec, n)?),
            T::NodeId => Self::NodeId(decode_elems(dec, n)?),
            T::ExpandedNodeId => Self::ExpandedNodeId(decode_elems(dec, n)?),
            T::StatusCode => Self::StatusCode(decode_elems(dec, n)?),
            T::QualifiedName => Self::QualifiedName(decode_elems(dec, n)?),
            T::LocalizedText => Self::LocalizedText(decode_elems(dec, n)?),
            T::ExtensionObject => Self::ExtensionObject(decode_elems(dec, n)?),
            T::DataValue => Self::DataValue(decode_elems(dec, n)?),
            T::Variant => Self::Variant(decode_elems(dec, n)?),
            T::DiagnosticInfo => Self::DiagnosticInfo(decode_elems(dec, n)?),
        })
    }
}

static NO_LIMITS: crate::DecodingOptions = crate::DecodingOptions {
    max_string_length: 0,
    max_byte_string_length: 0,
    max_array_length: 0,
    max_message_size: 0,
    max_recursion_depth: 0,
    max_decoded_memory: 0,
    memory_budget: None,
};

/// An array value of a [`Variant`], with optional dimensions for multi-dimensional arrays.
///
/// For a matrix, `values` holds the elements in row-major order (the last index varies
/// fastest) and the product of `dimensions` equals `values.len()`.
#[derive(Debug, Clone, PartialEq)]
pub struct VariantArray {
    /// The elements.
    pub values: ArrayValues,
    /// Length of each dimension (`None` for a one-dimensional array).
    pub dimensions: Option<Vec<u32>>,
}

impl VariantArray {
    /// A one-dimensional array.
    pub fn new(values: ArrayValues) -> Self {
        Self {
            values,
            dimensions: None,
        }
    }

    /// A multi-dimensional array (row-major `values`); fails with
    /// [`EncodingError::InvalidData`] if the product of `dimensions` does not equal the
    /// number of elements.
    pub fn with_dimensions(values: ArrayValues, dimensions: Vec<u32>) -> EncodingResult<Self> {
        let a = Self {
            values,
            dimensions: Some(dimensions),
        };
        a.validate()?;
        Ok(a)
    }

    /// Check that the dimensions (if any) match the number of elements.
    pub fn validate(&self) -> EncodingResult<()> {
        if let Some(dims) = &self.dimensions {
            if dims.is_empty() {
                return Err(EncodingError::InvalidData("an array has at least one dimension"));
            }
            let product = dims
                .iter()
                .try_fold(1usize, |acc, &d| acc.checked_mul(usize::try_from(d).ok()?));
            if product != Some(self.values.len()) {
                return Err(EncodingError::InvalidData(
                    "array dimensions do not match the number of elements",
                ));
            }
        }
        Ok(())
    }

    /// The value rank: 1 for a one-dimensional array, the number of dimensions otherwise.
    pub fn value_rank(&self) -> usize {
        self.dimensions.as_ref().map_or(1, Vec::len)
    }
}

const ARRAY_VALUES_FLAG: u8 = 0x80;
const ARRAY_DIMENSIONS_FLAG: u8 = 0x40;

impl Variant {
    /// The built-in type of the value (element type for arrays).
    pub fn type_id(&self) -> VariantTypeId {
        use VariantTypeId as T;
        match self {
            Self::Empty => T::Null,
            Self::Boolean(_) => T::Boolean,
            Self::SByte(_) => T::SByte,
            Self::Byte(_) => T::Byte,
            Self::Int16(_) => T::Int16,
            Self::UInt16(_) => T::UInt16,
            Self::Int32(_) => T::Int32,
            Self::UInt32(_) => T::UInt32,
            Self::Int64(_) => T::Int64,
            Self::UInt64(_) => T::UInt64,
            Self::Float(_) => T::Float,
            Self::Double(_) => T::Double,
            Self::String(_) => T::String,
            Self::DateTime(_) => T::DateTime,
            Self::Guid(_) => T::Guid,
            Self::ByteString(_) => T::ByteString,
            Self::XmlElement(_) => T::XmlElement,
            Self::NodeId(_) => T::NodeId,
            Self::ExpandedNodeId(_) => T::ExpandedNodeId,
            Self::StatusCode(_) => T::StatusCode,
            Self::QualifiedName(_) => T::QualifiedName,
            Self::LocalizedText(_) => T::LocalizedText,
            Self::ExtensionObject(_) => T::ExtensionObject,
            Self::DataValue(_) => T::DataValue,
            Self::DiagnosticInfo(_) => T::DiagnosticInfo,
            Self::Array(a) => a.values.type_id(),
        }
    }

    /// `true` for [`Variant::Empty`].
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    /// `true` for arrays.
    pub fn is_array(&self) -> bool {
        matches!(self, Self::Array(_))
    }

    /// The array, if this is one.
    pub fn as_array(&self) -> Option<&VariantArray> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    /// Build a one-dimensional array variant.
    pub fn array(values: ArrayValues) -> Self {
        Self::Array(Box::new(VariantArray::new(values)))
    }

    /// Build a multi-dimensional array variant (row-major `values`).
    pub fn matrix(values: ArrayValues, dimensions: Vec<u32>) -> EncodingResult<Self> {
        Ok(Self::Array(Box::new(VariantArray::with_dimensions(
            values, dimensions,
        )?)))
    }

    /// Wrap a structure into an `ExtensionObject` variant.
    pub fn from_structure<T: crate::UaStructure>(value: T) -> Self {
        Self::ExtensionObject(Box::new(ExtensionObject::from_value(value)))
    }

    /// Value rank as in Part 3: -1 scalar, 1 one-dimensional array, n for n dimensions.
    pub fn value_rank(&self) -> i32 {
        match self {
            Self::Array(a) => i32::try_from(a.value_rank()).unwrap_or(i32::MAX),
            _ => -1,
        }
    }

    fn scalar_byte_len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Boolean(v) => v.byte_len(),
            Self::SByte(v) => v.byte_len(),
            Self::Byte(v) => v.byte_len(),
            Self::Int16(v) => v.byte_len(),
            Self::UInt16(v) => v.byte_len(),
            Self::Int32(v) => v.byte_len(),
            Self::UInt32(v) => v.byte_len(),
            Self::Int64(v) => v.byte_len(),
            Self::UInt64(v) => v.byte_len(),
            Self::Float(v) => v.byte_len(),
            Self::Double(v) => v.byte_len(),
            Self::String(v) => v.byte_len(),
            Self::DateTime(v) => v.byte_len(),
            Self::Guid(v) => v.byte_len(),
            Self::ByteString(v) => v.byte_len(),
            Self::XmlElement(v) => v.byte_len(),
            Self::NodeId(v) => v.byte_len(),
            Self::ExpandedNodeId(v) => v.byte_len(),
            Self::StatusCode(v) => v.byte_len(),
            Self::QualifiedName(v) => v.byte_len(),
            Self::LocalizedText(v) => v.byte_len(),
            Self::ExtensionObject(v) => v.byte_len(),
            Self::DataValue(v) => v.byte_len(),
            Self::DiagnosticInfo(v) => v.byte_len(),
            Self::Array(_) => 0,
        }
    }

    fn encode_scalar<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        match self {
            Self::Empty | Self::Array(_) => Ok(()),
            Self::Boolean(v) => v.encode(buf),
            Self::SByte(v) => v.encode(buf),
            Self::Byte(v) => v.encode(buf),
            Self::Int16(v) => v.encode(buf),
            Self::UInt16(v) => v.encode(buf),
            Self::Int32(v) => v.encode(buf),
            Self::UInt32(v) => v.encode(buf),
            Self::Int64(v) => v.encode(buf),
            Self::UInt64(v) => v.encode(buf),
            Self::Float(v) => v.encode(buf),
            Self::Double(v) => v.encode(buf),
            Self::String(v) => v.encode(buf),
            Self::DateTime(v) => v.encode(buf),
            Self::Guid(v) => v.encode(buf),
            Self::ByteString(v) => v.encode(buf),
            Self::XmlElement(v) => v.encode(buf),
            Self::NodeId(v) => v.encode(buf),
            Self::ExpandedNodeId(v) => v.encode(buf),
            Self::StatusCode(v) => v.encode(buf),
            Self::QualifiedName(v) => v.encode(buf),
            Self::LocalizedText(v) => v.encode(buf),
            Self::ExtensionObject(v) => v.encode(buf),
            Self::DataValue(v) => v.encode(buf),
            Self::DiagnosticInfo(v) => v.encode(buf),
        }
    }

    fn decode_scalar(type_id: VariantTypeId, dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        use VariantTypeId as T;
        Ok(match type_id {
            T::Null => Self::Empty,
            T::Boolean => Self::Boolean(dec.decode()?),
            T::SByte => Self::SByte(dec.decode()?),
            T::Byte => Self::Byte(dec.decode()?),
            T::Int16 => Self::Int16(dec.decode()?),
            T::UInt16 => Self::UInt16(dec.decode()?),
            T::Int32 => Self::Int32(dec.decode()?),
            T::UInt32 => Self::UInt32(dec.decode()?),
            T::Int64 => Self::Int64(dec.decode()?),
            T::UInt64 => Self::UInt64(dec.decode()?),
            T::Float => Self::Float(dec.decode()?),
            T::Double => Self::Double(dec.decode()?),
            T::String => Self::String(dec.decode()?),
            T::DateTime => Self::DateTime(dec.decode()?),
            T::Guid => Self::Guid(dec.decode()?),
            T::ByteString => Self::ByteString(dec.decode()?),
            T::XmlElement => Self::XmlElement(dec.decode()?),
            T::NodeId => Self::NodeId(dec.decode()?),
            T::ExpandedNodeId => Self::ExpandedNodeId(dec.decode()?),
            T::StatusCode => Self::StatusCode(dec.decode()?),
            T::QualifiedName => Self::QualifiedName(dec.decode()?),
            T::LocalizedText => Self::LocalizedText(dec.decode()?),
            T::ExtensionObject => Self::ExtensionObject(dec.decode()?),
            T::DataValue => Self::DataValue(dec.decode()?),
            T::Variant => return Err(EncodingError::InvalidData("scalar Variant inside a Variant")),
            T::DiagnosticInfo => Self::DiagnosticInfo(dec.decode()?),
        })
    }

    fn decode_body(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        let mask = dec.read_u8()?;
        let type_id =
            VariantTypeId::from_u8(mask & 0x3F).ok_or(EncodingError::InvalidData("unknown Variant type"))?;
        if mask & ARRAY_VALUES_FLAG == 0 {
            if mask & ARRAY_DIMENSIONS_FLAG != 0 {
                return Err(EncodingError::InvalidData("Variant dimensions without array"));
            }
            return Self::decode_scalar(type_id, dec);
        }
        let n = dec.read_array_length()?.unwrap_or(0);
        let values = ArrayValues::decode_elements(type_id, n, dec)?;
        let dimensions = if mask & ARRAY_DIMENSIONS_FLAG != 0 {
            let dims: Vec<i32> = Vec::decode(dec)?;
            let dims = dims
                .into_iter()
                .map(u32::try_from)
                .collect::<Result<Vec<u32>, _>>()
                .map_err(|_| EncodingError::InvalidData("negative array dimension"))?;
            Some(dims)
        } else {
            None
        };
        let array = VariantArray { values, dimensions };
        array.validate()?;
        Ok(Self::Array(Box::new(array)))
    }
}

impl BinaryEncode for Variant {
    fn byte_len(&self) -> usize {
        match self {
            Self::Array(a) => {
                let elements = if matches!(a.values, ArrayValues::Variant(_)) {
                    crate::encoding::nested_byte_len(|| a.values.elements_byte_len())
                } else {
                    a.values.elements_byte_len()
                };
                1 + 4 + elements + a.dimensions.as_ref().map_or(0, |d| 4 + 4 * d.len())
            }
            _ => 1 + self.scalar_byte_len(),
        }
    }

    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        let id = self.type_id().as_u8();
        match self {
            Self::Array(a) => {
                a.validate()
                    .map_err(|_| EncodingError::Encoding("array dimensions do not match"))?;
                let mut mask = id | ARRAY_VALUES_FLAG;
                if a.dimensions.is_some() {
                    mask |= ARRAY_DIMENSIONS_FLAG;
                }
                write_bytes(buf, &[mask])?;
                write_length(buf, Some(a.values.len()))?;
                if matches!(a.values, ArrayValues::Variant(_)) {
                    let _depth = crate::encoding::EncodeDepthGuard::enter()?;
                    a.values.encode_elements(buf)?;
                } else {
                    a.values.encode_elements(buf)?;
                }
                if let Some(dims) = &a.dimensions {
                    write_length(buf, Some(dims.len()))?;
                    for d in dims {
                        let d = i32::try_from(*d)
                            .map_err(|_| EncodingError::Encoding("dimension exceeds i32::MAX"))?;
                        d.encode(buf)?;
                    }
                }
                Ok(())
            }
            _ => {
                write_bytes(buf, &[id])?;
                self.encode_scalar(buf)
            }
        }
    }
}

impl BinaryDecode for Variant {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        dec.with_nested(Self::decode_body)
    }
}

impl fmt::Display for Variant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("<null>"),
            Self::Boolean(v) => write!(f, "{v}"),
            Self::SByte(v) => write!(f, "{v}"),
            Self::Byte(v) => write!(f, "{v}"),
            Self::Int16(v) => write!(f, "{v}"),
            Self::UInt16(v) => write!(f, "{v}"),
            Self::Int32(v) => write!(f, "{v}"),
            Self::UInt32(v) => write!(f, "{v}"),
            Self::Int64(v) => write!(f, "{v}"),
            Self::UInt64(v) => write!(f, "{v}"),
            Self::Float(v) => write!(f, "{v}"),
            Self::Double(v) => write!(f, "{v}"),
            Self::String(v) => write!(f, "{v}"),
            Self::DateTime(v) => write!(f, "{v}"),
            Self::Guid(v) => write!(f, "{v}"),
            Self::NodeId(v) => write!(f, "{v}"),
            Self::ExpandedNodeId(v) => write!(f, "{v}"),
            Self::StatusCode(v) => write!(f, "{v}"),
            Self::QualifiedName(v) => write!(f, "{v}"),
            Self::LocalizedText(v) => write!(f, "{v}"),
            other => write!(f, "{other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Conversions
// ---------------------------------------------------------------------------------------------

macro_rules! scalar_conversions {
    ($($t:ty => $var:ident),* $(,)?) => {$(
        impl From<$t> for Variant {
            fn from(v: $t) -> Self {
                Variant::$var(v)
            }
        }
        impl TryFrom<&Variant> for $t {
            type Error = StatusCode;
            /// Fails with `BadTypeMismatch` if the variant holds another type.
            fn try_from(v: &Variant) -> Result<Self, Self::Error> {
                match v {
                    Variant::$var(x) => Ok(x.clone()),
                    _ => Err(StatusCode::BAD_TYPE_MISMATCH),
                }
            }
        }
        impl From<Vec<$t>> for Variant {
            fn from(v: Vec<$t>) -> Self {
                Variant::array(ArrayValues::$var(v))
            }
        }
        impl From<Vec<$t>> for ArrayValues {
            fn from(v: Vec<$t>) -> Self {
                ArrayValues::$var(v)
            }
        }
    )*};
}

scalar_conversions!(
    bool => Boolean, i8 => SByte, u8 => Byte, i16 => Int16, u16 => UInt16, i32 => Int32, u32 => UInt32,
    i64 => Int64, u64 => UInt64, f32 => Float, f64 => Double, UaString => String, DateTime => DateTime,
    Guid => Guid, ByteString => ByteString, XmlElement => XmlElement, StatusCode => StatusCode,
);

macro_rules! boxed_conversions {
    ($($t:ty => $var:ident),* $(,)?) => {$(
        impl From<$t> for Variant {
            fn from(v: $t) -> Self {
                Variant::$var(Box::new(v))
            }
        }
        impl TryFrom<&Variant> for $t {
            type Error = StatusCode;
            /// Fails with `BadTypeMismatch` if the variant holds another type.
            fn try_from(v: &Variant) -> Result<Self, Self::Error> {
                match v {
                    Variant::$var(x) => Ok((**x).clone()),
                    _ => Err(StatusCode::BAD_TYPE_MISMATCH),
                }
            }
        }
        impl From<Vec<$t>> for Variant {
            fn from(v: Vec<$t>) -> Self {
                Variant::array(ArrayValues::$var(v))
            }
        }
        impl From<Vec<$t>> for ArrayValues {
            fn from(v: Vec<$t>) -> Self {
                ArrayValues::$var(v)
            }
        }
    )*};
}

boxed_conversions!(
    NodeId => NodeId, ExpandedNodeId => ExpandedNodeId, QualifiedName => QualifiedName,
    LocalizedText => LocalizedText, ExtensionObject => ExtensionObject, DataValue => DataValue,
    DiagnosticInfo => DiagnosticInfo,
);

impl From<&str> for Variant {
    fn from(v: &str) -> Self {
        Variant::String(v.into())
    }
}

impl From<String> for Variant {
    fn from(v: String) -> Self {
        Variant::String(v.into())
    }
}

impl From<Vec<String>> for Variant {
    fn from(v: Vec<String>) -> Self {
        Variant::array(ArrayValues::String(v.into_iter().map(UaString::from).collect()))
    }
}

impl From<Vec<&str>> for Variant {
    fn from(v: Vec<&str>) -> Self {
        Variant::array(ArrayValues::String(v.into_iter().map(UaString::from).collect()))
    }
}

impl From<Vec<Variant>> for Variant {
    fn from(v: Vec<Variant>) -> Self {
        Variant::array(ArrayValues::Variant(v))
    }
}

impl From<ArrayValues> for Variant {
    fn from(v: ArrayValues) -> Self {
        Variant::array(v)
    }
}

impl From<VariantArray> for Variant {
    fn from(v: VariantArray) -> Self {
        Variant::Array(Box::new(v))
    }
}

impl TryFrom<&Variant> for String {
    type Error = StatusCode;
    fn try_from(v: &Variant) -> Result<Self, Self::Error> {
        match v {
            Variant::String(s) => Ok(s.as_str().to_owned()),
            _ => Err(StatusCode::BAD_TYPE_MISMATCH),
        }
    }
}

impl<T> From<Option<T>> for Variant
where
    Variant: From<T>,
{
    /// `None` becomes [`Variant::Empty`].
    fn from(v: Option<T>) -> Self {
        v.map_or(Variant::Empty, Variant::from)
    }
}
