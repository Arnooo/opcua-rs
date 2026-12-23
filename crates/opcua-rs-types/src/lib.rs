//! OPC UA built-in and generated data types with a bounded, safe binary codec.
//!
//! Port of the node-opcua packages basic-types, binary-stream, nodeid, guid, date-time,
//! status-code, variant, data-value, extension-object, types and constants. Part of
//! [opcua-rs](https://github.com/Arnooo/opcua-rs).
//!
//! # Overview
//!
//! * [`encoding`]: the [`BinaryEncode`] / [`BinaryDecode`] traits, the bounded [`Decoder`],
//!   [`DecodingOptions`] and [`EncodingError`].
//! * Built-in types: [`UaString`], [`ByteString`], [`XmlElement`], [`DateTime`], [`Guid`],
//!   [`NodeId`], [`ExpandedNodeId`], [`StatusCode`], [`QualifiedName`], [`LocalizedText`],
//!   [`ExtensionObject`], [`DataValue`], [`Variant`], [`DiagnosticInfo`].
//! * Generated from the OPC Foundation schemas: every structure and enumeration
//!   ([`generated::types`], re-exported at the crate root), [`ServiceRequest`] /
//!   [`ServiceResponse`], well-known node ids ([`ObjectId`], [`VariableId`]...), status code
//!   constants and [`AttributeId`].
//!
//! # Example: a ReadRequest on the wire
//!
//! ```
//! use opcua_rs_types::*;
//!
//! let request = ReadRequest {
//!     request_header: RequestHeader { request_handle: 1, timeout_hint: 10_000, ..Default::default() },
//!     max_age: 0.0,
//!     timestamps_to_return: TimestampsToReturn::Both,
//!     nodes_to_read: Some(vec![ReadValueId {
//!         node_id: VariableId::Server_ServerStatus_CurrentTime.into(),
//!         attribute_id: AttributeId::Value as u32,
//!         ..Default::default()
//!     }]),
//! };
//! let message = ServiceRequest::from(request);
//!
//! // encode with the binary encoding id prefix (i=631, ReadRequest_Encoding_DefaultBinary)
//! let mut bytes = Vec::new();
//! message.encode_with_type_id(&mut bytes)?;
//! assert_eq!(&bytes[..4], &[0x01, 0x00, 0x77, 0x02]);
//!
//! // decode it back, with limits suitable for untrusted input
//! let options = DecodingOptions::default();
//! let mut decoder = Decoder::new(&bytes, &options);
//! let decoded = ServiceRequest::decode_with_type_id(&mut decoder)?;
//! assert_eq!(decoded, message);
//! assert_eq!(decoded.request_handle(), 1);
//! # Ok::<(), EncodingError>(())
//! ```

#![forbid(unsafe_code)]

pub mod additional_header;
mod base64;
mod budget;
mod data_value;
mod date_time;
mod diagnostic_info;
pub mod encoding;
mod extension_object;
mod guid;
mod ids;
pub mod json;
mod messages;
mod node_id;
mod status_code;
mod string;
mod text;
mod variant;

pub mod generated;

#[cfg(test)]
mod fixture_tests;
#[cfg(test)]
mod json_fixture_tests;

pub use data_value::DataValue;
pub use date_time::DateTime;
pub use diagnostic_info::DiagnosticInfo;
pub use encoding::{
    BinaryDecode, BinaryEncode, Decoder, DecodingOptions, EncodeDepthGuard, EncodingError, EncodingResult,
    MAX_ENCODING_DEPTH, MemoryBudget, MemoryReservation, Reserved, decode_from_slice, decode_prefix,
    decode_reserved, encode_to_vec,
};
pub use extension_object::{DynEncodable, ExtensionObject, ExtensionObjectBody, UaStructure};
pub use generated::attribute_ids::AttributeId;
pub use generated::node_ids::{
    DataTypeId, MethodId, ObjectId, ObjectTypeId, ReferenceTypeId, VariableId, VariableTypeId,
};
pub use generated::registry::type_name_by_encoding_id;
pub use generated::services::{ServiceRequest, ServiceResponse};
pub use generated::types::*;
pub use guid::Guid;
pub use node_id::{ExpandedNodeId, Identifier, NodeId, ParseError};
pub use status_code::StatusCode;
pub use string::{ByteString, UaString, XmlElement};
pub use text::{LocalizedText, QualifiedName};
pub use variant::{ArrayValues, DataType, Variant, VariantArray, VariantTypeId};

/// `Duration` (Part 3): an interval in milliseconds.
pub type Duration = f64;
/// `UtcTime` (Part 3).
pub type UtcTime = DateTime;
/// `IntegerId` (Part 4): a 32-bit identifier.
pub type IntegerId = u32;
/// `Counter` (Part 4).
pub type Counter = u32;
/// `LocaleId` (Part 3), e.g. `"en-US"`.
pub type LocaleId = UaString;
/// `NumericRange` (Part 4), e.g. `"1:3"`.
pub type NumericRange = UaString;
