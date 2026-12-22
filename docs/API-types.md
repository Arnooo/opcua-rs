# opcua-rs-types — API reference

Concise guide to the public API of `opcua-rs-types` for the other crates (transport,
secure channel, address space, server, client). Everything below is re-exported at the
crate root: `use opcua_rs_types::*;` brings it all into scope.

## Binary codec

```rust
pub trait BinaryEncode {
    fn byte_len(&self) -> usize;                                     // exact encoded size
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()>;
}
pub trait BinaryDecode: Sized {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self>;
}
```

* `encode` works with `Vec<u8>`, `BytesMut`, `&mut [u8]`... It never panics: a full fixed
  buffer gives `EncodingError::BufferFull`.
* `Decoder<'a>` wraps `&'a [u8]` + `&'a DecodingOptions` + the current nesting depth.
  `Decoder::new(bytes, &opts)`, `dec.decode::<T>()`, `position()`, `remaining()`, `rest()`,
  `read_bytes(n)`, `read_u8/u16/u32/i32`, `read_length(what, limit)`,
  `read_array_length()`, `with_nested(|d| ...)` (depth-limited recursion),
  `sub_decoder(slice)`.
* Helpers: `encode_to_vec(&v)`, `decode_from_slice::<T>(bytes, &opts)` (fails on trailing
  bytes and on `bytes.len() > max_message_size`), `decode_prefix::<T>(bytes, &opts)`
  → `(value, bytes_used)`.
* Arrays: `Option<Vec<T>>` is the OPC UA array (`None` = null array, length -1). `Vec<T>`
  also implements the traits (null decodes as empty).

```rust
let opts = DecodingOptions::default();
let bytes = encode_to_vec(&NodeId::numeric(2, 1234))?;
let id: NodeId = decode_from_slice(&bytes, &opts)?;
```

### DecodingOptions (limits for untrusted input)

| field | default |
|---|---|
| `max_string_length` | 65 535 bytes (strings, string/opaque NodeIds) |
| `max_byte_string_length` | 16 MiB (ByteString, XmlElement, extension object bodies) |
| `max_array_length` | 100 000 elements |
| `max_message_size` | 16 MiB (checked by `decode_from_slice` / `decode_prefix`) |
| `max_recursion_depth` | 64 (Variant, DataValue, ExtensionObject, DiagnosticInfo, recursive structures) |
| `max_decoded_memory` | 128 MiB per message: `size_of` × length of every array + 64 bytes per nested value; bounds the in-memory amplification of compact encodings (a `DataValue` is 1 byte on the wire, ~80 in memory) |

All fields are public: `DecodingOptions { max_array_length: 10_000, ..Default::default() }`.
Lengths are checked against these limits **and** the remaining input before allocating.

### Errors

`EncodingError` (`thiserror`, `#[non_exhaustive]`): `EndOfStream`, `LimitExceeded`,
`InvalidLength`, `DepthExceeded`, `InvalidUtf8`, `InvalidEnumValue`, `InvalidData`,
`TrailingBytes`, `UnsupportedService`, `Encoding`, `BufferFull`.
`err.status_code()` / `StatusCode::from(err)`:

* `LimitExceeded`, `DepthExceeded` → `BadEncodingLimitsExceeded`
* `UnsupportedService` → `BadServiceUnsupported`
* `Encoding`, `BufferFull` → `BadEncodingError`
* everything else → `BadDecodingError`

## Built-in types

| OPC UA | Rust | notes |
|---|---|---|
| Boolean … Double | `bool`, `i8`, `u8`, `i16`, `u16`, `i32`, `u32`, `i64`, `u64`, `f32`, `f64` | |
| String | `UaString` | null ≠ empty; `UaString::null()`, `"x".into()`, `as_str()`, `value() -> Option<&str>`, `is_null()` |
| ByteString | `ByteString` | null ≠ empty; `ByteString::from(vec)`, `as_bytes()`, `value()` |
| XmlElement | `XmlElement(UaString)` | not parsed |
| DateTime | `DateTime` | 100 ns ticks since 1601; `now()`, `from_ticks`, `ticks()`, `From<SystemTime>`, `to_system_time()`, `from_unix_millis`, `to_unix_millis`, `MIN` (= null), `MAX`; ISO 8601 `Display`; out-of-range values clamped per spec |
| Guid | `Guid { data1, data2, data3, data4 }` | mixed-endian wire layout; `FromStr`/`Display` `72962B91-FA75-4AE6-8D28-B404DC7DAF63`; `from_bytes`/`to_bytes` (RFC order) |
| NodeId | `NodeId { namespace: u16, identifier: Identifier }` | see below |
| ExpandedNodeId | `ExpandedNodeId { node_id, namespace_uri: UaString, server_index: u32 }` | `svr=1;nsu=uri;s=x` syntax |
| StatusCode | `StatusCode` (u32 newtype) | see below |
| QualifiedName | `QualifiedName { namespace_index, name }` | `"1:Name"` via `From<&str>` / `FromStr` |
| LocalizedText | `LocalizedText { locale, text }` | `LocalizedText::new("en", "x")`, `LocalizedText::text("x")`, `"x".into()` |
| ExtensionObject | `ExtensionObject { type_id, body }` | see below |
| DataValue | `DataValue { value, status, source_timestamp, source_picoseconds, server_timestamp, server_picoseconds }` (all `Option`) | `DataValue::new(v)`, `new_now(v)`, `from_status(sc)`, `with_status/with_source_timestamp/with_server_timestamp`, `status()` (None → Good) |
| Variant | `Variant` enum | see below |
| DiagnosticInfo | `DiagnosticInfo` (all `Option`, recursive `inner_diagnostic_info`) | `DiagnosticInfo::null()` |

Aliases: `Duration = f64`, `UtcTime = DateTime`, `IntegerId = u32`, `Counter = u32`,
`LocaleId = UaString`, `NumericRange = UaString`.

### NodeId

```rust
NodeId::numeric(2, 1234); NodeId::string(2, "Pump1"); NodeId::guid(1, guid); NodeId::opaque(3, vec![1, 2]);
NodeId::new(2, "Pump1");                   // impl Into<Identifier>
let id: NodeId = "ns=2;s=Pump1".parse()?;  // i=, s=, g=, b=<base64>; "ns=0;" accepted
id.to_string();                            // "ns=2;s=Pump1" ("i=85" for namespace 0)
NodeId::resolve("ObjectsFolder")?;         // like node-opcua resolveNodeId: also names and bare numbers
id.is_null(); id.as_numeric(); id.as_ns0_numeric();
```

The binary encoder picks the two-byte / four-byte compact forms automatically.
Parse errors are `ParseError` (→ `BadNodeIdInvalid`).

### Well-known node ids (from `NodeIds.csv`)

One `u32` newtype per node class, with the specification names as associated constants:
`ObjectId`, `VariableId`, `MethodId`, `ObjectTypeId`, `VariableTypeId`, `DataTypeId`,
`ReferenceTypeId`.

```rust
let objects: NodeId = ObjectId::ObjectsFolder.into();            // i=85
let status = VariableId::Server_ServerStatus.node_id();          // i=2256
let now = VariableId::Server_ServerStatus_CurrentTime;           // i=2258
let has_component = ReferenceTypeId::HasComponent;               // i=47
assert!(objects == ObjectId::ObjectsFolder);                     // NodeId == typed id
ObjectId::ObjectsFolder.name();                                  // Some("ObjectsFolder")
ObjectId::from_name("Server"); ObjectId::from_node_id(&objects);
// binary encoding ids
ObjectId::ReadRequest_Encoding_DefaultBinary;                    // i=631
<ReadRequest as UaStructure>::binary_encoding_id();              // same, as a NodeId
opcua_rs_types::generated::node_ids::name_of(2256);              // Some("Server_ServerStatus")
```

### StatusCode

Constants in `UPPER_SNAKE_CASE` from `StatusCode.csv`: `StatusCode::GOOD`,
`StatusCode::BAD_NODE_ID_UNKNOWN`, `StatusCode::UNCERTAIN_INITIAL_VALUE`, ...

`is_good()`, `is_uncertain()`, `is_bad()`, `bits()`, `from_u32()`, `code()` (without info
bits), `info_bits()`, `with_info_bits()`, `name()` (`"BadNodeIdUnknown"`), `description()`,
`from_name()`, `ok() -> Result<(), StatusCode>`. `Display`: `BadNodeIdUnknown (0x80340000)`.
Implements `std::error::Error`.

### AttributeId

`AttributeId::Value`, `AttributeId::BrowseName`, ... (`#[repr(u32)]`), `as_u32()`, `name()`,
`from_name()`, `TryFrom<u32>` (unknown → error; answer `BadAttributeIdInvalid`), `ALL`.

### Variant

```rust
Variant::Empty; Variant::from(1.5f64); Variant::from("text"); Variant::from(NodeId::numeric(0, 85));
Variant::from(vec![1i32, 2, 3]);                                       // 1-D array
Variant::matrix(ArrayValues::Int32(vec![1, 2, 3, 4]), vec![2, 2])?;     // row-major, dims validated
Variant::from(vec![Variant::Int32(1), Variant::from("x")]);            // array of variants
Variant::from_structure(my_struct);                                    // wraps into an ExtensionObject
let x: i32 = (&variant).try_into()?;                                   // Err(BadTypeMismatch)
variant.type_id();      // VariantTypeId (alias DataType): Boolean = 1 ... DiagnosticInfo = 25
variant.value_rank();   // -1 scalar, 1, n
variant.as_array();     // Option<&VariantArray { values: ArrayValues, dimensions: Option<Vec<u32>> }>
```

Arrays are typed (`ArrayValues::Double(Vec<f64>)`, ...). Large scalars are boxed; a `Variant`
is 32 bytes. A null array (length -1) decodes as an empty array.

### ExtensionObject

```rust
pub struct ExtensionObject { pub type_id: NodeId, pub body: ExtensionObjectBody }
pub enum ExtensionObjectBody { None, Binary(ByteString), Xml(XmlElement), Decoded(Box<dyn DynEncodable>) }

let eo = ExtensionObject::from_message(&AnonymousIdentityToken { policy_id: "anonymous".into() });
let token: Option<&AnonymousIdentityToken> = eo.inner_as();
let token: AnonymousIdentityToken = eo.decode_inner(&opts)?;  // also decodes raw Binary bodies
let token = eo.into_inner::<AnonymousIdentityToken>();       // Result<T, ExtensionObject>
ExtensionObject::null(); ExtensionObject::from_binary(type_id, bytes);
```

When decoding, bodies whose `type_id` is a namespace 0 `DefaultBinary` encoding id of a
generated structure are decoded into `Decoded(...)`. Others stay `Binary` (bounded by
`max_byte_string_length`); decode them later with `decode_inner::<T>()` where `T` is a custom
type implementing `UaStructure`:

```rust
pub trait UaStructure: BinaryEncode + BinaryDecode + Clone + PartialEq + Debug + Send + Sync + 'static {
    const TYPE_NAME: &'static str;
    fn data_type_id() -> NodeId;
    fn binary_encoding_id() -> NodeId;
}
```

`type_name_by_encoding_id(631) == Some("ReadRequest")`.

## Generated structures and enumerations

Every structure and enumeration of `Opc.Ua.Types.bsd` is in `generated::types` (re-exported
at the root), with snake_case fields:

* structures: `#[derive(Debug, Clone, PartialEq, Default)]`, `BinaryEncode`, `BinaryDecode`,
  and `UaStructure` when the type has a `DefaultBinary` encoding; arrays are
  `Option<Vec<T>>`; build with struct literals + `..Default::default()`;
* enumerations: `#[repr(i32)]`, `Default` = first value, `TryFrom<i32>` (invalid → error),
  `as_i32()`, `name()` (`MessageSecurityMode::SignAndEncrypt`);
* option sets: `u8`/`u16`/`u32` newtypes with constants (`AccessLevelType::CURRENT_READ`),
  `|`, `&`, `contains`, `insert`, `remove`, `bits()`;
* the generator also supports optional fields (`Option<T>` + encoding mask), unions
  (Rust enums with a `Null` variant) and recursive structures (boxed, depth-limited), which
  the current standard dictionary does not use.

Helpers: `RequestHeader::new(token, handle, timeout_ms)`, `ResponseHeader::new(&request_header, status)`,
`ResponseHeader::for_handle(handle, status)`, `ServiceFault::new(&request_header, status)`,
`ReadValueId::new(node, AttributeId::Value)`, `ReadValueId::value_of(node)`.

## Service messages

`ServiceRequest` (one variant per `*Request` with a `RequestHeader`) and `ServiceResponse`
(each `*Response` plus `ServiceFault`). Variants are named without the suffix and boxed:
`ServiceRequest::Read(Box<ReadRequest>)`, `ServiceResponse::ServiceFault(Box<ServiceFault>)`.

```rust
let msg: ServiceRequest = ReadRequest { /* ... */ ..Default::default() }.into();
msg.encoding_id();             // NodeId i=631
msg.type_name();               // "ReadRequest"
msg.request_header();          // &RequestHeader (also request_header_mut())
msg.request_handle();
let mut buf = Vec::new();
msg.encode_with_type_id(&mut buf)?;            // NodeId prefix + body (BinaryEncode does the same)
let mut dec = Decoder::new(&buf, &opts);
let msg = ServiceRequest::decode_with_type_id(&mut dec)?;   // dispatch on the prefix
match msg {
    ServiceRequest::Read(r) => { /* r.nodes_to_read */ }
    _ => {}
}

let resp = ServiceResponse::fault(&request_header, StatusCode::BAD_SESSION_ID_INVALID);
resp.response_header(); resp.request_handle(); resp.service_result(); resp.is_service_fault();
```

An unknown or wrong-direction type id fails with `EncodingError::UnsupportedService`
(→ `BadServiceUnsupported`); the server should answer with a `ServiceFault`.

## Regenerating

`cargo run -p opcua-rs-codegen` regenerates `crates/opcua-rs-types/src/generated/` from
`schemas/` (needs `rustfmt`). The test `opcua-rs-codegen/tests/up_to_date.rs` fails when the
committed files are stale. Never edit generated files by hand.
