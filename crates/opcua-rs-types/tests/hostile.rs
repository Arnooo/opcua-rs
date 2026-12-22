//! Hostile input: the decoder must fail fast, without panicking and without allocating
//! according to declared lengths.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{decode, hex};
use opcua_rs_types::*;

fn limits(e: &EncodingError) -> bool {
    e.status_code() == StatusCode::BAD_ENCODING_LIMITS_EXCEEDED
}

fn decoding(e: &EncodingError) -> bool {
    e.status_code() == StatusCode::BAD_DECODING_ERROR
}

#[test]
fn huge_declared_lengths_fail_before_allocating() {
    // i32::MAX bytes declared, 4 available
    let huge = hex("ffffff7f 41424344");
    assert!(limits(&decode::<UaString>(&huge).unwrap_err()));
    assert!(limits(&decode::<ByteString>(&huge).unwrap_err()));
    assert!(limits(&decode::<XmlElement>(&huge).unwrap_err()));
    assert!(limits(&decode::<Option<Vec<u8>>>(&huge).unwrap_err()));
    assert!(limits(&decode::<Option<Vec<Variant>>>(&huge).unwrap_err()));
    // within limits but beyond the input: end of stream, still no allocation
    let opts = DecodingOptions {
        max_string_length: usize::MAX,
        max_array_length: usize::MAX,
        ..Default::default()
    };
    let err = decode_from_slice::<UaString>(&huge, &opts).unwrap_err();
    assert_eq!(
        err,
        EncodingError::EndOfStream {
            needed: 0x7fff_ffff,
            remaining: 4
        }
    );
    let err = decode_from_slice::<Option<Vec<u64>>>(&huge, &opts).unwrap_err();
    assert!(decoding(&err));
    // Variant array of 100 000 elements declared in 5 bytes
    assert!(decode::<Variant>(&hex("86 a0860100 00")).is_err());
    // string NodeId, extension object body
    assert!(decode::<NodeId>(&hex("03 0100 ffffff7f")).is_err());
    assert!(limits(
        &decode::<ExtensionObject>(&hex("0002 01 ffffff7f")).unwrap_err()
    ));
}

#[test]
fn configured_limits() {
    let opts = DecodingOptions {
        max_string_length: 3,
        max_array_length: 2,
        max_byte_string_length: 2,
        ..Default::default()
    };
    let s = encode_to_vec(&UaString::from("abcd")).unwrap();
    assert_eq!(
        decode_from_slice::<UaString>(&s, &opts).unwrap_err(),
        EncodingError::LimitExceeded {
            what: "string",
            length: 4,
            limit: 3
        }
    );
    let a = encode_to_vec(&Some(vec![1u8, 2, 3])).unwrap();
    assert!(limits(
        &decode_from_slice::<Option<Vec<u8>>>(&a, &opts).unwrap_err()
    ));
    let v = encode_to_vec(&Variant::from(vec![1u8, 2, 3])).unwrap();
    assert!(limits(&decode_from_slice::<Variant>(&v, &opts).unwrap_err()));
    let b = encode_to_vec(&ByteString::from(vec![1, 2, 3])).unwrap();
    assert!(limits(&decode_from_slice::<ByteString>(&b, &opts).unwrap_err()));
    // message size
    let opts = DecodingOptions {
        max_message_size: 4,
        ..Default::default()
    };
    assert!(limits(&decode_from_slice::<u64>(&[0; 8], &opts).unwrap_err()));
}

#[test]
fn negative_lengths_other_than_minus_one() {
    let minus_two = hex("feffffff");
    assert_eq!(
        decode::<UaString>(&minus_two),
        Err(EncodingError::InvalidLength {
            what: "string",
            length: -2
        })
    );
    assert!(decoding(&decode::<ByteString>(&minus_two).unwrap_err()));
    assert!(decoding(&decode::<Option<Vec<i32>>>(&minus_two).unwrap_err()));
    assert!(decoding(&decode::<Variant>(&hex("86 00000080")).unwrap_err()));
    assert!(decoding(
        &decode::<ExtensionObject>(&hex("0000 01 feffffff")).unwrap_err()
    ));
}

fn nested_variants(depth: usize) -> Vec<u8> {
    // array of one Variant, containing an array of one Variant, ...
    let mut bytes = Vec::new();
    for _ in 0..depth {
        bytes.extend_from_slice(&hex("98 01000000"));
    }
    bytes.push(0x00);
    bytes
}

#[test]
fn deep_variant_nesting() {
    assert!(decode::<Variant>(&nested_variants(10)).is_ok());
    let err = decode::<Variant>(&nested_variants(10_000)).unwrap_err();
    assert_eq!(err, EncodingError::DepthExceeded(64));
    assert!(limits(&err));
    // the limit is configurable
    let opts = DecodingOptions {
        max_recursion_depth: 5,
        ..Default::default()
    };
    assert!(decode_from_slice::<Variant>(&nested_variants(5), &opts).is_err());
    assert!(decode_from_slice::<Variant>(&nested_variants(4), &opts).is_ok());
}

#[test]
fn deep_data_value_nesting() {
    // DataValue { value: Variant::DataValue(DataValue { value: ... }) }
    let mut bytes = Vec::new();
    for _ in 0..1000 {
        bytes.extend_from_slice(&[0x01, 0x17]);
    }
    bytes.push(0x00);
    assert_eq!(
        decode::<DataValue>(&bytes).unwrap_err(),
        EncodingError::DepthExceeded(64)
    );
}

#[test]
fn deep_diagnostic_info_nesting() {
    let mut bytes = vec![0x40; 100_000];
    bytes.push(0x00);
    assert_eq!(
        decode::<DiagnosticInfo>(&bytes).unwrap_err(),
        EncodingError::DepthExceeded(64)
    );
    let mut ok = vec![0x40; 20];
    ok.push(0x00);
    assert!(decode::<DiagnosticInfo>(&ok).is_ok());
}

#[test]
fn deep_extension_object_nesting() {
    // ExtensionObject(KeyValuePair { key, value: Variant::ExtensionObject(KeyValuePair ...) })
    // KeyValuePair_Encoding_DefaultBinary = i=14846
    let kvp = KeyValuePair {
        key: QualifiedName::new(0, "k"),
        value: Variant::Empty,
    };
    let mut value = Variant::from_structure(kvp.clone());
    for _ in 0..100 {
        value = Variant::from_structure(KeyValuePair {
            key: QualifiedName::new(0, "k"),
            value,
        });
    }
    let bytes = encode_to_vec(&value).unwrap();
    let err = decode::<Variant>(&bytes).unwrap_err();
    assert_eq!(err, EncodingError::DepthExceeded(64));
    let opts = DecodingOptions {
        max_recursion_depth: 1000,
        ..Default::default()
    };
    assert_eq!(decode_from_slice::<Variant>(&bytes, &opts).unwrap(), value);
}

#[test]
fn truncated_buffers() {
    let msg = ServiceRequest::from(ReadRequest {
        nodes_to_read: Some(vec![ReadValueId::value_of(NodeId::string(
            2,
            "a long string identifier",
        ))]),
        ..Default::default()
    });
    let bytes = encode_to_vec(&msg).unwrap();
    for n in 0..bytes.len() {
        let err = decode::<ServiceRequest>(&bytes[..n]).unwrap_err();
        assert!(decoding(&err), "prefix {n}: {err:?}");
    }
    assert_eq!(decode::<ServiceRequest>(&bytes).unwrap(), msg);
    // every built-in fails cleanly on truncated input
    assert!(decode::<Guid>(&[0; 15]).is_err());
    assert!(decode::<DateTime>(&[0; 7]).is_err());
    assert!(decode::<NodeId>(&[0x01, 0x00]).is_err());
    assert!(decode::<ExpandedNodeId>(&[0x80, 0x00]).is_err());
    assert!(decode::<LocalizedText>(&[0x03, 1, 0, 0, 0, b'a']).is_err());
    assert!(decode::<DataValue>(&[0x02, 0, 0]).is_err());
    assert!(decode::<DiagnosticInfo>(&[0x01, 0]).is_err());
}

#[test]
fn unknown_encoding_ids() {
    // NodeId encoding byte 0x06 does not exist
    assert!(decoding(&decode::<NodeId>(&[0x06, 0, 0]).unwrap_err()));
    // invalid extension object encoding byte
    assert!(decoding(
        &decode::<ExtensionObject>(&[0x00, 0x00, 0x03]).unwrap_err()
    ));
    // unknown service type id
    let err = decode::<ServiceRequest>(&hex("01 00 ffff")).unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_SERVICE_UNSUPPORTED);
    // a known type id whose body is garbage fails instead of being kept raw
    assert!(decode::<ExtensionObject>(&hex("01 00 7402 01 01000000 ff")).is_err());
}

#[test]
fn invalid_enum_values() {
    // TimestampsToReturn has values 0..=4 (Source, Server, Both, Neither, Invalid)
    let err = decode::<TimestampsToReturn>(&hex("09000000")).unwrap_err();
    assert_eq!(
        err,
        EncodingError::InvalidEnumValue {
            type_name: "TimestampsToReturn",
            value: 9
        }
    );
    assert!(decoding(&err));
    assert!(decode::<MessageSecurityMode>(&hex("ffffffff")).is_err());
    // inside a request
    let mut bytes = encode_to_vec(&ServiceRequest::from(ReadRequest::default())).unwrap();
    // timestamps_to_return follows the header (4 + 30 bytes) and max_age (8 bytes)
    let pos = 4 + RequestHeader::default().byte_len() + 8;
    bytes[pos] = 7;
    assert!(decoding(&decode::<ServiceRequest>(&bytes).unwrap_err()));
}

#[test]
fn invalid_utf8() {
    assert_eq!(
        decode::<UaString>(&hex("02000000 c328")),
        Err(EncodingError::InvalidUtf8)
    );
    assert!(decode::<NodeId>(&hex("03 0000 01000000 ff")).is_err());
    assert!(decode::<LocalizedText>(&hex("02 01000000 80")).is_err());
}

#[test]
fn garbage_never_panics() {
    // a cheap deterministic fuzz over a few seeds
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..20_000 {
        let len = (next() % 64) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| next().to_le_bytes()[0]).collect();
        let _ = decode::<Variant>(&bytes);
        let _ = decode::<DataValue>(&bytes);
        let _ = decode::<ExtensionObject>(&bytes);
        let _ = decode::<ServiceRequest>(&bytes);
        let _ = decode::<ServiceResponse>(&bytes);
        let _ = decode::<DiagnosticInfo>(&bytes);
        let _ = decode::<ExpandedNodeId>(&bytes);
    }
}

/// A Variant array of `outer` Variant arrays of `inner` DataValues of one byte each
/// (`0x00` = empty DataValue): 1 byte on the wire, ~80 bytes in memory per DataValue.
fn data_value_bomb(outer: usize, inner: usize) -> Vec<u8> {
    let mut v = vec![0x80 | 24];
    v.extend_from_slice(&i32::try_from(outer).unwrap().to_le_bytes());
    for _ in 0..outer {
        v.push(0x80 | 23);
        v.extend_from_slice(&i32::try_from(inner).unwrap().to_le_bytes());
        v.resize(v.len() + inner, 0);
    }
    v
}

#[test]
fn decoded_memory_is_bounded() {
    // 15 MB on the wire would be ~1.2 GB of DataValues without the decoded memory limit
    let bomb = data_value_bomb(150, 100_000);
    assert!(bomb.len() < DecodingOptions::DEFAULT_MAX_MESSAGE_SIZE);
    let err = decode::<Variant>(&bomb).unwrap_err();
    assert!(
        matches!(
            err,
            EncodingError::LimitExceeded {
                what: "decoded memory",
                ..
            }
        ),
        "{err:?}"
    );
    assert!(limits(&err));

    // the limit is configurable and also covers the bodies of extension objects
    let opts = DecodingOptions {
        max_decoded_memory: 64 * 1024,
        ..Default::default()
    };
    let small = data_value_bomb(2, 1_000);
    assert!(decode_from_slice::<Variant>(&small, &DecodingOptions::default()).is_ok());
    assert!(limits(&decode_from_slice::<Variant>(&small, &opts).unwrap_err()));
    let wrapped = encode_to_vec(&ExtensionObject::from_message(&WriteRequest {
        nodes_to_write: Some(vec![WriteValue {
            value: DataValue::new(decode::<Variant>(&small).unwrap()),
            ..Default::default()
        }]),
        ..Default::default()
    }))
    .unwrap();
    assert!(decode_from_slice::<ExtensionObject>(&wrapped, &DecodingOptions::default()).is_ok());
    assert!(limits(
        &decode_from_slice::<ExtensionObject>(&wrapped, &opts).unwrap_err()
    ));
}

#[test]
fn realistic_messages_fit_the_default_decoded_memory() {
    // 10 000 timestamped doubles: the largest Read the server accepts by default
    let response = ServiceResponse::from(ReadResponse {
        results: Some(
            (0..10_000)
                .map(|i| DataValue::new(f64::from(i)).with_source_timestamp(DateTime::now()))
                .collect(),
        ),
        ..Default::default()
    });
    let bytes = encode_to_vec(&response).unwrap();
    assert_eq!(decode::<ServiceResponse>(&bytes).unwrap(), response);
    // a 1-D array of 100 000 doubles
    let v = Variant::from(vec![0.5f64; 100_000]);
    assert_eq!(decode::<Variant>(&encode_to_vec(&v).unwrap()).unwrap(), v);
}
