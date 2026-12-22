//! Round trips and byte-level reference vectors for the built-in types.
//!
//! Vectors marked "node-opcua" are translated from
//! `packages/node-opcua-basic-types/test/test_encode_decode.ts` (node-opcua master).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::time::{Duration, UNIX_EPOCH};

use common::{check, decode, hex, round_trip};
use opcua_rs_types::*;

#[test]
fn integers_little_endian() {
    // node-opcua: "should encode and decode a Int16 (2 bytes)" etc.
    check(&27i8, &[27]);
    check(&-32i8, &[0xE0]);
    check(&130u8, &[130]);
    check(&255i16, &[0xFF, 0x00]);
    check(&0xFFFEu16, &[0xFE, 0xFF]);
    check(&1_000_000_000i32, &[0x00, 0xCA, 0x9A, 0x3B]);
    check(&-100_000_000i32, &(-100_000_000i32).to_le_bytes());
    check(&1_000_000_000i64, &[0x00, 0xCA, 0x9A, 0x3B, 0, 0, 0, 0]);
    check(&u64::MAX, &[0xFF; 8]);
}

#[test]
fn floats_ieee754() {
    // node-opcua: "should encode and decode a Floating Point (4 bytes)" / "Double Point"
    check(&-6.5f32, &[0x00, 0x00, 0xD0, 0xC0]);
    check(&-6.5f64, &[0, 0, 0, 0, 0, 0, 0x1A, 0xC0]);
    let nan: f64 = decode(&f64::NAN.to_le_bytes()).unwrap();
    assert!(nan.is_nan());
}

#[test]
fn booleans() {
    check(&true, &[1]);
    check(&false, &[0]);
    // any non-zero value is true
    assert!(decode::<bool>(&[0x7F]).unwrap());
}

#[test]
fn strings_null_vs_empty() {
    // node-opcua: "should encode and decode a null string" / "a normal string"
    check(&UaString::null(), &[0xFF, 0xFF, 0xFF, 0xFF]);
    check(&UaString::from(""), &[0, 0, 0, 0]);
    check(
        &UaString::from("Hello"),
        &[0x05, 0, 0, 0, b'H', b'e', b'l', b'l', b'o'],
    );
    assert!(decode::<UaString>(&[0xFF; 4]).unwrap().is_null());
    let empty = decode::<UaString>(&[0; 4]).unwrap();
    assert!(!empty.is_null() && empty.is_empty());
    assert_ne!(UaString::null(), UaString::from(""));
    // node-opcua: utf-8 with double-byte and chinese characters
    assert_eq!(round_trip(&UaString::from("°C")).len(), 3 + 4);
    assert_eq!(round_trip(&UaString::from("你好世界")).len(), 16);
}

#[test]
fn byte_strings_and_xml() {
    check(&ByteString::null(), &[0xFF; 4]);
    check(&ByteString::from(vec![]), &[0; 4]);
    check(&ByteString::from(vec![1, 2, 3]), &[3, 0, 0, 0, 1, 2, 3]);
    // node-opcua: "should encode and decode a ByteString" (256 bytes)
    let b = ByteString::from(vec![0x42; 256]);
    let bytes = round_trip(&b);
    assert_eq!(&bytes[..4], &256u32.to_le_bytes());
    check(&XmlElement::new("<a/>"), &[4, 0, 0, 0, b'<', b'a', b'/', b'>']);
}

#[test]
fn guid_mixed_endian_layout() {
    // node-opcua: "should encode and decode a GUID"
    let g: Guid = "72962B91-FA75-4AE6-8D28-B404DC7DAF63".parse().unwrap();
    check(&g, &hex("912b9672 75fa e64a 8d28 b404dc7daf63"));
    assert_eq!(g.to_string(), "72962B91-FA75-4AE6-8D28-B404DC7DAF63");
    assert_eq!(
        "{72962b91-fa75-4ae6-8d28-b404dc7daf63}".parse::<Guid>().unwrap(),
        g
    );
    check(&Guid::NULL, &[0; 16]);
    assert_eq!(Guid::from_bytes(g.to_bytes()), g);
    assert!("72962B91-FA75-4AE6-8D28-B404DC7DAF6".parse::<Guid>().is_err());
    assert!("72962B91-FA75-4AE6-8D28_B404DC7DAF63".parse::<Guid>().is_err());
    assert!("72962B91-FA75-4AE6-8D28-B404DC7DAF6G".parse::<Guid>().is_err());
}

#[test]
fn node_id_compact_forms() {
    // node-opcua: "should encode and decode a two byte NodeId"
    check(&NodeId::numeric(0, 25), &[0x00, 25]);
    // node-opcua: "should encode and decode a four byte NodeId"
    check(&NodeId::numeric(0, 258), &[0x01, 0x00, 0x02, 0x01]);
    // node-opcua: "Numeric NodeId" (545889, ns 2500) -> 7 bytes
    check(&NodeId::numeric(2500, 545_889), &hex("02 c409 61540800"));
    // node-opcua: "byte NodeId (bug reported by Mika)" (129, ns 129) -> 4 bytes
    check(&NodeId::numeric(129, 129), &[0x01, 129, 129, 0]);
    // node-opcua: "any small numeric NodeId" in namespace 2 -> four byte form
    for i in 0..=255u32 {
        assert_eq!(round_trip(&NodeId::numeric(2, i)).len(), 4);
    }
    check(&NodeId::numeric(0, 255), &[0x00, 0xFF]);
    check(&NodeId::numeric(255, 65535), &[0x01, 0xFF, 0xFF, 0xFF]);
    check(&NodeId::numeric(256, 1), &hex("02 0001 01000000"));
    check(&NodeId::numeric(0, 65536), &hex("02 0000 00000100"));
    // the compact forms are accepted when decoding even if not minimal
    assert_eq!(
        decode::<NodeId>(&hex("02 0000 19000000")).unwrap(),
        NodeId::numeric(0, 25)
    );
}

#[test]
fn node_id_other_identifiers() {
    // node-opcua: "String NodeId" -> 4 + 9 + 2 + 1 bytes
    check(
        &NodeId::string(2500, "SomeStuff"),
        &hex("03 c409 09000000 536f6d655374756666"),
    );
    // node-opcua: "Guid NodeId" -> 16 + 2 + 1 bytes
    let g: Guid = "72962B91-FA75-4AE6-8D28-B404DC7DAF63".parse().unwrap();
    check(
        &NodeId::guid(2500, g),
        &hex("04 c409 912b967275fae64a8d28b404dc7daf63"),
    );
    // node-opcua: "String NodeId that looks like a GUID (issue#377)" -> 43 bytes
    assert_eq!(
        round_trip(&NodeId::string(2500, "72962B91-FA75-4AE6-8D28-B404DC7DAF63")).len(),
        43
    );
    // node-opcua: "Opaque NodeId" (32 bytes 0..31, ns 0x1bcd)
    let opaque: Vec<u8> = (0..32).collect();
    let bytes = round_trip(&NodeId::opaque(0x1BCD, opaque));
    assert_eq!(bytes.len(), 1 + 2 + 4 + 32);
    assert_eq!(&bytes[..7], &[0x05, 0xCD, 0x1B, 32, 0, 0, 0]);
    assert_eq!(bytes[7], 0);
    assert_eq!(bytes[38], 31);
}

#[test]
fn node_id_text_syntax() {
    let cases = [
        ("i=85", NodeId::numeric(0, 85)),
        ("ns=2;i=23", NodeId::numeric(2, 23)),
        ("ns=65535;i=4294967295", NodeId::numeric(65535, u32::MAX)),
        ("ns=4;s=TemperatureSensor", NodeId::string(4, "TemperatureSensor")),
        ("ns=4;b=3q2+7w==", NodeId::opaque(4, vec![0xDE, 0xAD, 0xBE, 0xEF])),
        ("b=AQID", NodeId::opaque(0, vec![1, 2, 3])),
        (
            "g=1E14849E-3744-470D-8C7B-5F9110C2FA32",
            NodeId::guid(0, "1E14849E-3744-470D-8C7B-5F9110C2FA32".parse().unwrap()),
        ),
        ("ns=1;s=a;b;c", NodeId::string(1, "a;b;c")),
        ("s=ns=2;i=5", NodeId::string(0, "ns=2;i=5")),
        ("ns=3;s=", NodeId::string(3, "")),
    ];
    for (text, id) in cases {
        assert_eq!(text.parse::<NodeId>().unwrap(), id, "{text}");
        assert_eq!(id.to_string(), text, "{id:?}");
    }
    // node-opcua prints `ns=0;`, which is accepted too
    assert_eq!("ns=0;i=85".parse::<NodeId>().unwrap(), NodeId::numeric(0, 85));
    assert_eq!(
        "ns=1;s=line1\nline2".parse::<NodeId>().unwrap(),
        NodeId::string(1, "line1\nline2")
    );
    for bad in [
        "",
        "i=",
        "i=-1",
        "i=4294967296",
        "ns=65536;i=1",
        "ns=x;i=1",
        "x=1",
        "ns=1",
        "g=1234",
        "b=*",
    ] {
        assert!(bad.parse::<NodeId>().is_err(), "{bad:?} should not parse");
    }
}

#[test]
fn node_id_resolve_names() {
    // node-opcua test_nodeid.ts: resolveNodeId("RootFolder") ...
    assert_eq!(NodeId::resolve("RootFolder").unwrap(), NodeId::numeric(0, 84));
    assert_eq!(NodeId::resolve("ObjectsFolder").unwrap(), NodeId::numeric(0, 85));
    assert_eq!(
        NodeId::resolve("ServerType_GetMonitoredItems").unwrap(),
        NodeId::numeric(0, 11489)
    );
    assert_eq!(NodeId::resolve("FolderType").unwrap(), NodeId::numeric(0, 61));
    assert_eq!(
        NodeId::resolve("AnalogItemType").unwrap(),
        NodeId::numeric(0, 2368)
    );
    assert_eq!(
        NodeId::resolve("HierarchicalReferences").unwrap(),
        NodeId::numeric(0, 33)
    );
    assert_eq!(
        NodeId::resolve("Server_ServerStatus").unwrap(),
        NodeId::numeric(0, 2256)
    );
    assert_eq!(NodeId::resolve("ns=2;s=x").unwrap(), NodeId::string(2, "x"));
    assert_eq!(NodeId::resolve("2255").unwrap(), NodeId::numeric(0, 2255));
    assert_eq!(NodeId::resolve("NoSuchNode"), Err(ParseError::UnknownName));
}

#[test]
fn well_known_ids() {
    assert_eq!(ObjectId::ObjectsFolder.value(), 85);
    assert_eq!(NodeId::from(ObjectId::ObjectsFolder), NodeId::numeric(0, 85));
    assert_eq!(NodeId::numeric(0, 85), ObjectId::ObjectsFolder);
    assert_eq!(VariableId::Server_ServerStatus.value(), 2256);
    assert_eq!(VariableId::Server_ServerStatus_CurrentTime.value(), 2258);
    assert_eq!(ReferenceTypeId::HasComponent.value(), 47);
    assert_eq!(DataTypeId::Double.value(), 11);
    assert_eq!(ObjectTypeId::FolderType.value(), 61);
    assert_eq!(ObjectId::ReadRequest_Encoding_DefaultBinary.value(), 631);
    assert_eq!(ObjectId::ObjectsFolder.name(), Some("ObjectsFolder"));
    assert_eq!(ObjectId::from_name("Server"), Some(ObjectId::Server));
    assert_eq!(format!("{:?}", ObjectId::Server), "ObjectId::Server");
    assert_eq!(
        ObjectId::from_node_id(&NodeId::numeric(0, 85)),
        Some(ObjectId::ObjectsFolder)
    );
    assert_eq!(ObjectId::from_node_id(&NodeId::numeric(0, 2256)), None);
    assert_eq!(
        <ReadRequest as UaStructure>::binary_encoding_id(),
        ObjectId::ReadRequest_Encoding_DefaultBinary
    );
    assert_eq!(
        <ReadRequest as UaStructure>::data_type_id(),
        DataTypeId::ReadRequest
    );
    assert_eq!(type_name_by_encoding_id(631), Some("ReadRequest"));
}

#[test]
fn expanded_node_id() {
    // node-opcua: "Expanded NodeId - TwoBytes / FourBytes / with namespaceUri"
    assert_eq!(round_trip(&ExpandedNodeId::new(NodeId::numeric(0, 10))).len(), 2);
    assert_eq!(
        round_trip(&ExpandedNodeId::new(NodeId::numeric(0, 32000))).len(),
        4
    );
    let e = ExpandedNodeId {
        node_id: NodeId::numeric(4, 4123),
        namespace_uri: "some:namespace:uri".into(),
        server_index: 2,
    };
    let bytes = round_trip(&e);
    // node-opcua writes the 7-byte numeric form here (33 bytes); we pick the four-byte form,
    // which is equally valid and is accepted by both decoders
    assert_eq!(bytes.len(), 30);
    assert_eq!(
        decode::<ExpandedNodeId>(&hex(
            "c2 0400 1b100000 12000000 736f6d653a6e616d6573706163653a757269 02000000"
        ))
        .unwrap(),
        e
    );
    assert_eq!(bytes[0], 0x01 | 0x80 | 0x40);
    assert_eq!(e.to_string(), "svr=2;nsu=some:namespace:uri;i=4123");
    let parsed: ExpandedNodeId = "svr=2;nsu=some:namespace:uri;i=4123".parse().unwrap();
    assert_eq!(parsed.server_index, 2);
    assert_eq!(parsed.namespace_uri, "some:namespace:uri");
    assert_eq!(parsed.node_id, NodeId::numeric(0, 4123));
    let p: ExpandedNodeId = "nsu=http://x.org/a;b;s=Foo".parse().unwrap();
    assert_eq!(p.namespace_uri, "http://x.org/a;b");
    assert_eq!(p.node_id, NodeId::string(0, "Foo"));
    assert_eq!(
        "ns=2;s=x".parse::<ExpandedNodeId>().unwrap(),
        ExpandedNodeId::new(NodeId::string(2, "x"))
    );
    // a plain NodeId must not carry the ExpandedNodeId flags
    assert!(decode::<NodeId>(&[0x40, 1, 0, 0, 0, 0]).is_err());
}

#[test]
fn date_time() {
    // node-opcua: "DateTime - origin" and 2014-01-02T15:00Z
    check(&DateTime::MIN, &[0; 8]);
    let t = DateTime::from_ticks(130_331_484_000_000_000);
    check(&t, &hex("0098de4ecb07cf01"));
    assert_eq!(t.to_string(), "2014-01-02T15:00:00.000Z");
    assert_eq!(t.to_unix_millis(), 1_388_674_800_000);
    assert_eq!(DateTime::from_unix_millis(1_388_674_800_000), t);
    let st = UNIX_EPOCH + Duration::from_millis(1_388_674_800_000);
    assert_eq!(DateTime::from(st), t);
    assert_eq!(t.to_system_time(), Some(st));
    assert_eq!(
        DateTime::from_ticks(DateTime::UNIX_EPOCH_TICKS).to_string(),
        "1970-01-01T00:00:00.000Z"
    );
    assert_eq!(
        DateTime::from_ticks(1).to_string(),
        "1601-01-01T00:00:00.0000001Z"
    );
    // spec: values before 1601 / after 9999-12-31 are clamped
    assert_eq!(DateTime::from_ticks(-5), DateTime::MIN);
    assert_eq!(decode::<DateTime>(&(-5i64).to_le_bytes()).unwrap(), DateTime::MIN);
    assert_eq!(DateTime::from_ticks(DateTime::MAX_TICKS), DateTime::MAX);
    check(&DateTime::MAX, &i64::MAX.to_le_bytes());
    assert_eq!(DateTime::MAX.to_string(), "9999-12-31T23:59:59.000Z");
    assert!(DateTime::now() > t);
    assert!(DateTime::null().is_null());
}

#[test]
fn status_codes() {
    check(&StatusCode::GOOD, &[0; 4]);
    check(&StatusCode::BAD_NODE_ID_UNKNOWN, &[0x00, 0x00, 0x34, 0x80]);
    assert_eq!(StatusCode::BAD_NODE_ID_UNKNOWN.bits(), 0x8034_0000);
    assert!(StatusCode::BAD_NODE_ID_UNKNOWN.is_bad());
    assert!(StatusCode::UNCERTAIN_INITIAL_VALUE.is_uncertain());
    assert!(StatusCode::GOOD.is_good());
    assert_eq!(StatusCode::BAD_NODE_ID_UNKNOWN.name(), Some("BadNodeIdUnknown"));
    assert_eq!(
        StatusCode::BAD_NODE_ID_UNKNOWN.to_string(),
        "BadNodeIdUnknown (0x80340000)"
    );
    assert_eq!(StatusCode::from_name("BadTimeout"), Some(StatusCode::BAD_TIMEOUT));
    let with_bits = StatusCode::GOOD.with_info_bits(0x0400);
    assert_eq!(with_bits.code(), StatusCode::GOOD);
    assert_eq!(with_bits.info_bits(), 0x0400);
    assert_eq!(with_bits.name(), Some("Good"));
    assert!(StatusCode::BAD_TIMEOUT.description().is_some());
    assert_eq!(StatusCode::from_u32(0x8FFF_0000).to_string(), "0x8FFF0000");
    assert_eq!(StatusCode::BAD_TIMEOUT.ok(), Err(StatusCode::BAD_TIMEOUT));
}

#[test]
fn qualified_name_and_localized_text() {
    check(&QualifiedName::new(1, "Pump"), &hex("0100 04000000 50756d70"));
    assert_eq!(QualifiedName::from("1:Pump"), QualifiedName::new(1, "Pump"));
    assert_eq!(QualifiedName::from("Pump"), QualifiedName::new(0, "Pump"));
    assert_eq!(QualifiedName::from("a:b"), QualifiedName::new(0, "a:b"));
    assert_eq!(QualifiedName::new(2, "X").to_string(), "2:X");

    check(&LocalizedText::null(), &[0x00]);
    check(&LocalizedText::text("pump"), &hex("02 04000000 70756d70"));
    check(
        &LocalizedText::new("en", "pump"),
        &hex("03 02000000 656e 04000000 70756d70"),
    );
    // empty but non-null strings are encoded
    check(&LocalizedText::new("", ""), &hex("03 00000000 00000000"));
    assert!(decode::<LocalizedText>(&[0x04]).is_err());
}

#[test]
fn diagnostic_info() {
    check(&DiagnosticInfo::null(), &[0x00]);
    let d = DiagnosticInfo {
        symbolic_id: Some(1),
        namespace_uri: Some(2),
        locale: Some(3),
        localized_text: Some(4),
        additional_info: Some("info".into()),
        inner_status_code: Some(StatusCode::BAD_TIMEOUT),
        inner_diagnostic_info: Some(Box::new(DiagnosticInfo {
            symbolic_id: Some(9),
            ..Default::default()
        })),
    };
    // encoding order: symbolic id, namespace, locale (0x08), localized text (0x04), ...
    check(
        &d,
        &hex("7f 01000000 02000000 03000000 04000000 04000000 696e666f 00000a80 01 09000000"),
    );
}

#[test]
fn arrays() {
    // node-opcua: "should encode and decode a null array of integer"
    check(&None::<Vec<f32>>, &[0xFF; 4]);
    check(&Some(Vec::<f32>::new()), &[0; 4]);
    check(&Some(vec![1i32, 2]), &hex("02000000 01000000 02000000"));
    // a null array decodes as an empty Vec when the target is a Vec
    assert_eq!(decode::<Vec<i32>>(&[0xFF; 4]).unwrap(), Vec::<i32>::new());
}

#[test]
fn decode_prefix_and_trailing_bytes() {
    let opts = DecodingOptions::default();
    let (v, used) = decode_prefix::<u16>(&[1, 0, 9], &opts).unwrap();
    assert_eq!((v, used), (1, 2));
    assert_eq!(
        decode_from_slice::<u16>(&[1, 0, 9], &opts),
        Err(EncodingError::TrailingBytes(1))
    );
}

#[test]
fn fixed_buffers_report_full() {
    let mut storage = [0u8; 3];
    let mut buf: &mut [u8] = &mut storage;
    assert_eq!(12345u32.encode(&mut buf), Err(EncodingError::BufferFull));
}
