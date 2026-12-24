//! JSON encoding: built-in edge cases, limits on hostile input, the global memory budget
//! (A-02), the encoding depth limit (A-03) and binary <-> JSON property tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use opcua_rs_types::json::*;
use opcua_rs_types::*;
use proptest::prelude::*;

fn ctx() -> JsonContext {
    JsonContext::with_namespaces(["http://opcfoundation.org/UA/", "urn:a", "urn:b;c"])
}

fn enc<T: JsonEncode + ?Sized>(v: &T, e: JsonEncoding) -> String {
    to_json_string(v, e, &ctx()).unwrap()
}

fn dec<T: JsonDecode>(s: &str) -> EncodingResult<T> {
    from_json_str(s, &DecodingOptions::default(), &ctx())
}

const DECODABLE: [JsonEncoding; 3] = [
    JsonEncoding::Compact,
    JsonEncoding::Verbose,
    JsonEncoding::Reversible,
];

#[test]
fn numbers_and_dates() {
    assert_eq!(
        enc(&Variant::Int64(i64::MIN), JsonEncoding::Compact),
        r#"{"UaType":8,"Value":"-9223372036854775808"}"#
    );
    assert_eq!(enc(&u64::MAX, JsonEncoding::Compact), r#""18446744073709551615""#);
    assert_eq!(dec::<u64>("18446744073709551615").unwrap(), u64::MAX);
    assert_eq!(dec::<i64>(r#""-5""#).unwrap(), -5);
    assert!(dec::<u8>("256").is_err());
    assert!(dec::<i32>("1.5").is_err());
    assert_eq!(enc(&f64::NEG_INFINITY, JsonEncoding::Compact), r#""-Infinity""#);
    assert!(dec::<f64>(r#""NaN""#).unwrap().is_nan());
    assert_eq!(dec::<f32>(r#""Infinity""#).unwrap(), f32::INFINITY);
    assert_eq!(enc(&1e300f64, JsonEncoding::Compact), "1e300");
    assert_eq!(enc(&1.5e-7f64, JsonEncoding::Compact), "1.5e-7");
    assert_eq!(dec::<f64>("1e300").unwrap(), 1e300);
    assert_eq!(enc(&0.1f32, JsonEncoding::Compact), "0.1");
    assert_eq!(dec::<f32>("0.1").unwrap(), 0.1f32);

    // min / max dates (Part 6 §5.4.2.6)
    assert_eq!(
        enc(&DateTime::MIN, JsonEncoding::Compact),
        r#""0001-01-01T00:00:00Z""#
    );
    assert_eq!(
        enc(&DateTime::MAX, JsonEncoding::Compact),
        r#""9999-12-31T23:59:59Z""#
    );
    assert_eq!(
        dec::<DateTime>(r#""0001-01-01T00:00:00Z""#).unwrap(),
        DateTime::MIN
    );
    assert_eq!(
        dec::<DateTime>(r#""1500-06-01T00:00:00Z""#).unwrap(),
        DateTime::MIN
    );
    assert_eq!(
        dec::<DateTime>(r#""9999-12-31T23:59:59Z""#).unwrap(),
        DateTime::MAX
    );
    let t = DateTime::from_unix_millis(1_700_000_000_123);
    assert_eq!(enc(&t, JsonEncoding::Compact), r#""2023-11-14T22:13:20.123Z""#);
    assert_eq!(dec::<DateTime>(r#""2023-11-14T23:13:20.123+01:00""#).unwrap(), t);
    let fine = DateTime::from_ticks(t.ticks() + 4567);
    assert_eq!(dec::<DateTime>(&enc(&fine, JsonEncoding::Compact)).unwrap(), fine);
    for bad in [
        r#""2023-02-30T00:00:00Z""#,
        r#""2023-11-14 22:13:20Z""#,
        r#""2023-11-14T22:13:20""#,
        "3",
    ] {
        assert!(dec::<DateTime>(bad).is_err(), "{bad}");
    }
}

#[test]
fn qualified_names_that_look_prefixed_survive_a_json_cycle() {
    for (name, json) in [
        ("5:Pump", r#""0:5:Pump""#),
        ("99952:41.1", r#""0:99952:41.1""#),
        ("nsu=urn:a;Pump", r#""0:nsu=urn:a;Pump""#),
        ("nsu=urn:unknown;Pump", r#""nsu=urn:unknown;Pump""#),
        ("a:b", r#""a:b""#),
        (":b", r#"":b""#),
        ("Pump", r#""Pump""#),
    ] {
        let q = QualifiedName::new(0, name);
        for e in [JsonEncoding::Compact, JsonEncoding::Verbose] {
            assert_eq!(enc(&q, e), json);
        }
        assert_eq!(dec::<QualifiedName>(json).unwrap(), q);
    }
}

#[test]
fn node_ids_and_names() {
    let id = NodeId::string(2, "x;y");
    assert_eq!(enc(&id, JsonEncoding::Compact), r#""nsu=urn:b%3Bc;s=x;y""#);
    assert_eq!(dec::<NodeId>(r#""nsu=urn:b%3Bc;s=x;y""#).unwrap(), id);
    // unknown namespace URI: namespace 0, string identifier holding the JSON string
    assert_eq!(
        dec::<NodeId>(r#""nsu=urn:zz;i=1""#).unwrap(),
        NodeId::string(0, "nsu=urn:zz;i=1")
    );
    assert_eq!(
        enc(&NodeId::numeric(7, 1), JsonEncoding::Compact),
        r#""ns=7;i=1""#
    );
    assert_eq!(
        enc(&NodeId::numeric(2, 1), JsonEncoding::NonReversible),
        r#"{"Id":1,"Namespace":"urn:b;c"}"#
    );
    assert_eq!(
        dec::<NodeId>(r#"{"Id":1,"Namespace":"urn:a"}"#).unwrap(),
        NodeId::numeric(1, 1)
    );
    assert!(dec::<NodeId>(r#"{"Id":1,"Namespace":"urn:zz"}"#).is_err());

    let mut c = ctx();
    c.server_uris = vec!["urn:local".into(), "urn:remote".into()];
    let x = ExpandedNodeId {
        node_id: NodeId::numeric(1, 5),
        namespace_uri: UaString::null(),
        server_index: 1,
    };
    let s = to_json_string(&x, JsonEncoding::Compact, &c).unwrap();
    assert_eq!(s, r#""svu=urn:remote;ns=1;i=5""#);
    assert_eq!(
        from_json_str::<ExpandedNodeId>(&s, &DecodingOptions::default(), &c).unwrap(),
        x
    );
    let y = ExpandedNodeId {
        node_id: NodeId::numeric(0, 5),
        namespace_uri: "urn:unknown".into(),
        server_index: 0,
    };
    let s = enc(&y, JsonEncoding::Compact);
    assert_eq!(s, r#""nsu=urn:unknown;i=5""#);
    assert_eq!(dec::<ExpandedNodeId>(&s).unwrap(), y);
    let r = enc(&y, JsonEncoding::Reversible);
    assert_eq!(dec::<ExpandedNodeId>(&r).unwrap(), y);

    let q = QualifiedName::new(1, "Pump");
    assert_eq!(enc(&q, JsonEncoding::Compact), r#""nsu=urn:a;Pump""#);
    assert_eq!(dec::<QualifiedName>(r#""nsu=urn:a;Pump""#).unwrap(), q);
    assert_eq!(dec::<QualifiedName>(r#""1:Pump""#).unwrap(), q);
    assert_eq!(
        enc(&QualifiedName::new(9, "P"), JsonEncoding::Compact),
        r#""9:P""#
    );

    assert_eq!(
        enc(&StatusCode::BAD_NODE_ID_UNKNOWN, JsonEncoding::Verbose),
        r#"{"Code":2150891520,"Symbol":"BadNodeIdUnknown"}"#
    );
    assert_eq!(
        dec::<StatusCode>(r#"{"Symbol":"BadNodeIdUnknown"}"#).unwrap(),
        StatusCode::BAD_NODE_ID_UNKNOWN
    );
    assert_eq!(dec::<StatusCode>("{}").unwrap(), StatusCode::GOOD);
    assert_eq!(
        dec::<LocalizedText>(r#""hi""#).unwrap(),
        LocalizedText::text("hi")
    );
}

#[test]
fn variants_data_values_and_extension_objects() {
    // Compact Value omitted for defaults, decoded back as the default of UaType
    assert_eq!(dec::<Variant>(r#"{"UaType":6}"#).unwrap(), Variant::Int32(0));
    assert_eq!(
        dec::<Variant>(r#"{"UaType":1}"#).unwrap(),
        Variant::Boolean(false)
    );
    assert!(
        dec::<Variant>("42").is_err(),
        "the non-reversible form is not decodable"
    );
    assert!(dec::<Variant>(r#"{"UaType":6,"Value":[1,2,3],"Dimensions":[2,2]}"#).is_err());
    assert!(dec::<Variant>(r#"{"UaType":24,"Value":1}"#).is_err());
    assert!(dec::<Variant>(r#"{"UaType":77}"#).is_err());
    let m = Variant::matrix(ArrayValues::Byte(vec![1, 2, 3, 4, 5, 6]), vec![3, 2]).unwrap();
    assert_eq!(enc(&m, JsonEncoding::NonReversible), "[[1,2],[3,4],[5,6]]");

    // legacy node-opcua spellings
    let dv: DataValue =
        dec(r#"{"UaType":6,"Value":3,"StatusCode":{"Code":2150891520},"SourcePicoSeconds":5}"#).unwrap();
    assert_eq!(dv.status, Some(StatusCode::BAD_NODE_ID_UNKNOWN));
    assert_eq!(dv.source_picoseconds, Some(5));
    let dv: DataValue = dec(r#"{"Value":{"Type":11,"Body":1.5}}"#).unwrap();
    assert_eq!(dv.value, Some(Variant::Double(1.5)));

    // a structure travels as JSON, a custom (unknown) body as base64 binary
    let eo = ExtensionObject::from_value(Range { low: 1.0, high: 2.0 });
    for e in DECODABLE {
        assert_eq!(dec::<ExtensionObject>(&enc(&eo, e)).unwrap(), eo, "{e:?}");
    }
    let raw = ExtensionObject::from_binary(NodeId::numeric(3, 9), vec![1u8, 2, 3]);
    assert_eq!(
        enc(&raw, JsonEncoding::Compact),
        r#"{"UaTypeId":"ns=3;i=9","UaEncoding":1,"UaBody":"AQID"}"#
    );
    assert_eq!(
        enc(&raw, JsonEncoding::Reversible),
        r#"{"TypeId":{"Id":9,"Namespace":3},"Encoding":1,"Body":"AQID"}"#
    );
    for e in DECODABLE {
        assert_eq!(dec::<ExtensionObject>(&enc(&raw, e)).unwrap(), raw, "{e:?}");
    }
    // a binary body of a known type is decoded
    let bin = ExtensionObject::from_binary(
        <Range as UaStructure>::binary_encoding_id(),
        encode_to_vec(&Range { low: 1.0, high: 2.0 }).unwrap(),
    );
    let s = enc(&bin, JsonEncoding::Compact);
    assert_eq!(dec::<ExtensionObject>(&s).unwrap(), eo);
    // the TypeId may be the DataType, DefaultBinary or DefaultJson id; node-opcua UaBody nesting
    for s in [
        r#"{"UaTypeId":"i=884","Low":1,"High":2}"#,
        r#"{"UaTypeId":"i=886","Low":1,"High":2}"#,
        r#"{"TypeId":{"Id":15375},"Body":{"Low":1,"High":2}}"#,
        r#"{"UaTypeId":"i=884","UaBody":{"Low":1,"High":2}}"#,
    ] {
        assert_eq!(dec::<ExtensionObject>(s).unwrap(), eo, "{s}");
    }
    assert!(dec::<ExtensionObject>(r#"{"UaTypeId":"ns=2;i=1","X":1}"#).is_err());
    // fuzz regression: an extension object of an unknown type without body survives a cycle
    let v: Variant = dec(r#"{"Type":22,"Body":{"TypeId":{"Id":1537}}}"#).unwrap();
    for e in DECODABLE {
        assert_eq!(dec::<Variant>(&enc(&v, e)).unwrap(), v, "{e:?}");
    }

    let req = ServiceRequest::from(ReadRequest {
        nodes_to_read: Some(vec![ReadValueId::value_of(NodeId::numeric(0, 2258))]),
        ..Default::default()
    });
    let json = enc(
        &ExtensionObject::from_value(ReadRequest {
            nodes_to_read: Some(vec![ReadValueId::value_of(NodeId::numeric(0, 2258))]),
            ..Default::default()
        }),
        JsonEncoding::Compact,
    );
    let back: ExtensionObject = dec(&json).unwrap();
    assert_eq!(
        back.inner_as::<ReadRequest>().map(|r| r.nodes_to_read.clone()),
        Some(Some(vec![ReadValueId::value_of(NodeId::numeric(0, 2258))]))
    );
    let _ = req;
}

#[test]
fn diagnostic_info() {
    let d = DiagnosticInfo {
        symbolic_id: Some(1),
        additional_info: Some("x".into()),
        inner_status_code: Some(StatusCode::BAD_INTERNAL_ERROR),
        inner_diagnostic_info: Some(Box::new(DiagnosticInfo {
            locale: Some(2),
            ..Default::default()
        })),
        ..Default::default()
    };
    assert_eq!(
        enc(&d, JsonEncoding::Compact),
        r#"{"SymbolicId":1,"AdditionalInfo":"x","InnerStatusCode":{"Code":2147614720},"InnerDiagnosticInfo":{"Locale":2}}"#
    );
    for e in DECODABLE {
        assert_eq!(dec::<DiagnosticInfo>(&enc(&d, e)).unwrap(), d, "{e:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// Hostile input
// ---------------------------------------------------------------------------------------------

fn limits(e: &EncodingError) -> bool {
    e.status_code() == StatusCode::BAD_ENCODING_LIMITS_EXCEEDED
}

#[test]
fn malformed_json_is_rejected() {
    for bad in [
        "",
        "{",
        "[1,",
        r#"{"UaType":1,}"#,
        "[1 2]",
        "nul",
        "01",
        "1.",
        "-",
        "1e",
        r#""\x""#,
        "\"a\u{1}\"",
        r#""\ud800""#,
        r#""\udc00x""#,
        "{\"a\" 1}",
        "[1]]",
        "{1:2}",
        "\"abc",
    ] {
        assert!(dec::<Variant>(bad).is_err(), "{bad:?}");
    }
    assert!(matches!(
        dec::<Variant>("null x"),
        Err(EncodingError::TrailingBytes(_))
    ));
    assert!(from_json_slice::<Variant>(&[b'"', 0xFF, b'"'], &DecodingOptions::default(), &ctx()).is_err());
    assert_eq!(dec::<UaString>(r#""😀é\n""#).unwrap(), UaString::from("😀é\n"));
}

#[test]
fn limits_are_enforced() {
    let small = DecodingOptions {
        max_string_length: 16,
        max_byte_string_length: 16,
        max_array_length: 8,
        max_message_size: 4096,
        max_recursion_depth: 4,
        max_decoded_memory: 64 * 1024,
        ..Default::default()
    };
    let d = |s: &str| from_json_str::<Variant>(s, &small, &ctx());
    // message size
    let big = format!("\"{}\"", "a".repeat(5000));
    assert!(limits(&d(&big).unwrap_err()));
    // string length (counted after unescaping, checked before copying)
    assert!(limits(
        &d(&format!(r#"{{"UaType":12,"Value":"{}"}}"#, "a".repeat(30))).unwrap_err()
    ));
    assert!(limits(
        &d(&format!(r#"{{"UaType":12,"Value":"{}"}}"#, "\\u0041".repeat(30))).unwrap_err()
    ));
    assert!(d(&format!(r#"{{"UaType":12,"Value":"{}"}}"#, "\\u0041".repeat(16))).is_ok());
    // byte strings
    assert!(limits(
        &d(&format!(r#"{{"UaType":15,"Value":"{}"}}"#, "AAAA".repeat(6))).unwrap_err()
    ));
    // arrays
    assert!(limits(
        &d(r#"{"UaType":6,"Value":[1,2,3,4,5,6,7,8,9]}"#).unwrap_err()
    ));
    assert!(limits(&d("[1,2,3,4,5,6,7,8,9]").unwrap_err()));
    // JSON nesting (4 * 4 + 32 = 48)
    let deep = format!("{}{}", "[".repeat(60), "]".repeat(60));
    assert!(limits(&d(&deep).unwrap_err()));
    // OPC UA nesting: Variant arrays of Variants
    let mut nested = String::from(r#"{"UaType":6,"Value":1}"#);
    for _ in 0..6 {
        nested = format!(r#"{{"UaType":24,"Value":[{nested}]}}"#);
    }
    assert!(limits(&d(&nested).unwrap_err()));
    // decoded memory: many small values within the other limits
    let tight = DecodingOptions {
        max_decoded_memory: 2048,
        ..DecodingOptions::default()
    };
    let many = format!("[{}]", vec!["{}"; 200].join(","));
    let err = from_json_str::<Variant>(&many, &tight, &ctx()).unwrap_err();
    assert!(limits(&err), "{err:?}");
}

#[test]
fn defaults_reject_deep_and_wide_input_without_crashing() {
    let opts = DecodingOptions::default();
    let deep = "[".repeat(100_000);
    assert!(limits(
        &from_json_str::<Variant>(&deep, &opts, &ctx()).unwrap_err()
    ));
    let deep_obj = "{\"a\":".repeat(100_000);
    assert!(limits(
        &from_json_str::<Variant>(&deep_obj, &opts, &ctx()).unwrap_err()
    ));
    let wide = format!("[{}]", vec!["0"; 200_000].join(","));
    assert!(limits(
        &from_json_str::<Variant>(&wide, &opts, &ctx()).unwrap_err()
    ));
}

// ---------------------------------------------------------------------------------------------
// Global memory budget (A-02)
// ---------------------------------------------------------------------------------------------

fn big_array_request(n: usize) -> Vec<u8> {
    encode_to_vec(&Variant::from(vec![0u32; n])).unwrap()
}

#[test]
fn memory_budget_accounting() {
    let budget = MemoryBudget::new(1024 * 1024);
    let opts = DecodingOptions::default().with_memory_budget(budget.clone());
    let bytes = big_array_request(10_000); // ~40 KiB decoded

    // without holding: released when the decoder is dropped
    let v: Variant = decode_from_slice(&bytes, &opts).unwrap();
    assert!(v.is_array());
    assert_eq!(budget.used(), 0);

    // held with the value: input length + decoded estimate, rounded to chunks
    let held = decode_reserved::<Variant>(&bytes, &opts).unwrap();
    assert!(held.reservation.bytes() >= bytes.len() + 40_000, "{held:?}");
    assert!(held.reservation.bytes() <= bytes.len() + 40_000 + 2 * MemoryBudget::RESERVATION_CHUNK);
    assert_eq!(budget.used(), held.reservation.bytes());
    assert!(held.is_array());

    // concurrent messages share the cap
    let mut kept = vec![held];
    let err = loop {
        match decode_reserved::<Variant>(&bytes, &opts) {
            Ok(r) => kept.push(r),
            Err(e) => break e,
        }
        assert!(kept.len() < 100);
    };
    assert_eq!(
        err,
        EncodingError::LimitExceeded {
            what: "global decoded memory",
            length: match err {
                EncodingError::LimitExceeded { length, .. } => length,
                _ => 0,
            },
            limit: 1024 * 1024
        }
    );
    assert!(limits(&err));
    assert!(budget.used() <= budget.limit());
    let used = budget.used();
    // a failed decode released what it had reserved
    assert_eq!(used, kept.iter().map(|r| r.reservation.bytes()).sum::<usize>());
    drop(kept);
    assert_eq!(budget.used(), 0);

    // JSON shares the same budget
    let json = to_json_string(&Variant::from(vec![1u32; 1000]), JsonEncoding::Compact, &ctx()).unwrap();
    let r = from_json_reserved::<Variant>(&json, &opts, &ctx()).unwrap();
    assert!(r.reservation.bytes() > json.len());
    assert_eq!(budget.used(), r.reservation.bytes());
    drop(r);
    assert_eq!(budget.used(), 0);

    // manual reservations
    let mut a = budget.try_reserve(10).unwrap();
    a.grow(20).unwrap();
    let b = budget.try_reserve(5).unwrap();
    a.merge(b);
    assert_eq!((a.bytes(), budget.used()), (35, 35));
    assert!(budget.try_reserve(usize::MAX).is_err());
    drop(a);
    assert_eq!(budget.used(), 0);
    assert_eq!(MemoryReservation::none().bytes(), 0);
    // options stay comparable: same budget object
    assert_eq!(opts.clone(), opts);
    assert_ne!(
        DecodingOptions::default().with_memory_budget(MemoryBudget::new(1)),
        opts
    );
}

#[test]
fn memory_budget_is_thread_safe() {
    let budget = MemoryBudget::new(64 * 1024 * 1024);
    let opts = DecodingOptions::default().with_memory_budget(budget.clone());
    let bytes = big_array_request(5000);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for _ in 0..200 {
                    let r = decode_reserved::<Variant>(&bytes, &opts).unwrap();
                    assert!(budget.used() >= r.reservation.bytes());
                }
            });
        }
    });
    assert_eq!(budget.used(), 0);
}

// ---------------------------------------------------------------------------------------------
// Encoding depth (A-03)
// ---------------------------------------------------------------------------------------------

#[test]
fn deep_values_fail_to_encode_instead_of_overflowing() {
    // runs on a thread with a small stack: 256 levels must fit, deeper values are refused
    std::thread::Builder::new()
        .stack_size(4 * 1024 * 1024)
        .spawn(|| {
            let wrap = |v: Variant| Variant::from(vec![v]);
            let mut v = Variant::Int32(1);
            for _ in 0..MAX_ENCODING_DEPTH + 5 {
                v = wrap(v);
            }
            assert_eq!(
                encode_to_vec(&v).unwrap_err(),
                EncodingError::DepthExceeded(MAX_ENCODING_DEPTH)
            );
            assert!(matches!(
                to_json_string(&v, JsonEncoding::Compact, &JsonContext::default()),
                Err(EncodingError::DepthExceeded(_))
            ));
            assert_eq!(EncodeDepthGuard::current(), 0);
            let mut ok = Variant::Int32(1);
            for _ in 0..MAX_ENCODING_DEPTH - 1 {
                ok = wrap(ok);
            }
            assert!(encode_to_vec(&ok).is_ok());

            let mut dv = DataValue::new(1i32);
            for _ in 0..MAX_ENCODING_DEPTH + 5 {
                dv = DataValue::new(Variant::from(dv));
            }
            assert_eq!(
                encode_to_vec(&dv).unwrap_err(),
                EncodingError::DepthExceeded(MAX_ENCODING_DEPTH)
            );

            let mut di = DiagnosticInfo::default();
            for _ in 0..MAX_ENCODING_DEPTH + 5 {
                di = DiagnosticInfo {
                    inner_diagnostic_info: Some(Box::new(di)),
                    ..Default::default()
                };
            }
            assert_eq!(
                encode_to_vec(&di).unwrap_err(),
                EncodingError::DepthExceeded(MAX_ENCODING_DEPTH)
            );
            assert_eq!(EncodeDepthGuard::current(), 0);
        })
        .unwrap()
        .join()
        .unwrap();
}

// ---------------------------------------------------------------------------------------------
// Property tests: binary <-> JSON
// ---------------------------------------------------------------------------------------------

fn ua_string() -> impl Strategy<Value = UaString> {
    prop_oneof![Just(UaString::null()), ".{0,12}".prop_map(UaString::from)]
}

fn node_id() -> impl Strategy<Value = NodeId> {
    let id = prop_oneof![
        any::<u32>().prop_map(Identifier::Numeric),
        "[a-z;=]{1,8}".prop_map(|s: String| Identifier::String(s.into())),
        any::<[u8; 16]>().prop_map(|b| Identifier::Guid(Guid::from_bytes(b))),
        proptest::collection::vec(any::<u8>(), 1..8).prop_map(|b| Identifier::ByteString(b.into())),
    ];
    (prop_oneof![Just(0u16), 1u16..4, 5u16..9], id).prop_map(|(namespace, identifier)| NodeId {
        namespace,
        identifier,
    })
}

fn scalar() -> impl Strategy<Value = Variant> {
    prop_oneof![
        any::<bool>().prop_map(Variant::from),
        any::<i8>().prop_map(Variant::from),
        any::<u8>().prop_map(Variant::from),
        any::<i16>().prop_map(Variant::from),
        any::<u16>().prop_map(Variant::from),
        any::<i32>().prop_map(Variant::from),
        any::<u32>().prop_map(Variant::from),
        any::<i64>().prop_map(Variant::from),
        any::<u64>().prop_map(Variant::from),
        any::<f32>()
            .prop_filter("NaN", |f| !f.is_nan())
            .prop_map(Variant::from),
        any::<f64>()
            .prop_filter("NaN", |f| !f.is_nan())
            .prop_map(Variant::from),
        ua_string().prop_map(Variant::String),
        any::<i64>().prop_map(|t| Variant::from(DateTime::from_ticks(t))),
        any::<[u8; 16]>().prop_map(|b| Variant::from(Guid::from_bytes(b))),
        prop_oneof![
            Just(ByteString::null()),
            proptest::collection::vec(any::<u8>(), 0..10).prop_map(ByteString::from)
        ]
        .prop_map(Variant::ByteString),
        node_id().prop_map(Variant::from),
        (node_id(), any::<u32>()).prop_map(|(node_id, server_index)| Variant::from(ExpandedNodeId {
            node_id,
            namespace_uri: UaString::null(),
            server_index,
        })),
        any::<u32>().prop_map(|v| Variant::from(StatusCode::from_u32(v))),
        (0u16..4, "[a-zA-Z]{1,8}").prop_map(|(n, s)| Variant::from(QualifiedName::new(n, s))),
        (ua_string(), ua_string()).prop_map(|(l, t)| Variant::from(LocalizedText::new(l, t))),
        (any::<f64>(), any::<f64>())
            .prop_filter("NaN", |(a, b)| !a.is_nan() && !b.is_nan())
            .prop_map(|(low, high)| Variant::from_structure(Range { low, high })),
    ]
}

fn variant() -> impl Strategy<Value = Variant> {
    scalar().prop_recursive(3, 24, 5, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..5).prop_map(Variant::from),
            proptest::collection::vec(any::<i32>(), 0..6).prop_map(Variant::from),
            proptest::collection::vec(ua_string(), 0..4).prop_map(|v| Variant::array(ArrayValues::String(v))),
            (1u32..4, 1u32..4).prop_flat_map(|(a, b)| {
                proptest::collection::vec(any::<u16>(), (a * b) as usize)
                    .prop_map(move |v| Variant::matrix(ArrayValues::UInt16(v), vec![a, b]).unwrap())
            }),
            (inner.clone(), proptest::option::of(1u32..u32::MAX)).prop_map(|(v, s)| Variant::from(
                DataValue {
                    value: Some(v),
                    status: s.map(StatusCode::from_u32),
                    source_timestamp: Some(DateTime::from_unix_millis(1)),
                    ..Default::default()
                }
            )),
        ]
    })
}

/// Our JSON keeps every value the binary encoding keeps, except the documented
/// normalizations (none for the generated values above).
fn binary_json_binary(v: &Variant) -> Result<(), TestCaseError> {
    let opts = DecodingOptions::default();
    let bytes = encode_to_vec(v).unwrap();
    let from_bin: Variant = decode_from_slice(&bytes, &opts).unwrap();
    for e in DECODABLE {
        let json = to_json_string(&from_bin, e, &ctx()).unwrap();
        let back: Variant = from_json_str(&json, &opts, &ctx())
            .map_err(|err| TestCaseError::fail(format!("{e:?} {err} {json}")))?;
        prop_assert_eq!(&back, v, "{:?}: {}", e, json);
        prop_assert_eq!(encode_to_vec(&back).unwrap(), bytes.clone());
    }
    // the non-reversible form is valid JSON
    let json = to_json_string(v, JsonEncoding::NonReversible, &ctx()).unwrap();
    let empty = JsonContext::default();
    let mut d = JsonDecoder::new(&opts, &empty);
    prop_assert!(d.parse(&json).is_ok(), "{}", json);
    Ok(())
}

proptest! {
    #[test]
    fn variant_binary_json_round_trip(v in variant()) {
        binary_json_binary(&v)?;
    }

    #[test]
    fn arbitrary_json_never_panics(s in "[\\[\\]{}\",:0-9a-zA-Z\\\\ .eE+-]{0,64}") {
        let opts = DecodingOptions::default();
        let _ = from_json_str::<Variant>(&s, &opts, &ctx());
        let _ = from_json_str::<DataValue>(&s, &opts, &ctx());
        let _ = from_json_str::<ReadRequest>(&s, &opts, &ctx());
    }

    #[test]
    fn mutated_json_never_panics(v in variant(), pos in any::<usize>(), byte in any::<u8>()) {
        let json = to_json_string(&v, JsonEncoding::Compact, &ctx()).unwrap();
        let mut b = json.into_bytes();
        if !b.is_empty() {
            let i = pos % b.len();
            b[i] = byte;
        }
        let _ = from_json_slice::<Variant>(&b, &DecodingOptions::default(), &ctx());
    }
}

/// Dimensions are only checked by their product: a matrix without elements may announce billions of
/// rows, in a few bytes.
#[test]
fn empty_matrix_is_not_expanded() {
    let v: Variant = dec(r#"{"UaType":1,"Value":[],"Dimensions":[20000000,0]}"#).unwrap();
    assert_eq!(enc(&v, JsonEncoding::NonReversible), "[]");
}
