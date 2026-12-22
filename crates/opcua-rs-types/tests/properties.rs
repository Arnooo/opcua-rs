//! Property tests: encode / decode round trips and text syntax round trips.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use opcua_rs_types::*;
use proptest::prelude::*;

fn ua_string() -> impl Strategy<Value = UaString> {
    prop_oneof![Just(UaString::null()), ".{0,20}".prop_map(UaString::from)]
}

fn byte_string() -> impl Strategy<Value = ByteString> {
    prop_oneof![
        Just(ByteString::null()),
        proptest::collection::vec(any::<u8>(), 0..20).prop_map(ByteString::from)
    ]
}

fn guid() -> impl Strategy<Value = Guid> {
    any::<[u8; 16]>().prop_map(Guid::from_bytes)
}

fn date_time() -> impl Strategy<Value = DateTime> {
    any::<i64>().prop_map(DateTime::from_ticks)
}

fn node_id() -> impl Strategy<Value = NodeId> {
    let ns = prop_oneof![Just(0u16), Just(1u16), 0u16..=300, any::<u16>()];
    let id = prop_oneof![
        prop_oneof![0u32..=300, 0u32..=70_000, any::<u32>()].prop_map(Identifier::Numeric),
        ".{0,20}".prop_map(|s: String| Identifier::String(s.into())),
        guid().prop_map(Identifier::Guid),
        proptest::collection::vec(any::<u8>(), 0..20).prop_map(|b| Identifier::ByteString(b.into())),
    ];
    (ns, id).prop_map(|(namespace, identifier)| NodeId {
        namespace,
        identifier,
    })
}

fn scalar_variant() -> impl Strategy<Value = Variant> {
    prop_oneof![
        Just(Variant::Empty),
        any::<bool>().prop_map(Variant::from),
        any::<i8>().prop_map(Variant::from),
        any::<u8>().prop_map(Variant::from),
        any::<i16>().prop_map(Variant::from),
        any::<u16>().prop_map(Variant::from),
        any::<i32>().prop_map(Variant::from),
        any::<u32>().prop_map(Variant::from),
        any::<i64>().prop_map(Variant::from),
        any::<u64>().prop_map(Variant::from),
        // NaN != NaN, keep finite values for equality checks
        (-1e30f32..1e30).prop_map(Variant::from),
        (-1e300f64..1e300).prop_map(Variant::from),
        ua_string().prop_map(Variant::String),
        date_time().prop_map(Variant::from),
        guid().prop_map(Variant::from),
        byte_string().prop_map(Variant::ByteString),
        node_id().prop_map(Variant::from),
        (node_id(), ua_string(), any::<u32>()).prop_map(|(node_id, namespace_uri, server_index)| {
            Variant::from(ExpandedNodeId {
                node_id,
                namespace_uri,
                server_index,
            })
        }),
        any::<u32>().prop_map(|v| Variant::from(StatusCode::from_u32(v))),
        (any::<u16>(), ua_string()).prop_map(|(n, s)| Variant::from(QualifiedName::new(n, s))),
        (ua_string(), ua_string()).prop_map(|(l, t)| Variant::from(LocalizedText::new(l, t))),
    ]
}

fn variant() -> impl Strategy<Value = Variant> {
    scalar_variant().prop_recursive(3, 32, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Variant::from),
            proptest::collection::vec(any::<i32>(), 0..8).prop_map(Variant::from),
            proptest::collection::vec(ua_string(), 0..4).prop_map(|v| Variant::array(ArrayValues::String(v))),
            (1u32..4, 1u32..4).prop_flat_map(|(a, b)| {
                proptest::collection::vec(any::<u16>(), (a * b) as usize)
                    .prop_map(move |v| Variant::matrix(ArrayValues::UInt16(v), vec![a, b]).unwrap())
            }),
            inner.clone().prop_map(|v| Variant::from(DataValue::new(v))),
        ]
    })
}

fn data_value() -> impl Strategy<Value = DataValue> {
    (
        proptest::option::of(variant()),
        proptest::option::of(any::<u32>().prop_map(StatusCode::from_u32)),
        proptest::option::of(date_time()),
        proptest::option::of(0u16..10_000),
        proptest::option::of(date_time()),
        proptest::option::of(0u16..10_000),
    )
        .prop_map(
            |(value, status, source_timestamp, source_picoseconds, server_timestamp, server_picoseconds)| {
                DataValue {
                    value,
                    status,
                    source_timestamp,
                    source_picoseconds,
                    server_timestamp,
                    server_picoseconds,
                }
            },
        )
}

fn round_trip<T: BinaryEncode + BinaryDecode + PartialEq + std::fmt::Debug>(
    v: &T,
) -> Result<(), TestCaseError> {
    let bytes = encode_to_vec(v).unwrap();
    prop_assert_eq!(bytes.len(), v.byte_len());
    let back: T = decode_from_slice(&bytes, &DecodingOptions::default()).unwrap();
    prop_assert_eq!(&back, v);
    Ok(())
}

proptest! {
    #[test]
    fn node_id_binary(n in node_id()) {
        round_trip(&n)?;
    }

    #[test]
    fn node_id_text(n in node_id()) {
        let s = n.to_string();
        prop_assert_eq!(s.parse::<NodeId>().unwrap(), n);
    }

    #[test]
    fn expanded_node_id_binary(n in node_id(), uri in ua_string(), svr in any::<u32>()) {
        round_trip(&ExpandedNodeId { node_id: n, namespace_uri: uri, server_index: svr })?;
    }

    #[test]
    fn guid_binary_and_text(g in guid()) {
        round_trip(&g)?;
        prop_assert_eq!(g.to_string().parse::<Guid>().unwrap(), g);
        prop_assert_eq!(g.to_string().to_lowercase().parse::<Guid>().unwrap(), g);
    }

    #[test]
    fn date_time_binary(t in date_time()) {
        round_trip(&t)?;
        match t.to_system_time() {
            Some(st) if t < DateTime::MAX => prop_assert_eq!(DateTime::from(st), t),
            _ => {}
        }
    }

    #[test]
    fn variant_binary(v in variant()) {
        round_trip(&v)?;
    }

    #[test]
    fn data_value_binary(dv in data_value()) {
        round_trip(&dv)?;
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
        let opts = DecodingOptions::default();
        let _ = decode_from_slice::<Variant>(&bytes, &opts);
        let _ = decode_from_slice::<DataValue>(&bytes, &opts);
        let _ = decode_from_slice::<ServiceRequest>(&bytes, &opts);
        let _ = decode_from_slice::<ServiceResponse>(&bytes, &opts);
    }
}
