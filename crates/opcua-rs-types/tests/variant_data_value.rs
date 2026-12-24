//! Variant and DataValue encodings.
//!
//! Samples are those of node-opcua `packages/node-opcua-variant/test/test_encoded_variant.ts`
//! and `packages/node-opcua-data-value/test/test_encoded_data_value.ts`; the expected bytes
//! follow Part 6 §5.2.2.16-17.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{check, decode, hex, round_trip};
use opcua_rs_types::*;

#[test]
fn scalar_variants() {
    check(&Variant::Empty, &[0x00]);
    // node-opcua: "a string"
    let mut expected = hex("0c 10000000");
    expected.extend_from_slice(b"centrifugal pump");
    check(&Variant::from("centrifugal pump"), &expected);
    check(&Variant::Boolean(true), &[0x01, 0x01]);
    check(&Variant::Int32(-2), &hex("06 feffffff"));
    // node-opcua sameVariant sample: UInt64 [0, 1000] (high, low words) = 1000
    check(&Variant::UInt64(1000), &hex("09 e803000000000000"));
    check(&Variant::Double(1.0), &hex("0b 000000000000f03f"));
    check(&Variant::StatusCode(StatusCode::BAD_TIMEOUT), &hex("13 00000a80"));
    check(&Variant::from(NodeId::numeric(0, 85)), &hex("11 0055"));
    // node-opcua: "a localized text"
    check(
        &Variant::from(LocalizedText::new("en", "pump")),
        &hex("15 03 02000000 656e 04000000 70756d70"),
    );
    check(
        &Variant::from(QualifiedName::new(1, "x")),
        &hex("14 0100 01000000 78"),
    );
    check(&Variant::String(UaString::null()), &hex("0c ffffffff"));
    check(&Variant::ByteString(ByteString::null()), &hex("0f ffffffff"));
    round_trip(&Variant::from(DateTime::now()));
    round_trip(&Variant::Guid(Guid::from_bytes([7; 16])));
    round_trip(&Variant::from(ExpandedNodeId::new(NodeId::string(1, "a"))));
    round_trip(&Variant::from(XmlElement::new("<a/>")));
    round_trip(&Variant::from(DiagnosticInfo {
        symbolic_id: Some(1),
        ..Default::default()
    }));
    round_trip(&Variant::from(DataValue::new(Variant::Byte(3))));
    round_trip(&Variant::from(ExtensionObject::null()));
}

#[test]
fn array_variants() {
    // node-opcua: "a double array"
    check(
        &Variant::from(vec![1.0f64, 2.5, 3.0]),
        &hex("8b 03000000 000000000000f03f 0000000000000440 0000000000000840"),
    );
    // node-opcua: "a string array"
    check(
        &Variant::from(vec!["a", "b"]),
        &hex("8c 02000000 01000000 61 01000000 62"),
    );
    // empty array
    check(&Variant::from(Vec::<i32>::new()), &hex("86 00000000"));
    // a null array (length -1) decodes as an empty array
    assert_eq!(
        decode::<Variant>(&hex("86 ffffffff")).unwrap(),
        Variant::from(Vec::<i32>::new())
    );
    // array of variants
    check(
        &Variant::from(vec![Variant::Int32(1), Variant::from("x")]),
        &hex("98 02000000 06 01000000 0c 01000000 78"),
    );
    let a = Variant::from(vec![Variant::Int32(1)]);
    assert_eq!(a.type_id(), VariantTypeId::Variant);
    assert_eq!(a.as_array().unwrap().values.get(0), Some(Variant::Int32(1)));
    round_trip(&Variant::from(vec![
        ByteString::from(vec![1]),
        ByteString::null(),
    ]));
    round_trip(&Variant::from(vec![
        NodeId::numeric(1, 1),
        NodeId::string(2, "s"),
    ]));
    round_trip(&Variant::from(vec![DataValue::default(), DataValue::new(1.5f64)]));
    round_trip(&Variant::from(vec![ExtensionObject::null()]));
    round_trip(&Variant::from(vec![DiagnosticInfo::null()]));
}

#[test]
fn matrix_variant() {
    // node-opcua: "a matrix" Int32 [1, 2, 3, 4], dimensions [2, 2]
    let m = Variant::matrix(ArrayValues::Int32(vec![1, 2, 3, 4]), vec![2, 2]).unwrap();
    check(
        &m,
        &hex("c6 04000000 01000000 02000000 03000000 04000000 02000000 02000000 02000000"),
    );
    assert_eq!(m.value_rank(), 2);
    assert_eq!(Variant::Int32(1).value_rank(), -1);
    // dimensions that do not match the number of elements
    assert!(Variant::matrix(ArrayValues::Int32(vec![1, 2, 3]), vec![2, 2]).is_err());
    let bad = hex("c6 03000000 01000000 02000000 03000000 02000000 02000000 02000000");
    assert!(decode::<Variant>(&bad).is_err());
    // negative dimension
    let bad = hex("c6 00000000 01000000 ffffffff");
    assert!(decode::<Variant>(&bad).is_err());
    // zero-length dimension with no element is fine
    round_trip(&Variant::matrix(ArrayValues::Double(vec![]), vec![0, 3]).unwrap());
    // a hand-built inconsistent array cannot be encoded
    let inconsistent = Variant::from(VariantArray {
        values: ArrayValues::Byte(vec![1]),
        dimensions: Some(vec![2]),
    });
    assert!(encode_to_vec(&inconsistent).is_err());
}

#[test]
fn invalid_variants() {
    // unknown type id
    assert!(decode::<Variant>(&[26]).is_err());
    assert!(decode::<Variant>(&[0x3F]).is_err());
    // scalar Variant inside a Variant is not allowed
    assert!(decode::<Variant>(&[24, 0]).is_err());
    // dimensions flag without array flag
    assert!(decode::<Variant>(&[0x46, 1, 0, 0, 0]).is_err());
    // array of null type
    assert!(decode::<Variant>(&hex("80 00000000")).is_err());
}

#[test]
fn variant_conversions() {
    assert_eq!(Variant::from(3i32), Variant::Int32(3));
    assert_eq!(i32::try_from(&Variant::Int32(3)), Ok(3));
    assert_eq!(
        i32::try_from(&Variant::Double(3.0)),
        Err(StatusCode::BAD_TYPE_MISMATCH)
    );
    assert_eq!(String::try_from(&Variant::from("x")).unwrap(), "x");
    assert_eq!(
        NodeId::try_from(&Variant::from(NodeId::numeric(1, 2))).unwrap(),
        NodeId::numeric(1, 2)
    );
    assert_eq!(Variant::from(None::<i32>), Variant::Empty);
    assert_eq!(Variant::from(Some(1u8)), Variant::Byte(1));
    assert_eq!(VariantTypeId::Double.data_type_id(), DataTypeId::Double);
    assert_eq!(Variant::from(vec![1u16]).type_id(), VariantTypeId::UInt16);
    assert_eq!(
        ArrayValues::empty(VariantTypeId::String),
        Some(ArrayValues::String(vec![]))
    );
    assert_eq!(ArrayValues::empty(VariantTypeId::Null), None);
    // a Variant stays small
    assert_eq!(std::mem::size_of::<Variant>(), 32);
}

#[test]
fn data_value_all_mask_bits() {
    // node-opcua test_encoded_data_value.ts: Int32 array value, Good, source 2026-01-01 + 10 ps,
    // server 2026-01-02 + 20 ps
    let dv = DataValue {
        value: Some(Variant::from(vec![1i32, 2, 3, 4])),
        status: Some(StatusCode::GOOD),
        source_timestamp: Some(DateTime::from_ticks(134_116_992_000_000_000)),
        source_picoseconds: Some(10),
        server_timestamp: Some(DateTime::from_ticks(134_117_856_000_000_000)),
        server_picoseconds: Some(20),
    };
    check(
        &dv,
        &hex("3f
             86 04000000 01000000 02000000 03000000 04000000
             00000000
             00008192b17adc01 0a00
             00c0eabc7a7bdc01 1400"),
    );
}

#[test]
fn data_value_partial_masks() {
    // node-opcua test_decode_datavalue.ts: an empty DataValue is the single byte 0x00
    check(&DataValue::default(), &[0x00]);
    check(
        &DataValue::from_status(StatusCode::BAD_NODE_ID_UNKNOWN),
        &hex("02 00003480"),
    );
    check(&DataValue::new(Variant::Boolean(true)), &hex("01 0101"));
    let dv = DataValue::new(1.5f64).with_server_timestamp(DateTime::from_ticks(1));
    check(&dv, &hex("09 0b 000000000000f83f 0100000000000000"));
    assert_eq!(dv.status(), StatusCode::GOOD);
    // reserved mask bits
    assert!(decode::<DataValue>(&[0x40]).is_err());
    let now = DataValue::new_now(1u32);
    assert!(now.source_timestamp.is_some() && now.server_timestamp.is_some());
}

/// Numeric arrays are encoded by blocks: same bytes as the element-wise encoding, around the
/// block boundaries, and `BufferFull` on a too small fixed buffer.
#[test]
#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
fn numeric_array_block_encoding() {
    fn reference<T: BinaryEncode>(type_id: u8, values: &[T]) -> Vec<u8> {
        let mut out = vec![type_id | 0x80];
        out.extend_from_slice(&(values.len() as i32).to_le_bytes());
        for v in values {
            v.encode(&mut out).unwrap();
        }
        out
    }
    for n in [0usize, 1, 63, 64, 65, 127, 128, 129, 511, 512, 513, 1000] {
        let d: Vec<f64> = (0..n).map(|i| i as f64 * 0.5 - 7.25).collect();
        assert_eq!(
            encode_to_vec(&Variant::from(d.clone())).unwrap(),
            reference(11, &d),
            "f64 {n}"
        );
        let f: Vec<f32> = (0..n).map(|i| i as f32 * -1.5).collect();
        assert_eq!(
            encode_to_vec(&Variant::from(f.clone())).unwrap(),
            reference(10, &f),
            "f32 {n}"
        );
        let i: Vec<i16> = (0..n).map(|i| (i as i16).wrapping_mul(-321)).collect();
        assert_eq!(
            encode_to_vec(&Variant::from(i.clone())).unwrap(),
            reference(4, &i),
            "i16 {n}"
        );
        let u: Vec<u64> = (0..n)
            .map(|i| (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
            .collect();
        assert_eq!(
            encode_to_vec(&Variant::from(u.clone())).unwrap(),
            reference(9, &u),
            "u64 {n}"
        );
        let b: Vec<u8> = (0..n).map(|i| i as u8).collect();
        assert_eq!(
            encode_to_vec(&Variant::from(b.clone())).unwrap(),
            reference(3, &b),
            "u8 {n}"
        );
        let s: Vec<i8> = (0..n).map(|i| (i as i8).wrapping_neg()).collect();
        assert_eq!(
            encode_to_vec(&Variant::from(s.clone())).unwrap(),
            reference(2, &s),
            "i8 {n}"
        );
        round_trip(&Variant::from(d));
    }
    let v = Variant::from(vec![1.0f64; 100]);
    let mut small = [0u8; 100];
    assert!(matches!(
        v.encode(&mut &mut small[..]),
        Err(EncodingError::BufferFull)
    ));
}

/// Issue 18: an array with an empty list of dimensions has no valid ValueRank.
#[test]
fn array_without_dimension_is_refused() {
    let bytes = [0xC6, 1, 0, 0, 0, 0x2A, 0, 0, 0, 0, 0, 0, 0];
    assert!(decode_from_slice::<Variant>(&bytes, &DecodingOptions::default()).is_err());
    assert!(VariantArray::with_dimensions(ArrayValues::Int32(vec![1]), vec![]).is_err());
}
