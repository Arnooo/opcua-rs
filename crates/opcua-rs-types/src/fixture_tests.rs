//! Tests of the code generated from `crates/opcua-rs-codegen/testdata/fixture.bsd`:
//! optional fields, unions, option sets and recursive structures.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use crate::generated::fixture::*;
use crate::{BinaryDecode, BinaryEncode, DecodingOptions, EncodingError, decode_from_slice, encode_to_vec};

fn round_trip<T: BinaryEncode + BinaryDecode + PartialEq + std::fmt::Debug>(v: &T) -> Vec<u8> {
    let bytes = encode_to_vec(v).unwrap();
    assert_eq!(bytes.len(), v.byte_len());
    let back: T = decode_from_slice(&bytes, &DecodingOptions::default()).unwrap();
    assert_eq!(&back, v);
    bytes
}

#[test]
fn optional_fields_absent() {
    let v = OptionalFieldsSample {
        id: 7,
        ..Default::default()
    };
    assert_eq!(round_trip(&v), [0, 0, 0, 0, 7, 0, 0, 0]);
}

#[test]
fn optional_fields_present() {
    let v = OptionalFieldsSample {
        id: 1,
        value: Some(1.5),
        label: None,
        items: Some(vec![Colour::Green, Colour::Blue_Ish]),
        next: Some(Box::new(OptionalFieldsSample {
            id: 2,
            label: Some("x".into()),
            ..Default::default()
        })),
    };
    let bytes = round_trip(&v);
    // mask: value (bit 0), items (bit 2), next (bit 3)
    assert_eq!(&bytes[..4], &[0b1101, 0, 0, 0]);
    assert_eq!(&bytes[4..8], &[1, 0, 0, 0]);
}

#[test]
fn optional_fields_recursion_is_depth_limited() {
    // each level: mask with only "next" set (bit 3) + id
    let mut bytes = Vec::new();
    for _ in 0..100 {
        bytes.extend_from_slice(&[0x08, 0, 0, 0, 1, 0, 0, 0]);
    }
    bytes.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    let err = decode_from_slice::<OptionalFieldsSample>(&bytes, &DecodingOptions::default()).unwrap_err();
    assert_eq!(err, EncodingError::DepthExceeded(64));
    let opts = DecodingOptions {
        max_recursion_depth: 200,
        ..Default::default()
    };
    assert!(decode_from_slice::<OptionalFieldsSample>(&bytes, &opts).is_ok());
}

#[test]
fn unions() {
    assert_eq!(round_trip(&UnionSample::Null), [0, 0, 0, 0]);
    assert_eq!(
        round_trip(&UnionSample::IntValue(-1)),
        [1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]
    );
    assert_eq!(
        round_trip(&UnionSample::StringValue("ab".into())),
        [2, 0, 0, 0, 2, 0, 0, 0, b'a', b'b']
    );
    round_trip(&UnionSample::ArrayValue(vec![1.0, 2.0]));
    round_trip(&UnionSample::Nested(OptionalFieldsSample {
        id: 3,
        ..Default::default()
    }));
    let err = decode_from_slice::<UnionSample>(&[9, 0, 0, 0], &DecodingOptions::default()).unwrap_err();
    assert_eq!(err, EncodingError::InvalidData("unknown union switch value"));
}

#[test]
fn option_sets_and_enums() {
    let f = SmallFlags::FIRST | SmallFlags::SECOND;
    assert!(f.contains(SmallFlags::FIRST));
    assert_eq!(round_trip(&f), [3, 0]);
    assert_eq!(round_trip(&Colour::Blue_Ish), [4, 0, 0, 0]);
    assert_eq!(
        Colour::try_from(3),
        Err(EncodingError::InvalidEnumValue {
            type_name: "Colour",
            value: 3
        })
    );
    assert_eq!(Colour::default(), Colour::Red);
}

#[test]
fn recursive_arrays_are_depth_limited() {
    let tree = TreeNode {
        r#type: "root".into(),
        flags: SmallFlags::FIRST,
        choice: UnionSample::IntValue(1),
        children: Some(vec![
            TreeNode::default(),
            TreeNode {
                children: Some(vec![]),
                ..Default::default()
            },
        ]),
    };
    round_trip(&tree);

    // a chain of single-child nodes, deeper than the limit
    let mut bytes = Vec::new();
    for _ in 0..80 {
        bytes.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
    }
    bytes.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
    let err = decode_from_slice::<TreeNode>(&bytes, &DecodingOptions::default()).unwrap_err();
    assert_eq!(err, EncodingError::DepthExceeded(64));
}
