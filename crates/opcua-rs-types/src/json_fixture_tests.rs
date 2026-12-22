//! JSON (Part 6, §5.4) of the fixture types (`crates/opcua-rs-codegen/testdata/fixture.bsd`):
//! optional fields, unions, option sets, enumerations and recursive structures.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use crate::generated::fixture::*;
use crate::json::{JsonContext, JsonDecode, JsonEncode, JsonEncoding, from_json_str, to_json_string};
use crate::{DecodingOptions, EncodingError, UaString, encode_to_vec};

const ALL: [JsonEncoding; 4] = [
    JsonEncoding::Compact,
    JsonEncoding::Verbose,
    JsonEncoding::Reversible,
    JsonEncoding::NonReversible,
];

fn j<T: JsonEncode>(v: &T, e: JsonEncoding) -> String {
    to_json_string(v, e, &JsonContext::default()).unwrap()
}

fn back<T: JsonDecode>(s: &str) -> T {
    from_json_str(s, &DecodingOptions::default(), &JsonContext::default()).unwrap()
}

fn check<T: JsonEncode + JsonDecode + PartialEq + std::fmt::Debug>(v: &T, expected: [&str; 4]) {
    for (e, exp) in ALL.iter().zip(expected) {
        let s = j(v, *e);
        assert_eq!(s, exp, "{e:?}");
        if *e != JsonEncoding::NonReversible {
            assert_eq!(&back::<T>(&s), v, "{e:?}: {s}");
        }
    }
}

#[test]
fn optional_fields() {
    let v = OptionalFieldsSample {
        id: 7,
        value: Some(0.0),
        label: None,
        items: Some(vec![Colour::Green]),
        next: None,
    };
    check(
        &v,
        [
            // Compact: the mask tells Value is present, its default value is omitted
            r#"{"EncodingMask":5,"Id":7,"Items":[2]}"#,
            r#"{"Id":7,"Value":0,"Items":["Green_2"]}"#,
            r#"{"EncodingMask":5,"Id":7,"Value":0,"Items":[2]}"#,
            r#"{"Id":7,"Value":0,"Items":["Green_2"]}"#,
        ],
    );
    check(
        &OptionalFieldsSample::default(),
        [
            r#"{"EncodingMask":0}"#,
            r#"{"Id":0}"#,
            r#"{"EncodingMask":0,"Id":0}"#,
            r#"{"Id":0}"#,
        ],
    );
    // without mask, presence is shown by the member
    let v: OptionalFieldsSample = back(r#"{"Id":1,"Label":"x","Next":{"Id":2}}"#);
    assert_eq!(v.label, Some("x".into()));
    assert_eq!(v.next.unwrap().id, 2);
    // with a mask: a bit set without member is the default, a member without bit is ignored
    let v: OptionalFieldsSample = back(r#"{"EncodingMask":2,"Value":3.5}"#);
    assert_eq!((v.value, v.label), (None, Some(UaString::null())));
}

#[test]
fn unions() {
    check(&UnionSample::Null, ["{}", "{}", "{}", "null"]);
    check(
        &UnionSample::IntValue(5),
        [
            r#"{"SwitchField":1,"IntValue":5}"#,
            r#"{"IntValue":5}"#,
            r#"{"SwitchField":1,"Value":5}"#,
            "5",
        ],
    );
    check(
        &UnionSample::ArrayValue(vec![1.5]),
        [
            r#"{"SwitchField":3,"ArrayValue":[1.5]}"#,
            r#"{"ArrayValue":[1.5]}"#,
            r#"{"SwitchField":3,"Value":[1.5]}"#,
            "[1.5]",
        ],
    );
    let err = from_json_str::<UnionSample>(
        r#"{"SwitchField":9}"#,
        &DecodingOptions::default(),
        &JsonContext::default(),
    );
    assert!(err.is_err());
}

#[test]
fn option_sets_enums_and_trees() {
    check(&(SmallFlags::FIRST | SmallFlags::SECOND), ["3", "3", "3", "3"]);
    check(
        &Colour::Blue_Ish,
        ["4", r#""Blue_Ish_4""#, "4", r#""Blue_Ish_4""#],
    );
    assert_eq!(back::<Colour>(r#""Green_2""#), Colour::Green);
    assert_eq!(back::<Colour>(r#""2""#), Colour::Green);
    assert!(from_json_str::<Colour>("3", &DecodingOptions::default(), &JsonContext::default()).is_err());
    let tree = TreeNode {
        r#type: "root".into(),
        flags: SmallFlags::FIRST,
        choice: UnionSample::Nested(OptionalFieldsSample {
            id: 1,
            ..Default::default()
        }),
        children: Some(vec![TreeNode::default()]),
    };
    for e in [
        JsonEncoding::Compact,
        JsonEncoding::Verbose,
        JsonEncoding::Reversible,
    ] {
        assert_eq!(back::<TreeNode>(&j(&tree, e)), tree);
    }
    assert_eq!(
        j(&tree, JsonEncoding::Compact),
        r#"{"Type":"root","Flags":1,"Choice":{"SwitchField":4,"Nested":{"EncodingMask":0,"Id":1}},"Children":[{}]}"#
    );
}

/// Drop a long `next` chain iteratively (the recursive drop could overflow the stack).
fn drop_chain(mut v: OptionalFieldsSample) {
    while let Some(n) = v.next.take() {
        v = *n;
    }
}

fn chain(n: u32) -> OptionalFieldsSample {
    let mut v = OptionalFieldsSample::default();
    for _ in 0..n {
        v = OptionalFieldsSample {
            next: Some(Box::new(v)),
            ..Default::default()
        };
    }
    v
}

#[test]
fn recursion_is_depth_limited() {
    // JSON decoding: a chain of Next fields deeper than max_recursion_depth
    let mut s = String::new();
    for _ in 0..100 {
        s.push_str(r#"{"Id":1,"Next":"#);
    }
    s.push_str(r#"{"Id":1}"#);
    for _ in 0..100 {
        s.push('}');
    }
    let err = from_json_str::<OptionalFieldsSample>(&s, &DecodingOptions::default(), &JsonContext::default())
        .unwrap_err();
    assert!(matches!(err, EncodingError::DepthExceeded(_)), "{err:?}");

    // encoding (binary and JSON) of chains deeper than the encoder limits fails cleanly
    let v = chain(crate::MAX_ENCODING_DEPTH + 10);
    assert_eq!(
        encode_to_vec(&v).unwrap_err(),
        EncodingError::DepthExceeded(crate::MAX_ENCODING_DEPTH)
    );
    assert_eq!(crate::EncodeDepthGuard::current(), 0);
    let ok = chain(crate::MAX_ENCODING_DEPTH - 1);
    assert!(encode_to_vec(&ok).is_ok());
    drop_chain(ok);
    drop_chain(v);
    let w = chain(crate::json::MAX_JSON_ENCODING_DEPTH + 10);
    assert!(matches!(
        to_json_string(&w, JsonEncoding::Compact, &JsonContext::default()),
        Err(EncodingError::DepthExceeded(_))
    ));
    drop_chain(w);
}
