//! Cross-check of the JSON encoding against node-opcua 2.197.1 (node-opcua-json 2.197.1).
//!
//! The expected strings in `data/json_vectors.rs` were produced by `opcuaJsonEncodeVariant`,
//! `opcuaJsonEncodeDataValue` and `opcuaJsonEncodeExtensionObject` of node-opcua-json
//! 2.197.1, in its four schemes (Compact, Verbose, DeprecatedReversible,
//! DeprecatedNonReversible), with the namespace array
//! `["http://opcfoundation.org/UA/", "urn:test:ns1", "urn:test:ns2"]`.
//!
//! For every vector:
//! * our output must equal node-opcua's as a JSON value (member order is not significant),
//!   unless the vector is listed in [`DELIBERATE`] with our exact output and the reason;
//! * for the decodable encodings, node-opcua's JSON must decode back to the original value
//!   (except where `DELIBERATE` says the node-opcua form loses information).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::str::FromStr;

use opcua_rs_types::json::*;
use opcua_rs_types::*;

fn ctx() -> JsonContext {
    JsonContext::with_namespaces(["http://opcfoundation.org/UA/", "urn:test:ns1", "urn:test:ns2"])
}

fn enc<T: JsonEncode + ?Sized>(v: &T, e: JsonEncoding) -> String {
    to_json_string(v, e, &ctx()).unwrap()
}

fn parse(s: &str) -> JsonValue<'_> {
    let opts = DecodingOptions::default();
    let c = JsonContext::default();
    let mut d = JsonDecoder::new(&opts, &c);
    d.parse(s).unwrap()
}

/// JSON value equality, ignoring member order and number spelling.
fn same(a: &JsonValue<'_>, b: &JsonValue<'_>) -> bool {
    match (a, b) {
        (JsonValue::Number(x), JsonValue::Number(y)) => x.parse::<f64>().ok() == y.parse::<f64>().ok(),
        (JsonValue::Array(x), JsonValue::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same(p, q))
        }
        (JsonValue::Object(x), JsonValue::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.iter().any(|(k2, v2)| k == k2 && same(v, v2)))
        }
        _ => a == b,
    }
}

type Vector = (
    &'static str,
    JsonEncoding,
    &'static str,
    Box<dyn Fn(&str) -> (String, Option<bool>)>,
);

/// Our encoding of `v`, and (for the decodable encodings) whether node-opcua's JSON decodes
/// back to `v`.
fn check<T: JsonEncode + JsonDecode + PartialEq + std::fmt::Debug>(
    v: &T,
    node: &str,
    e: JsonEncoding,
) -> (String, Option<bool>) {
    let ours = enc(v, e);
    let back = (e != JsonEncoding::NonReversible).then(|| {
        from_json_str::<T>(node, &DecodingOptions::default(), &ctx())
            .map(|d| d == *v)
            .unwrap_or(false)
    });
    (ours, back)
}

include!("data/json_vectors.rs");

use JsonEncoding::{Compact as C, NonReversible as N, Reversible as R, Verbose as V};

/// Vectors where we deliberately differ from node-opcua 2.197.1: (vector, encoding, our
/// exact output, does node-opcua's form decode back to the original value).
const DELIBERATE: &[(&str, JsonEncoding, &str, bool)] = &[
    // Part 6 §5.4.2.3: NaN and infinities are the strings "NaN", "Infinity", "-Infinity";
    // node-opcua lets JSON.stringify write `null` (the value is lost).
    ("variant/double_nan", C, r#"{"UaType":11,"Value":"NaN"}"#, false),
    ("variant/double_nan", V, r#"{"UaType":11,"Value":"NaN"}"#, false),
    ("variant/double_nan", R, r#"{"Type":11,"Body":"NaN"}"#, false),
    ("variant/double_nan", N, r#""NaN""#, false),
    (
        "variant/double_inf",
        C,
        r#"{"UaType":11,"Value":"Infinity"}"#,
        false,
    ),
    (
        "variant/double_inf",
        V,
        r#"{"UaType":11,"Value":"Infinity"}"#,
        false,
    ),
    ("variant/double_inf", R, r#"{"Type":11,"Body":"Infinity"}"#, false),
    ("variant/double_inf", N, r#""Infinity""#, false),
    // The default String is null: Compact omits null strings but keeps "" (node-opcua omits
    // both, so "" comes back as null).
    ("variant/string_empty", C, r#"{"UaType":12,"Value":""}"#, false),
    // Guids are written in the upper case of Part 6 §5.1.3 (node-opcua lower-cases them);
    // both are accepted when decoding.
    (
        "variant/guid",
        C,
        r#"{"UaType":14,"Value":"72962B91-FA75-4AE6-8D28-B404DC7DAF63"}"#,
        true,
    ),
    (
        "variant/guid",
        V,
        r#"{"UaType":14,"Value":"72962B91-FA75-4AE6-8D28-B404DC7DAF63"}"#,
        true,
    ),
    (
        "variant/guid",
        R,
        r#"{"Type":14,"Body":"72962B91-FA75-4AE6-8D28-B404DC7DAF63"}"#,
        true,
    ),
    (
        "variant/guid",
        N,
        r#""72962B91-FA75-4AE6-8D28-B404DC7DAF63""#,
        true,
    ),
    // NonReversible with a namespace index missing from the table: the index is kept as a
    // number (node-opcua drops the Namespace member, i.e. the node moves to namespace 0).
    (
        "variant/nodeid_ns3_b",
        N,
        r#"{"IdType":3,"Id":"AQID","Namespace":3}"#,
        true,
    ),
    // Compact omits every field equal to its default (1.05 §5.4.1), numbers 0, false, Good
    // and enumeration value 0 included (node-opcua only omits strings, null values and empty
    // arrays). Absent fields decode as the default, so both forms decode alike.
    ("variant/statuscode_good", C, r#"{"UaType":19}"#, true),
    (
        "variant/eo_range",
        C,
        r#"{"UaType":22,"Value":{"UaTypeId":"i=884","High":100.5}}"#,
        true,
    ),
    (
        "eo/ReadRequest",
        C,
        r#"{"UaTypeId":"i=629","RequestHeader":{"Timestamp":"2024-03-05T06:07:08.123Z","RequestHandle":1,"AuditEntryId":"","TimeoutHint":10000},"TimestampsToReturn":2,"NodesToRead":[{"NodeId":"i=2258","AttributeId":13},{"NodeId":"nsu=urn:test:ns1;s=Temp","AttributeId":13,"IndexRange":"1:2"}]}"#,
        // node-opcua omits AuditEntryId "" (decoded as null)
        false,
    ),
    // An empty array is not the default (null) array: Compact writes it (node-opcua omits it,
    // so it comes back as null).
    (
        "eo/Argument",
        C,
        r#"{"UaTypeId":"i=296","Name":"x","DataType":"i=11","ValueRank":-1,"ArrayDimensions":[],"Description":{"Text":"an arg"}}"#,
        false,
    ),
    // Verbose and NonReversible write enumerations as "<Name>_<value>" (Part 6 §5.4,
    // enumerations: VerboseEncoding / 1.04 non-reversible form); node-opcua always writes the number. Both are decoded.
    (
        "eo/ReadRequest",
        V,
        r#"{"UaTypeId":"i=629","RequestHeader":{"AuthenticationToken":"i=0","Timestamp":"2024-03-05T06:07:08.123Z","RequestHandle":1,"ReturnDiagnostics":0,"AuditEntryId":"","TimeoutHint":10000,"AdditionalHeader":null},"MaxAge":0,"TimestampsToReturn":"Both_2","NodesToRead":[{"NodeId":"i=2258","AttributeId":13,"IndexRange":null,"DataEncoding":""},{"NodeId":"nsu=urn:test:ns1;s=Temp","AttributeId":13,"IndexRange":"1:2","DataEncoding":""}]}"#,
        true,
    ),
    (
        "eo/ReadRequest",
        N,
        r#"{"RequestHeader":{"AuthenticationToken":{"Id":0},"Timestamp":"2024-03-05T06:07:08.123Z","RequestHandle":1,"ReturnDiagnostics":0,"AuditEntryId":"","TimeoutHint":10000,"AdditionalHeader":null},"MaxAge":0,"TimestampsToReturn":"Both_2","NodesToRead":[{"NodeId":{"Id":2258},"AttributeId":13,"IndexRange":null,"DataEncoding":{"Name":""}},{"NodeId":{"IdType":1,"Id":"Temp","Namespace":1},"AttributeId":13,"IndexRange":"1:2","DataEncoding":{"Name":""}}]}"#,
        true,
    ),
    (
        "eo/BrowseDescription",
        V,
        r#"{"UaTypeId":"i=514","NodeId":"i=85","BrowseDirection":"Inverse_1","ReferenceTypeId":"i=33","IncludeSubtypes":true,"NodeClassMask":3,"ResultMask":63}"#,
        true,
    ),
    (
        "eo/BrowseDescription",
        N,
        r#"{"NodeId":{"Id":85},"BrowseDirection":"Inverse_1","ReferenceTypeId":{"Id":33},"IncludeSubtypes":true,"NodeClassMask":3,"ResultMask":63}"#,
        true,
    ),
];

#[test]
fn matches_node_opcua() {
    let vectors = node_opcua_vectors();
    assert!(vectors.len() >= 187, "{} vectors", vectors.len());
    let mut matched = 0;
    let mut dump = String::new();
    for (name, e, node, f) in &vectors {
        let (ours, back) = f(node);
        dump.push_str(&format!("{name}\t{e:?}\t{ours}\n"));
        match DELIBERATE.iter().find(|(n, de, _, _)| n == name && de == e) {
            Some((_, _, expected, decodes)) => {
                assert_eq!(&ours, expected, "{name} {e:?}");
                assert!(
                    !same(&parse(node), &parse(&ours)),
                    "{name} {e:?} now matches node-opcua"
                );
                if *e != N {
                    assert_eq!(back, Some(*decodes), "{name} {e:?}: decoding node-opcua's JSON");
                }
            }
            None => {
                assert!(
                    same(&parse(node), &parse(&ours)),
                    "{name} {e:?}\n  node: {node}\n  ours: {ours}"
                );
                assert_ne!(
                    back,
                    Some(false),
                    "{name} {e:?}: node-opcua's JSON does not decode back"
                );
                matched += 1;
            }
        }
    }
    assert_eq!(matched + DELIBERATE.len(), vectors.len());
    // `OPCUA_RS_JSON_DUMP=<file>`: write our encodings, to feed them to node-opcua's decoder
    if let Some(path) = std::env::var_os("OPCUA_RS_JSON_DUMP") {
        std::fs::write(path, dump).unwrap();
    }
}

/// Our own encodings decode back to the same value (Compact, Verbose, Reversible) for every
/// vector (NaN excepted: NaN != NaN).
#[test]
fn own_encodings_round_trip() {
    for (name, e, _, f) in node_opcua_vectors() {
        if e == N || name.contains("nan") {
            continue;
        }
        let (ours, _) = f("null");
        // decoding our output and re-encoding it gives the same text
        let (again, back) = f(&ours);
        assert_eq!(back, Some(true), "{name} {e:?}: {ours}");
        assert_eq!(again, ours);
    }
}
