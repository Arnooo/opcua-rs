//! Dynamic structure codec (`opcua_rs_address_space::dynamic`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use opcua_rs_address_space::dynamic::*;
use opcua_rs_address_space::*;
use opcua_rs_types::*;

const NS: u16 = 1;

fn field(name: &str, dt: impl Into<NodeId>, rank: i32, optional: bool) -> StructureField {
    StructureField {
        name: name.into(),
        data_type: dt.into(),
        value_rank: rank,
        is_optional: optional,
        ..Default::default()
    }
}

fn def(kind: StructureType, encoding: u32, fields: Vec<StructureField>) -> StructureDefinition {
    StructureDefinition {
        default_encoding_id: NodeId::numeric(NS, encoding),
        base_data_type: DataTypeId::Structure.into(),
        structure_type: kind,
        fields: Some(fields),
    }
}

fn id(n: u32) -> NodeId {
    NodeId::numeric(NS, n)
}

/// A dictionary exercising every feature: an enum, a plain structure, optional fields,
/// unions, subtyped values, arrays, matrices, nested and recursive structures, abstract
/// fields.
fn dictionary() -> TypeDictionary {
    let mut d = TypeDictionary::from_address_space(&AddressSpace::new_standard().unwrap());
    d.add_enum(
        id(1),
        "Color",
        EnumDefinition {
            fields: Some(vec![
                EnumField {
                    value: 0,
                    name: "Red".into(),
                    ..Default::default()
                },
                EnumField {
                    value: 7,
                    name: "Blue".into(),
                    ..Default::default()
                },
            ]),
        },
    );
    // a String alias
    d.add_subtype(id(2), DataTypeId::String.into());
    d.add_structure(
        id(10),
        "Point",
        def(
            StructureType::Structure,
            11,
            vec![
                field("X", DataTypeId::Double, -1, false),
                field("Y", DataTypeId::Double, -1, false),
            ],
        ),
    );
    d.add_structure(
        id(20),
        "Options",
        def(
            StructureType::StructureWithOptionalFields,
            21,
            vec![
                field("Name", id(2), -1, false),
                field("Color", id(1), -1, true),
                field("Points", id(10), 1, true),
                field("Count", DataTypeId::UInt32, -1, false),
            ],
        ),
    );
    d.add_structure(
        id(30),
        "Choice",
        def(
            StructureType::Union,
            31,
            vec![
                field("Number", DataTypeId::Int64, -1, false),
                field("Point", id(10), -1, false),
            ],
        ),
    );
    // recursive tree, children optional
    d.add_structure(
        id(40),
        "Tree",
        def(
            StructureType::StructureWithOptionalFields,
            41,
            vec![
                field("Label", DataTypeId::String, -1, false),
                field("Children", id(40), 1, true),
            ],
        ),
    );
    d.add_structure(
        id(50),
        "Everything",
        def(
            StructureType::Structure,
            51,
            vec![
                field("Flag", DataTypeId::Boolean, -1, false),
                field("Id", DataTypeId::NodeId, -1, false),
                field("Text", DataTypeId::LocalizedText, -1, false),
                field("Any", DataTypeId::BaseDataType, -1, false),
                field("Num", DataTypeId::Number, -1, false),
                field("Blob", DataTypeId::Structure, -1, false),
                field("Range", DataTypeId::Range, -1, false),
                field("Grid", DataTypeId::Int16, 2, false),
                field("Names", DataTypeId::String, 1, false),
                field("Duration", DataTypeId::Duration, -1, false),
                field("Choice", id(30), -1, false),
            ],
        ),
    );
    d.add_structure(
        id(60),
        "Subtyped",
        def(
            StructureType::StructureWithSubtypedValues,
            61,
            vec![
                field("Shape", id(10), -1, true),
                field("Plain", DataTypeId::Int32, -1, false),
            ],
        ),
    );
    d
}

fn point(x: f64, y: f64) -> DynamicValue {
    let mut p = DynamicStructure::new(id(10));
    p.set("X", DynamicValue::Scalar(Variant::Double(x)));
    p.set("Y", DynamicValue::Scalar(Variant::Double(y)));
    DynamicValue::Structure(Box::new(p))
}

fn roundtrip(d: &TypeDictionary, s: &DynamicStructure) -> Vec<u8> {
    let eo = d.to_extension_object(s).unwrap();
    let back = d
        .decode_extension_object(&eo, &DecodingOptions::default())
        .unwrap();
    assert_eq!(&back, s);
    let ExtensionObjectBody::Binary(b) = &eo.body else {
        panic!()
    };
    // through the wire encoding too
    let wire = encode_to_vec(&eo).unwrap();
    let eo2: ExtensionObject = decode_from_slice(&wire, &DecodingOptions::default()).unwrap();
    assert_eq!(
        d.decode_extension_object(&eo2, &DecodingOptions::default())
            .unwrap(),
        *s
    );
    b.as_bytes().to_vec()
}

#[test]
fn optional_fields_and_enums() {
    let d = dictionary();
    let mut s = DynamicStructure::new(id(20));
    s.set("Name", DynamicValue::Scalar(Variant::from("abc")));
    s.set("Count", DynamicValue::Scalar(Variant::UInt32(9)));
    let bytes = roundtrip(&d, &s);
    // mask 0, "abc", 9
    assert_eq!(bytes, vec![0, 0, 0, 0, 3, 0, 0, 0, b'a', b'b', b'c', 9, 0, 0, 0]);
    s.set("Color", DynamicValue::Enum(7));
    s.set(
        "Points",
        DynamicValue::Array(vec![point(1.0, 2.0), point(3.0, 4.0)]),
    );
    // the fields must be in definition order for the comparison: rebuild
    let mut ordered = DynamicStructure::new(id(20));
    for name in ["Name", "Color", "Points", "Count"] {
        ordered.set(name, s.get(name).unwrap().clone());
    }
    let bytes = roundtrip(&d, &ordered);
    assert_eq!(&bytes[..4], &[3, 0, 0, 0]);
    assert_eq!(d.enum_value_name(&id(1), 7), Some("Blue"));
    assert_eq!(d.type_name(&id(20)), Some("Options"));
    // a missing mandatory field
    let mut bad = DynamicStructure::new(id(20));
    bad.set("Name", DynamicValue::Scalar(Variant::from("x")));
    assert!(d.to_extension_object(&bad).is_err());
    // wrong type / unknown field
    let mut bad = ordered.clone();
    bad.set("Count", DynamicValue::Scalar(Variant::Int32(1)));
    assert!(d.to_extension_object(&bad).is_err());
    let mut bad = ordered;
    bad.set("Nope", DynamicValue::Null);
    assert!(d.to_extension_object(&bad).is_err());
}

#[test]
fn unions() {
    let d = dictionary();
    let null = DynamicStructure::new(id(30));
    assert_eq!(roundtrip(&d, &null), vec![0, 0, 0, 0]);
    let mut c = DynamicStructure::new(id(30));
    c.set("Point", point(0.5, -1.0));
    let bytes = roundtrip(&d, &c);
    assert_eq!(&bytes[..4], &[2, 0, 0, 0]);
    let mut two = c.clone();
    two.set("Number", DynamicValue::Scalar(Variant::Int64(1)));
    assert!(d.to_extension_object(&two).is_err());
    // unknown switch value
    assert!(
        d.decode_body(&id(30), &[9, 0, 0, 0], &DecodingOptions::default())
            .is_err()
    );
}

#[test]
fn everything_and_ns0_structures() {
    let d = dictionary();
    let mut e = DynamicStructure::new(id(50));
    e.set("Flag", DynamicValue::Scalar(Variant::Boolean(true)));
    e.set("Id", DynamicValue::Scalar(Variant::from(NodeId::string(1, "x"))));
    e.set(
        "Text",
        DynamicValue::Scalar(Variant::from(LocalizedText::new("en", "hello"))),
    );
    e.set("Any", DynamicValue::Scalar(Variant::from(vec![1u16, 2, 3])));
    e.set("Num", DynamicValue::Scalar(Variant::Float(1.5)));
    // an abstract Structure field holding a known custom structure: decoded as Structure
    let mut inner = DynamicStructure::new(id(10));
    inner.set("X", DynamicValue::Scalar(Variant::Double(9.0)));
    inner.set("Y", DynamicValue::Scalar(Variant::Double(8.0)));
    e.set("Blob", DynamicValue::Structure(Box::new(inner)));
    // a namespace 0 structure, decoded from its definition
    let mut range = DynamicStructure::new(DataTypeId::Range.into());
    range.set("Low", DynamicValue::Scalar(Variant::Double(-1.0)));
    range.set("High", DynamicValue::Scalar(Variant::Double(1.0)));
    e.set("Range", DynamicValue::Structure(Box::new(range)));
    e.set(
        "Grid",
        DynamicValue::Matrix {
            dimensions: vec![2, 3],
            values: (0..6).map(|i| DynamicValue::Scalar(Variant::Int16(i))).collect(),
        },
    );
    e.set("Names", DynamicValue::Null);
    e.set("Duration", DynamicValue::Scalar(Variant::Double(250.0)));
    let mut c = DynamicStructure::new(id(30));
    c.set("Number", DynamicValue::Scalar(Variant::Int64(-5)));
    e.set("Choice", DynamicValue::Structure(Box::new(c)));
    roundtrip(&d, &e);

    // a generated namespace 0 structure decodes and re-encodes identically
    let arg = Argument {
        name: "In".into(),
        data_type: DataTypeId::Int32.into(),
        value_rank: 1,
        array_dimensions: Some(vec![4]),
        description: LocalizedText::text("input"),
    };
    let eo = ExtensionObject::from_value(arg.clone());
    let s = d
        .decode_extension_object(&eo, &DecodingOptions::default())
        .unwrap();
    assert_eq!(s.get("Name"), Some(&DynamicValue::Scalar(Variant::from("In"))));
    assert_eq!(
        s.get("ArrayDimensions"),
        Some(&DynamicValue::Array(vec![DynamicValue::Scalar(Variant::UInt32(
            4
        ))]))
    );
    let mut body = Vec::new();
    d.encode_body(&s, &mut body).unwrap();
    assert_eq!(body, encode_to_vec(&arg).unwrap());
}

#[test]
fn subtyped_values() {
    let d = dictionary();
    let mut s = DynamicStructure::new(id(60));
    s.set("Shape", point(1.0, 1.0));
    s.set("Plain", DynamicValue::Scalar(Variant::Int32(3)));
    let bytes = roundtrip(&d, &s);
    // the subtyped field is an ExtensionObject: encoding id ns=1;i=11
    assert_eq!(&bytes[..4], &[1, 1, 11, 0]);
}

#[test]
fn recursive_structures_are_bounded() {
    let mut d = dictionary();
    // a tree of depth 5
    fn tree(depth: usize) -> DynamicStructure {
        let mut t = DynamicStructure::new(NodeId::numeric(1, 40));
        t.set("Label", DynamicValue::Scalar(Variant::from(format!("d{depth}"))));
        if depth > 0 {
            t.set(
                "Children",
                DynamicValue::Array(vec![DynamicValue::Structure(Box::new(tree(depth - 1)))]),
            );
        }
        t
    }
    roundtrip(&d, &tree(5));
    // deeper than the limit
    d.set_limits(DynamicLimits {
        max_depth: 3,
        ..Default::default()
    });
    assert!(d.to_extension_object(&tree(5)).is_err());
    let mut body = Vec::new();
    let mut unbounded = dictionary();
    unbounded.encode_body(&tree(5), &mut body).unwrap();
    assert!(matches!(
        d.decode_body(&id(40), &body, &DecodingOptions::default()),
        Err(EncodingError::DepthExceeded(_))
    ));
    // the decoder recursion limit applies too
    let opts = DecodingOptions {
        max_recursion_depth: 2,
        ..Default::default()
    };
    assert!(unbounded.decode_body(&id(40), &body, &opts).is_err());
    // value budget
    unbounded.set_limits(DynamicLimits {
        max_values: 4,
        ..Default::default()
    });
    assert!(matches!(
        unbounded.decode_body(&id(40), &body, &DecodingOptions::default()),
        Err(EncodingError::LimitExceeded { .. })
    ));
}

#[test]
fn malformed_input_never_panics() {
    let d = dictionary();
    let opts = DecodingOptions::default();
    // truncated, trailing bytes, huge array length, negative matrix dimension
    assert!(d.decode_body(&id(10), &[0; 15], &opts).is_err());
    assert!(matches!(
        d.decode_body(&id(10), &[0; 17], &opts),
        Err(EncodingError::TrailingBytes(1))
    ));
    assert!(
        d.decode_body(&id(20), &[4, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0x7F], &opts)
            .is_err()
    );
    assert!(d.decode_body(&id(99), &[], &opts).is_err());
    // pseudo-random bodies for every type
    let mut seed = 0x1234_5678_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..3000 {
        let len = usize::try_from(next() % 64).unwrap();
        let bytes: Vec<u8> = (0..len).map(|_| u8::try_from(next() & 0xFF).unwrap()).collect();
        for t in [10, 20, 30, 40, 50, 60] {
            let _ = d.decode_body(&id(t), &bytes, &opts);
        }
    }
}

#[test]
fn dictionary_from_a_loaded_nodeset() {
    let mut s = AddressSpace::new_standard().unwrap();
    let xml = include_str!("fixtures/custom.NodeSet2.xml");
    load_nodeset_xml(&mut s, xml).unwrap();
    let ns = s.namespace_index("urn:opcua-rs:test:pumps").unwrap();
    let d = s.type_dictionary();
    let settings = NodeId::numeric(ns, 3001);
    let def = d.structure_definition(&settings).unwrap();
    assert_eq!(def.fields.as_ref().unwrap().len(), 6);
    let mut v = DynamicStructure::new(settings.clone());
    v.set("Name", DynamicValue::Scalar(Variant::from("pump")));
    v.set("Speed", DynamicValue::Scalar(Variant::Double(3.5)));
    v.set("Mode", DynamicValue::Enum(2));
    v.set(
        "Limits",
        DynamicValue::Array(vec![DynamicValue::Scalar(Variant::Int32(1))]),
    );
    v.set(
        "Label",
        DynamicValue::Scalar(Variant::from(LocalizedText::text("l"))),
    );
    let eo = d.to_extension_object(&v).unwrap();
    assert_eq!(Some(&eo.type_id), s.binary_encoding_of(&settings));
    assert_eq!(
        d.decode_extension_object(&eo, &DecodingOptions::default())
            .unwrap(),
        v
    );
    assert_eq!(d.enum_value_name(&NodeId::numeric(ns, 3000), 2), Some("Manual"));
    // the value loaded from the XML file decodes
    let with_value = s
        .nodes()
        .filter_map(|n| n.as_variable().map(|v| (n.node_id.clone(), v.data_type.clone())))
        .find(|(_, dt)| *dt == settings);
    if let Some((vid, _)) = with_value
        && let Some(Variant::ExtensionObject(eo)) = s.current_value(&vid).and_then(|v| v.value)
        && !eo.is_null()
    {
        let decoded = d
            .decode_extension_object(&eo, &DecodingOptions::default())
            .unwrap();
        assert_eq!(decoded.data_type, settings);
    }
}

/// The definitions come from the server too: a long field name repeated for every element of an
/// array must not multiply the size of the value.
#[test]
fn field_names_count_in_the_decoded_memory() {
    let mut d = dictionary();
    let long = "n".repeat(100_000);
    let byte = |name: &str| vec![field(name, DataTypeId::Byte, -1, false)];
    d.add_structure(id(70), "Item", def(StructureType::Structure, 71, byte(&long)));
    d.add_structure(
        id(80),
        "List",
        def(
            StructureType::Structure,
            81,
            vec![field("Items", id(70), 1, false)],
        ),
    );
    let mut body = 1_000i32.to_le_bytes().to_vec();
    body.extend([0u8; 1_000]);
    let options = DecodingOptions {
        max_decoded_memory: 10_000_000,
        ..Default::default()
    };
    let e = d.decode_body(&id(80), &body, &options).unwrap_err();
    assert!(matches!(e, EncodingError::LimitExceeded { .. }), "{e}");
    // short names are not a problem
    d.add_structure(id(70), "Item", def(StructureType::Structure, 71, byte("Value")));
    assert!(d.decode_body(&id(80), &body, &options).is_ok());
}
