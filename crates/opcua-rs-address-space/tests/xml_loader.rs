//! Runtime UANodeSet loader: namespace remapping, values, structures, hostile input.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use opcua_rs_address_space::*;
use opcua_rs_types::*;

const CUSTOM: &str = include_str!("fixtures/custom.NodeSet2.xml");

fn loaded() -> (AddressSpace, NodesetLoadSummary) {
    let mut s = AddressSpace::new_standard().unwrap();
    // shift the indices so that remapping is exercised: pumps -> 2, other -> 3
    assert_eq!(s.register_namespace("urn:already-there"), 1);
    let summary = load_nodeset_xml(&mut s, CUSTOM).unwrap();
    (s, summary)
}

fn value(s: &AddressSpace, id: &NodeId) -> Variant {
    s.read(
        id,
        AttributeId::Value,
        None,
        &QualifiedName::default(),
        TimestampsToReturn::Neither,
        0.0,
        &AccessContext::default(),
    )
    .value
    .unwrap()
}

#[test]
fn loads_with_namespace_remapping() {
    let (s, summary) = loaded();
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    assert_eq!(summary.nodes_added, 14);
    assert_eq!(summary.namespace_indices, vec![2, 3]);
    assert_eq!(
        s.namespace_uris(),
        [
            "http://opcfoundation.org/UA/",
            "urn:already-there",
            "urn:opcua-rs:test:pumps",
            "urn:opcua-rs:test:other"
        ]
    );
    let ns_array = value(&s, &VariableId::Server_NamespaceArray.into());
    assert_eq!(ns_array.as_array().unwrap().values.len(), 4);

    let pump = NodeId::string(2, "Pump1");
    let n = s.find_node(&pump).unwrap();
    assert_eq!(n.browse_name, QualifiedName::new(2, "Pump1"));
    assert_eq!(n.display_name, LocalizedText::new("en", "Pump 1"));
    assert_eq!(n.type_definition().unwrap(), &NodeId::numeric(2, 1001));
    let ty = s.find_node(&NodeId::numeric(2, 1001)).unwrap();
    assert_eq!(ty.description.text.as_str(), "A pump & its motor");
    assert!(s.is_subtype_of(&NodeId::numeric(2, 1001), &ObjectTypeId::BaseObjectType.into()));

    // reachable from the standard tree
    let t = s
        .resolve_path(&ObjectId::RootFolder.into(), "/Objects/2:Pump1.2:Speed")
        .unwrap();
    assert_eq!(t, vec![NodeId::string(2, "Pump1.Speed")]);
    let misc = s.resolve_path(&pump, "<HasProperty>3:Misc").unwrap();
    assert_eq!(misc, vec![NodeId::numeric(3, 1)]);

    // attributes and values
    let speed = s
        .find_node(&NodeId::string(2, "Pump1.Speed"))
        .unwrap()
        .as_variable()
        .unwrap()
        .clone();
    assert_eq!(speed.access_level, AccessLevelType(3));
    assert_eq!(speed.minimum_sampling_interval, 100.0);
    assert_eq!(
        value(&s, &NodeId::string(2, "Pump1.Speed")),
        Variant::Double(12.5)
    );
    assert_eq!(
        value(&s, &NodeId::string(2, "Pump1.Limits")),
        Variant::from(vec![-5i32, 0, 100])
    );
    assert_eq!(
        s.find_node(&NodeId::string(2, "Pump1.Limits"))
            .unwrap()
            .as_variable()
            .unwrap()
            .array_dimensions,
        Some(vec![3])
    );
    assert_eq!(value(&s, &NodeId::string(2, "Pump1.Mode")), Variant::Int32(1));
    assert_eq!(
        value(&s, &NodeId::numeric(3, 1)),
        Variant::from(QualifiedName::new(3, "Other"))
    );
    assert_eq!(value(&s, &NodeId::numeric(3, 2)), Variant::from(pump.clone()));
    assert_eq!(s.find_node(&pump).unwrap().kind.node_class(), NodeClass::Object);
}

#[test]
fn custom_structures_and_enums() {
    let (mut s, _) = loaded();
    let dt = NodeId::numeric(2, 3001);
    let def = s
        .find_node(&dt)
        .unwrap()
        .as_data_type()
        .unwrap()
        .definition
        .clone()
        .unwrap();
    let def = def.inner_as::<StructureDefinition>().unwrap().clone();
    assert_eq!(def.structure_type, StructureType::StructureWithOptionalFields);
    assert_eq!(def.default_encoding_id, NodeId::numeric(2, 3002));
    assert_eq!(
        def.fields.as_ref().unwrap()[2].data_type,
        NodeId::numeric(2, 3000)
    );
    assert_eq!(s.binary_encoding_of(&dt), Some(&NodeId::numeric(2, 3002)));

    let mode = s
        .find_node(&NodeId::numeric(2, 3000))
        .unwrap()
        .as_data_type()
        .unwrap();
    let e = mode
        .definition
        .as_ref()
        .unwrap()
        .inner_as::<EnumDefinition>()
        .unwrap();
    assert_eq!(e.fields.as_ref().unwrap()[2].name.as_str(), "Manual");
    assert_eq!(
        s.builtin_type_of(&NodeId::numeric(2, 3000)),
        Some(VariantTypeId::Int32)
    );

    // the XML body was converted to the binary encoding of the custom structure
    let Variant::ExtensionObject(eo) = value(&s, &NodeId::string(2, "Pump1.Settings")) else {
        panic!()
    };
    assert_eq!(eo.type_id, NodeId::numeric(2, 3002));
    let ExtensionObjectBody::Binary(body) = &eo.body else {
        panic!("{eo:?}")
    };
    let mut expected = Vec::new();
    0u32.encode(&mut expected).unwrap(); // optional fields mask: Comment absent
    UaString::from("main <pump>").encode(&mut expected).unwrap();
    1500.5f64.encode(&mut expected).unwrap();
    2i32.encode(&mut expected).unwrap();
    Some(vec![1i32, 2]).encode(&mut expected).unwrap();
    LocalizedText::new("en", "Main").encode(&mut expected).unwrap();
    assert_eq!(body.as_bytes(), expected.as_slice());

    // writes are type checked against the custom data type
    let ctx = AccessContext::admin();
    let id = NodeId::string(2, "Pump1.Speed");
    assert_eq!(
        s.write(&id, AttributeId::Value, None, &DataValue::new(1.0f64), &ctx),
        StatusCode::GOOD
    );
    assert_eq!(
        s.write(&id, AttributeId::Value, None, &DataValue::new("x"), &ctx),
        StatusCode::BAD_TYPE_MISMATCH
    );

    // method arguments in a custom namespace
    let args = s.method_arguments(&NodeId::numeric(2, 7001), "InputArguments");
    assert_eq!(args.len(), 1);
    assert_eq!(args[0].name.as_str(), "Speed");
    assert_eq!(args[0].data_type, DataTypeId::Double);
    assert_eq!(args[0].description.text.as_str(), "Target speed");
    assert_eq!(
        s.method_handler(&NodeId::string(2, "Pump1"), &NodeId::numeric(2, 7001))
            .err(),
        Some(StatusCode::BAD_NOT_IMPLEMENTED)
    );
}

#[test]
fn reloading_is_rejected_without_changes() {
    let (mut s, _) = loaded();
    let before = s.node_count();
    let err = load_nodeset_xml(&mut s, CUSTOM).unwrap_err();
    assert!(matches!(err, AddressSpaceError::NodeIdExists(_)), "{err}");
    assert_eq!(s.node_count(), before);
}

fn try_load(xml: &str, opts: &XmlLoadOptions) -> Result<NodesetLoadSummary, AddressSpaceError> {
    let mut s = AddressSpace::new_standard().unwrap();
    load_nodeset_xml_with_options(&mut s, xml, opts)
}

#[test]
fn hostile_documents() {
    let d = XmlLoadOptions::default();
    // billion laughs: DOCTYPE rejected before any expansion
    let laughs = r#"<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
 <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
]>
<UANodeSet><UAObject NodeId="ns=1;i=1" BrowseName="&lol3;"/></UANodeSet>"#;
    assert!(matches!(try_load(laughs, &d), Err(AddressSpaceError::Xml(_))));
    // external entity
    let xxe = r#"<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><UANodeSet>&e;</UANodeSet>"#;
    assert!(try_load(xxe, &d).is_err());
    // undeclared entity
    assert!(try_load("<UANodeSet>&e;</UANodeSet>", &d).is_err());
    // size limit
    let small = XmlLoadOptions {
        max_file_size: 1024,
        ..Default::default()
    };
    assert!(matches!(
        try_load(CUSTOM, &small),
        Err(AddressSpaceError::LimitExceeded(_))
    ));
    // node count limit
    let few = XmlLoadOptions {
        max_nodes: 3,
        ..Default::default()
    };
    assert!(matches!(
        try_load(CUSTOM, &few),
        Err(AddressSpaceError::LimitExceeded(_))
    ));
    // deep nesting
    let deep = format!(
        "<UANodeSet>{}{}</UANodeSet>",
        "<a>".repeat(10_000),
        "</a>".repeat(10_000)
    );
    assert!(matches!(
        try_load(&deep, &d),
        Err(AddressSpaceError::LimitExceeded(_))
    ));
    // huge number of elements
    let many = XmlLoadOptions {
        max_elements: 1000,
        ..Default::default()
    };
    let wide = format!("<UANodeSet>{}</UANodeSet>", "<x/>".repeat(5000));
    assert!(matches!(
        try_load(&wide, &many),
        Err(AddressSpaceError::LimitExceeded(_))
    ));
    // malformed / wrong root / undeclared namespace index
    assert!(try_load("<UANodeSet><UAObject></UANodeSet>", &d).is_err());
    assert!(try_load("<Other/>", &d).is_err());
    assert!(
        try_load(
            r#"<UANodeSet><UAObject NodeId="ns=5;i=1" BrowseName="X"/></UANodeSet>"#,
            &d
        )
        .is_err()
    );
    assert!(try_load(r#"<UANodeSet><UAObject BrowseName="X"/></UANodeSet>"#, &d).is_err());
    // deeply nested values are bounded too
    let nested = format!(
        r#"<UANodeSet><NamespaceUris><Uri>urn:x</Uri></NamespaceUris><UAVariable NodeId="ns=1;i=1" BrowseName="1:V"><Value>{}<Int32>1</Int32>{}</Value></UAVariable></UANodeSet>"#,
        "<Variant><Value>".repeat(20),
        "</Value></Variant>".repeat(20)
    );
    let r = try_load(&nested, &d).unwrap();
    assert_eq!(r.warnings.len(), 1, "value ignored with a warning");
    let strict = XmlLoadOptions {
        strict_values: true,
        ..Default::default()
    };
    assert!(try_load(&nested, &strict).is_err());
}
