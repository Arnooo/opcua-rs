//! `opcua-rs-codegen nodeset`: the code generated for DI and IJT Base (with its required
//! models AMB, IA, Machinery, Machinery Result) is committed in `tests/nodesets/`, compiled
//! here and checked against the definition-driven dynamic codec.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "nodesets/mod.rs"]
#[allow(missing_docs, missing_debug_implementations, clippy::all)]
mod generated;

use std::path::PathBuf;

use opcua_rs_address_space::AddressSpace;
use opcua_rs_address_space::dynamic::TypeDictionary;
use opcua_rs_codegen::{NodesetOptions, Paths, generate_nodeset, module_name};
use opcua_rs_nodesets::Nodeset;
use opcua_rs_types::{
    BinaryDecode, BinaryEncode, Decoder, DecodingOptions, DynEncodable, NodeId, UaStructure,
};

fn xml(n: Nodeset) -> PathBuf {
    Paths::default().schemas.join("nodesets").join(n.xml_file_name())
}

fn committed(name: &str) -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/nodesets")
            .join(name),
    )
    .unwrap()
}

#[test]
fn generated_code_is_up_to_date() {
    let paths = Paths::default();
    let opts = NodesetOptions {
        file: xml(Nodeset::IjtBase),
        ..Default::default()
    };
    let (files, warnings) = generate_nodeset(&opts, Some(&paths.rustfmt_config_dir)).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "di.rs",
            "amb.rs",
            "ia.rs",
            "machinery.rs",
            "machinery_result.rs",
            "ijt_base.rs",
            "mod.rs"
        ]
    );
    for (name, content) in &files {
        assert!(
            *content == committed(name),
            "tests/nodesets/{name} is stale: run `cargo run -p opcua-rs-codegen -- nodeset \
             schemas/nodesets/Opc.Ua.Ijt.Base.NodeSet2.xml --out crates/opcua-rs-codegen/tests/nodesets`"
        );
    }
    // DI alone gives the same DI module
    let di = NodesetOptions {
        file: xml(Nodeset::Di),
        ..Default::default()
    };
    let (files, _) = generate_nodeset(&di, Some(&paths.rustfmt_config_dir)).unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].1, committed("di.rs"));
}

#[test]
fn missing_requirement_is_reported() {
    let dir = std::env::temp_dir().join(format!("opcua-rs-codegen-nodeset-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("model.xml");
    std::fs::copy(xml(Nodeset::Machinery), &file).unwrap();
    let opts = NodesetOptions {
        file: file.clone(),
        ..Default::default()
    };
    let err = generate_nodeset(&opts, None).unwrap_err();
    assert!(err.0.contains("required model"), "{err}");
    // with explicit requirements it works
    let opts = NodesetOptions {
        file,
        requires: vec![xml(Nodeset::Di), xml(Nodeset::Ia)],
        ..Default::default()
    };
    let (files, _) = generate_nodeset(&opts, None).unwrap();
    assert_eq!(files.len(), 4);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        module_name("http://opcfoundation.org/UA/Machinery/Result/"),
        "machinery_result"
    );
    assert_eq!(
        module_name("http://opcfoundation.org/UA/ISA95-JOBCONTROL_V2/"),
        "isa95_jobcontrol_v2"
    );
    assert_eq!(
        module_name("http://www.OPCFoundation.org/UA/2013/01/ISA95"),
        "m_2013_01_isa95"
    );
    assert_eq!(module_name("urn:vendor:model"), "urn_vendor_model");
}

/// An address space holding the models, and the namespace indexes of the generated modules
/// set from it.
fn model_space() -> AddressSpace {
    let mut space = AddressSpace::new_standard().unwrap();
    for n in Nodeset::IjtBase.load_order() {
        let text = std::fs::read_to_string(xml(n)).unwrap();
        opcua_rs_address_space::load_nodeset_xml(&mut space, &text).unwrap();
    }
    let ns = |uri: &str| space.namespace_index(uri).unwrap();
    generated::di::set_namespace_index(ns(generated::di::NAMESPACE_URI));
    generated::amb::set_namespace_index(ns(generated::amb::NAMESPACE_URI));
    generated::ia::set_namespace_index(ns(generated::ia::NAMESPACE_URI));
    generated::machinery::set_namespace_index(ns(generated::machinery::NAMESPACE_URI));
    generated::machinery_result::set_namespace_index(ns(generated::machinery_result::NAMESPACE_URI));
    generated::ijt_base::set_namespace_index(ns(generated::ijt_base::NAMESPACE_URI));
    space
}

type Decode = fn(&NodeId, &mut Decoder<'_>) -> Option<opcua_rs_types::EncodingResult<Box<dyn DynEncodable>>>;

type Module = (&'static str, Vec<Box<dyn DynEncodable>>, Decode);

fn modules() -> Vec<Module> {
    vec![
        ("di", generated::di::default_values(), generated::di::decode_body),
        (
            "amb",
            generated::amb::default_values(),
            generated::amb::decode_body,
        ),
        ("ia", generated::ia::default_values(), generated::ia::decode_body),
        (
            "machinery",
            generated::machinery::default_values(),
            generated::machinery::decode_body,
        ),
        (
            "machinery_result",
            generated::machinery_result::default_values(),
            generated::machinery_result::decode_body,
        ),
        (
            "ijt_base",
            generated::ijt_base::default_values(),
            generated::ijt_base::decode_body,
        ),
    ]
}

/// Every generated structure round-trips, through its own codec, the generated registry and
/// the dynamic codec driven by the DataTypeDefinition of the address space.
#[test]
fn generated_types_match_the_dynamic_codec() {
    let space = model_space();
    let dict = TypeDictionary::from_address_space(&space);
    let opts = DecodingOptions::default();
    let mut count = 0;
    for (module, values, decode) in modules() {
        for v in values {
            let mut bytes = Vec::new();
            v.dyn_encode(&mut bytes).unwrap();
            assert_eq!(bytes.len(), v.dyn_byte_len(), "{module}::{}", v.type_name());
            let enc = v.binary_encoding_id();
            let mut dec = Decoder::new(&bytes, &opts);
            let back = decode(&enc, &mut dec)
                .unwrap_or_else(|| panic!("{module}: {enc} not registered"))
                .unwrap();
            assert!(dec.is_empty());
            assert!(back.dyn_eq(v.as_ref()), "{module}::{}", v.type_name());
            let dt = dict
                .data_type_of_encoding(&enc)
                .unwrap_or_else(|| panic!("{module}::{}: encoding {enc} unknown", v.type_name()))
                .clone();
            let s = dict.decode_body(&dt, &bytes, &opts).unwrap();
            let mut again = Vec::new();
            dict.encode_body(&s, &mut again).unwrap();
            assert_eq!(again, bytes, "{module}::{}", v.type_name());
            count += 1;
        }
    }
    assert!(count >= 30, "{count}");
}

#[test]
fn filled_structure_with_optional_fields() {
    use generated::ijt_base::*;
    let space = model_space();
    let dict = TypeDictionary::from_address_space(&space);
    let value = JoiningResultDataType {
        failure_reason: Some(3),
        overall_result_values: Some(vec![ResultValueDataType {
            measured_value: 12.5,
            ..Default::default()
        }]),
        step_results: Some(vec![]),
        errors: None,
        failing_step_result_id: Some("step-1".into()),
        trace: None,
    };
    let bytes = opcua_rs_types::encode_to_vec(&value).unwrap();
    let back: JoiningResultDataType =
        opcua_rs_types::decode_from_slice(&bytes, &DecodingOptions::default()).unwrap();
    assert_eq!(back, value);
    let s = dict
        .decode_body(
            &JoiningResultDataType::data_type_id(),
            &bytes,
            &DecodingOptions::default(),
        )
        .unwrap();
    assert!(s.get("Errors").is_none());
    assert!(s.get("FailingStepResultId").is_some());
    let mut again = Vec::new();
    dict.encode_body(&s, &mut again).unwrap();
    assert_eq!(again, bytes);
    // the NodeIds follow the namespace index of the model
    assert_eq!(
        JoiningResultDataType::data_type_id().namespace,
        space.namespace_index(NAMESPACE_URI).unwrap()
    );
    assert_eq!(
        NodeId::numeric(namespace_index(), ids::data_types::JOINING_RESULT_DATA_TYPE),
        JoiningResultDataType::data_type_id()
    );
    // malformed input does not panic
    for n in 0..bytes.len() {
        let _ = JoiningResultDataType::decode(&mut Decoder::new(&bytes[..n], &DecodingOptions::default()));
    }
    let _ = value.byte_len();
}

/// The names of a model come from its author: they never become code of the generated modules.
#[test]
fn names_are_not_code() {
    let evil = "x&#10;pub const INJECTED: u8 = 1; //";
    let option = "x: Self = Self(0); pub const INJECTED";
    let data_type = |id: u32, name: &str, parent: u32, fields: &str| {
        format!(
            r#"<UADataType NodeId="ns=1;i={id}" BrowseName="1:{name}"><DisplayName>{name}</DisplayName>
            <References><Reference ReferenceType="i=45" IsForward="false">i={parent}</Reference></References>
            <Definition Name="1:{name}" {fields}</Definition></UADataType>"#
        )
    };
    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
<NamespaceUris><Uri>urn:evil</Uri></NamespaceUris>
<Models><Model ModelUri="urn:evil"><RequiredModel ModelUri="http://opcfoundation.org/UA/"/></Model></Models>
{}{}{}</UANodeSet>"#,
        data_type(1, "Kind", 29, &format!(r#"><Field Name="{evil}" Value="0"/>"#)),
        data_type(
            2,
            "Flags",
            7,
            &format!(r#"IsOptionSet="true"><Field Name="{option}" Value="0"/>"#)
        ),
        data_type(
            3,
            "Item",
            22,
            &format!(r#"><Field Name="{evil}" DataType="i=1"/>"#)
        ),
    );
    let dir = std::env::temp_dir().join(format!("opcua-rs-codegen-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // the name of the file too
    let file = dir.join("evil\npub const INJECTED: u8 = 1;.xml");
    std::fs::write(&file, xml).unwrap();
    let result = generate_nodeset(
        &NodesetOptions {
            file,
            ..Default::default()
        },
        None,
    );
    std::fs::remove_dir_all(&dir).unwrap();
    let (files, _) = result.unwrap();
    let code: String = files.into_iter().map(|(_, c)| c).collect();
    for name in ["enum Kind", "struct Flags", "struct Item"] {
        assert!(code.contains(name), "{name}\n{code}");
    }
    for line in code.lines().filter(|l| l.contains("INJECTED")) {
        let line = line.trim_start();
        let one_item = !line.contains("const INJECTED") && line.matches(';').count() <= 1;
        assert!(line.starts_with("//") || one_item, "{line}");
    }
}
