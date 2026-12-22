//! Namespace 0 content.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use opcua_rs_address_space::*;
use opcua_rs_types::*;

fn space() -> AddressSpace {
    AddressSpace::new_standard().unwrap()
}

#[test]
fn node_count_matches_nodeset() {
    let s = space();
    let xml = include_str!("../../../schemas/Opc.Ua.NodeSet2.xml");
    let expected = [
        "<UAObject ",
        "<UAVariable ",
        "<UAMethod ",
        "<UAObjectType ",
        "<UAVariableType ",
        "<UADataType ",
        "<UAReferenceType ",
        "<UAView ",
    ]
    .iter()
    .map(|t| xml.matches(t).count())
    .sum::<usize>();
    println!("ns0: {} nodes (NodeSet2: {expected})", s.node_count());
    assert_eq!(s.node_count(), expected);
    assert!(s.node_count() > 5000);
    assert_eq!(s.namespace_uris(), ["http://opcfoundation.org/UA/"]);
}

#[test]
fn well_known_nodes() {
    let s = space();
    let check = |id: NodeId, class: NodeClass, name: &str| {
        let n = s.find_node(&id).unwrap_or_else(|| panic!("{id} missing"));
        assert_eq!(n.node_class(), class, "{id}");
        assert_eq!(n.browse_name, QualifiedName::new(0, name), "{id}");
        assert_eq!(n.display_name.text.as_str(), name);
    };
    check(ObjectId::RootFolder.into(), NodeClass::Object, "Root");
    check(ObjectId::ObjectsFolder.into(), NodeClass::Object, "Objects");
    check(ObjectId::TypesFolder.into(), NodeClass::Object, "Types");
    check(ObjectId::Server.into(), NodeClass::Object, "Server");
    check(
        VariableId::Server_ServerStatus.into(),
        NodeClass::Variable,
        "ServerStatus",
    );
    check(
        VariableId::Server_NamespaceArray.into(),
        NodeClass::Variable,
        "NamespaceArray",
    );
    check(
        DataTypeId::BaseDataType.into(),
        NodeClass::DataType,
        "BaseDataType",
    );
    check(DataTypeId::Int32.into(), NodeClass::DataType, "Int32");
    check(
        ReferenceTypeId::HierarchicalReferences.into(),
        NodeClass::ReferenceType,
        "HierarchicalReferences",
    );
    check(
        ObjectTypeId::FolderType.into(),
        NodeClass::ObjectType,
        "FolderType",
    );
    check(
        VariableTypeId::BaseDataVariableType.into(),
        NodeClass::VariableType,
        "BaseDataVariableType",
    );
    check(
        MethodId::Server_GetMonitoredItems.into(),
        NodeClass::Method,
        "GetMonitoredItems",
    );

    let status = s.find_node(&VariableId::Server_ServerStatus.into()).unwrap();
    let v = status.as_variable().unwrap();
    assert_eq!(v.data_type, DataTypeId::ServerStatusDataType);
    assert_eq!(
        status.type_definition().unwrap(),
        &VariableTypeId::ServerStatusType.node_id()
    );

    let organizes = s.find_node(&ReferenceTypeId::Organizes.into()).unwrap();
    let rt = organizes.as_reference_type().unwrap();
    assert_eq!(rt.inverse_name.as_ref().unwrap().text.as_str(), "OrganizedBy");
    assert!(!rt.symmetric);
    assert!(
        s.find_node(&ReferenceTypeId::References.into())
            .unwrap()
            .as_reference_type()
            .unwrap()
            .is_abstract
    );
}

#[test]
fn type_hierarchy() {
    let s = space();
    let sub = |a: NodeId, b: NodeId| s.is_subtype_of(&a, &b);
    assert!(sub(DataTypeId::Int32.into(), DataTypeId::Number.into()));
    assert!(sub(DataTypeId::Int32.into(), DataTypeId::BaseDataType.into()));
    assert!(sub(DataTypeId::Duration.into(), DataTypeId::Double.into()));
    assert!(!sub(DataTypeId::Double.into(), DataTypeId::Int32.into()));
    assert!(sub(
        ReferenceTypeId::Organizes.into(),
        ReferenceTypeId::HierarchicalReferences.into()
    ));
    assert!(sub(
        ReferenceTypeId::HasProperty.into(),
        ReferenceTypeId::Aggregates.into()
    ));
    assert!(!sub(
        ReferenceTypeId::HasTypeDefinition.into(),
        ReferenceTypeId::HierarchicalReferences.into()
    ));
    assert!(sub(
        ObjectTypeId::FolderType.into(),
        ObjectTypeId::BaseObjectType.into()
    ));
    assert!(sub(
        VariableTypeId::PropertyType.into(),
        VariableTypeId::BaseVariableType.into()
    ));
    assert!(sub(
        DataTypeId::ServerState.into(),
        DataTypeId::Enumeration.into()
    ));
    assert_eq!(
        s.builtin_type_of(&DataTypeId::UtcTime.into()),
        Some(VariantTypeId::DateTime)
    );
    assert_eq!(
        s.builtin_type_of(&DataTypeId::ServerState.into()),
        Some(VariantTypeId::Int32)
    );
    assert_eq!(
        s.builtin_type_of(&DataTypeId::Argument.into()),
        Some(VariantTypeId::ExtensionObject)
    );
}

#[test]
fn method_arguments_are_decoded() {
    let s = space();
    let args = s.method_arguments(&MethodId::Server_GetMonitoredItems.into(), "InputArguments");
    assert_eq!(args.len(), 1);
    assert_eq!(args[0].name.as_str(), "SubscriptionId");
    assert_eq!(args[0].data_type, DataTypeId::UInt32);
    assert_eq!(args[0].value_rank, -1);
    let out = s.method_arguments(&MethodId::Server_GetMonitoredItems.into(), "OutputArguments");
    assert_eq!(
        out.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(),
        ["ServerHandles", "ClientHandles"]
    );
    assert_eq!(out[0].value_rank, 1);

    // raw value: array of decoded extension objects
    let id = s
        .find_child(
            &MethodId::Server_GetMonitoredItems.into(),
            &QualifiedName::new(0, "InputArguments"),
        )
        .unwrap()
        .clone();
    let dv = s.read(
        &id,
        AttributeId::Value,
        None,
        &QualifiedName::default(),
        TimestampsToReturn::Neither,
        0.0,
        &AccessContext::default(),
    );
    let Some(Variant::Array(a)) = dv.value else {
        panic!("{dv:?}")
    };
    let ArrayValues::ExtensionObject(list) = &a.values else {
        panic!()
    };
    assert!(list[0].inner_as::<Argument>().is_some());
}

#[test]
fn enum_values_and_definitions() {
    let s = space();
    // ServerState has an EnumStrings or EnumValues property, and a definition
    let dt = s
        .find_node(&DataTypeId::ServerState.into())
        .unwrap()
        .as_data_type()
        .unwrap();
    let def = dt
        .definition
        .as_ref()
        .unwrap()
        .inner_as::<EnumDefinition>()
        .unwrap();
    let fields = def.fields.as_ref().unwrap();
    assert_eq!(fields[0].name.as_str(), "Running");
    assert_eq!(fields[0].value, 0);

    // structure definitions include inherited fields
    let dt = s
        .find_node(&DataTypeId::UserNameIdentityToken.into())
        .unwrap()
        .as_data_type()
        .unwrap();
    let def = dt
        .definition
        .as_ref()
        .unwrap()
        .inner_as::<StructureDefinition>()
        .unwrap();
    let names: Vec<_> = def
        .fields
        .as_ref()
        .unwrap()
        .iter()
        .map(|f| f.name.as_str().to_owned())
        .collect();
    assert_eq!(names, ["PolicyId", "UserName", "Password", "EncryptionAlgorithm"]);
    assert_eq!(
        def.default_encoding_id,
        ObjectId::UserNameIdentityToken_Encoding_DefaultBinary
    );
    assert_eq!(def.base_data_type, DataTypeId::UserIdentityToken);

    // EnumValues property (array of EnumValueType)
    let id = s
        .find_child(
            &DataTypeId::NamingRuleType.into(),
            &QualifiedName::new(0, "EnumValues"),
        )
        .unwrap();
    let v = s.current_value(id).unwrap().value.unwrap();
    let Variant::Array(a) = v else { panic!() };
    let ArrayValues::ExtensionObject(list) = &a.values else {
        panic!()
    };
    let first = list[0].inner_as::<EnumValueType>().unwrap();
    assert_eq!(first.value, 1);
    assert_eq!(first.display_name.text.as_str(), "Mandatory");

    // DataTypeDefinition attribute
    let dv = s.read(
        &DataTypeId::Argument.into(),
        AttributeId::DataTypeDefinition,
        None,
        &QualifiedName::default(),
        TimestampsToReturn::Neither,
        0.0,
        &AccessContext::default(),
    );
    assert!(matches!(dv.value, Some(Variant::ExtensionObject(_))), "{dv:?}");
}

#[test]
fn snapshot_roundtrip() {
    let s = space();
    let bytes = s.to_snapshot().unwrap();
    let s2 = AddressSpace::from_snapshot(&bytes).unwrap();
    assert_eq!(s2.node_count(), s.node_count());
    assert_eq!(s2.to_snapshot().unwrap(), bytes);
    assert!(AddressSpace::from_snapshot(b"garbage").is_err());
    assert!(AddressSpace::from_snapshot(&bytes[..bytes.len() / 2]).is_err());
}
