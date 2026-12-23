//! Type instantiation (`instantiate_object` / `instantiate_variable`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use opcua_rs_address_space::*;
use opcua_rs_types::*;

fn objects() -> NodeId {
    ObjectId::ObjectsFolder.into()
}

fn child(s: &AddressSpace, parent: &NodeId, ns: u16, name: &str) -> Option<NodeId> {
    s.find_child(parent, &QualifiedName::new(ns, name)).cloned()
}

fn value(s: &AddressSpace, id: &NodeId) -> Option<Variant> {
    s.current_value(id).and_then(|v| v.value)
}

#[test]
fn analog_item_with_mandatory_eu_range() {
    let mut s = AddressSpace::new_standard().unwrap();
    let ns = s.register_namespace("urn:test");
    let t = s
        .instantiate_variable(
            &VariableTypeId::AnalogItemType.into(),
            InstantiateOptions {
                browse_name: QualifiedName::new(ns, "Temperature"),
                organized_by: Some(objects()),
                data_type: Some(DataTypeId::Double.into()),
                value: Some(VariableValue::Static(DataValue::new(21.5f64))),
                access_level: Some(AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(t.namespace, ns);
    let n = s.find_node(&t).unwrap();
    assert_eq!(n.node_class(), NodeClass::Variable);
    assert_eq!(
        n.type_definition(),
        Some(&VariableTypeId::AnalogItemType.node_id())
    );
    let eu = child(&s, &t, 0, "EURange").expect("EURange is mandatory");
    assert_eq!(
        s.find_node(&eu).unwrap().type_definition(),
        Some(&VariableTypeId::PropertyType.node_id())
    );
    assert_eq!(
        s.find_node(&eu).unwrap().as_variable().unwrap().data_type,
        DataTypeId::Range.node_id()
    );
    assert!(child(&s, &t, 0, "EngineeringUnits").is_none(), "optional");
    assert!(
        s.modelling_rule(&eu).is_none(),
        "instances have no modelling rule"
    );
    // the value is writable as requested
    let st = s.write(
        &t,
        AttributeId::Value,
        None,
        &DataValue::new(22.0f64),
        &AccessContext::anonymous(),
    );
    assert!(st.is_good(), "{st}");

    // with an optional child
    let t2 = s
        .instantiate_variable(
            &VariableTypeId::AnalogItemType.into(),
            InstantiateOptions {
                browse_name: QualifiedName::new(ns, "Pressure"),
                organized_by: Some(objects()),
                optionals: vec!["EngineeringUnits".into()],
                ..Default::default()
            },
        )
        .unwrap();
    assert!(child(&s, &t2, 0, "EngineeringUnits").is_some());
    assert!(child(&s, &t2, 0, "InstrumentRange").is_none());
}

#[test]
fn standard_server_status_variable_type() {
    let mut s = AddressSpace::new_standard().unwrap();
    let ns = s.register_namespace("urn:test");
    let st = s
        .instantiate_variable(
            &VariableTypeId::ServerStatusType.into(),
            InstantiateOptions {
                browse_name: QualifiedName::new(ns, "Status"),
                organized_by: Some(objects()),
                node_id_strategy: NodeIdStrategy::BrowsePath,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(st, NodeId::string(ns, "Status"));
    let build = child(&s, &st, 0, "BuildInfo").unwrap();
    assert_eq!(build, NodeId::string(ns, "Status-BuildInfo"));
    let product = child(&s, &build, 0, "ProductName").unwrap();
    assert_eq!(product, NodeId::string(ns, "Status-BuildInfo-ProductName"));
    for c in [
        "StartTime",
        "CurrentTime",
        "State",
        "SecondsTillShutdown",
        "ShutdownReason",
    ] {
        assert!(child(&s, &st, 0, c).is_some(), "{c}");
    }
}

/// A custom object type hierarchy with mandatory, optional and placeholder declarations,
/// a method, nested objects and a non-hierarchical reference between declarations.
fn boiler_model(s: &mut AddressSpace) -> (u16, NodeId, NodeId) {
    let ns = s.register_namespace("urn:boiler");
    let mut n = s.namespace(ns);
    let pipe_type = n.add_object_type("PipeType", None, false).unwrap();
    let diameter = n
        .add_variable(VariableOptions {
            browse_name: "Diameter".into(),
            property_of: Some(pipe_type.clone()),
            data_type: DataTypeId::Double.into(),
            value: VariableValue::Static(DataValue::new(0.25f64)),
            ..Default::default()
        })
        .unwrap();
    let material = n
        .add_variable(VariableOptions {
            browse_name: "Material".into(),
            property_of: Some(pipe_type.clone()),
            data_type: DataTypeId::String.into(),
            ..Default::default()
        })
        .unwrap();

    let boiler_type = n.add_object_type("BoilerType", None, false).unwrap();
    let pipe = n
        .add_object(ObjectOptions {
            browse_name: "Pipe".into(),
            component_of: Some(boiler_type.clone()),
            type_definition: Some(pipe_type.clone()),
            ..Default::default()
        })
        .unwrap();
    let pressure = n
        .add_variable(VariableOptions {
            browse_name: "Pressure".into(),
            component_of: Some(boiler_type.clone()),
            data_type: DataTypeId::Double.into(),
            ..Default::default()
        })
        .unwrap();
    let alarm = n
        .add_variable(VariableOptions {
            browse_name: "Alarm".into(),
            component_of: Some(boiler_type.clone()),
            data_type: DataTypeId::Boolean.into(),
            ..Default::default()
        })
        .unwrap();
    let slot = n
        .add_object(ObjectOptions {
            browse_name: "<Slot>".into(),
            component_of: Some(boiler_type.clone()),
            ..Default::default()
        })
        .unwrap();
    let start = n
        .add_method(MethodOptions {
            browse_name: "Start".into(),
            component_of: boiler_type.clone(),
            input_arguments: vec![Argument {
                name: "Level".into(),
                data_type: DataTypeId::Int32.into(),
                value_rank: -1,
                ..Default::default()
            }],
            handler: Arc::new(|ctx, args| Ok(vec![Variant::from(ctx.object_id.clone()), args[0].clone()])),
            ..Default::default()
        })
        .unwrap();
    let super_type = n
        .add_object_type("SuperBoilerType", Some(&boiler_type), false)
        .unwrap();
    let extra = n
        .add_variable(VariableOptions {
            browse_name: "Extra".into(),
            component_of: Some(super_type.clone()),
            data_type: DataTypeId::Int32.into(),
            ..Default::default()
        })
        .unwrap();
    // override of the optional Pressure as mandatory
    let pressure2 = n
        .add_variable(VariableOptions {
            browse_name: "Pressure".into(),
            component_of: Some(super_type.clone()),
            data_type: DataTypeId::Double.into(),
            value: VariableValue::Static(DataValue::new(1.0f64)),
            ..Default::default()
        })
        .unwrap();
    use ModellingRule as M;
    for (id, rule) in [
        (&diameter, M::Mandatory),
        (&material, M::Optional),
        (&pipe, M::Mandatory),
        (&pressure, M::Optional),
        (&alarm, M::Mandatory),
        (&slot, M::OptionalPlaceholder),
        (&extra, M::Mandatory),
        (&pressure2, M::Mandatory),
    ] {
        s.set_modelling_rule(id, Some(rule)).unwrap();
    }
    assert_eq!(s.modelling_rule(&start), Some(M::Mandatory)); // add_method on a type
    // Pipe -HasCause-> Alarm, between declarations
    s.add_reference(&pipe, &ReferenceTypeId::HasCause.into(), &alarm, true)
        .unwrap();
    (ns, boiler_type, super_type)
}

#[test]
fn custom_object_type_hierarchy() {
    let mut s = AddressSpace::new_standard().unwrap();
    let (ns, boiler_type, super_type) = boiler_model(&mut s);
    let before = s.node_count();
    let b = s
        .instantiate_object(
            &super_type,
            InstantiateOptions {
                browse_name: QualifiedName::new(ns, "Boiler1"),
                organized_by: Some(objects()),
                node_id_strategy: NodeIdStrategy::BrowsePath,
                optionals: vec!["Pipe.Material".into()],
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(b, NodeId::string(ns, "Boiler1"));
    // Boiler1, Pipe, Diameter, Material, Pressure, Alarm, Start, InputArguments, Extra
    assert_eq!(s.node_count() - before, 9);
    let pipe = child(&s, &b, ns, "Pipe").unwrap();
    assert_eq!(pipe, NodeId::string(ns, "Boiler1-Pipe"));
    let pipe_type = s.find_node(&pipe).unwrap().type_definition().cloned().unwrap();
    assert_eq!(
        s.find_node(&pipe_type).unwrap().browse_name.name.as_str(),
        "PipeType"
    );
    let diameter = child(&s, &pipe, ns, "Diameter").unwrap();
    assert_eq!(diameter, NodeId::string(ns, "Boiler1-Pipe-Diameter"));
    assert_eq!(
        value(&s, &diameter),
        Some(Variant::Double(0.25)),
        "default value copied"
    );
    assert!(child(&s, &pipe, ns, "Material").is_some(), "requested optional");
    let pressure = child(&s, &b, ns, "Pressure").unwrap();
    assert_eq!(
        value(&s, &pressure),
        Some(Variant::Double(1.0)),
        "most derived declaration"
    );
    assert!(child(&s, &b, ns, "Extra").is_some());
    assert!(
        child(&s, &b, ns, "<Slot>").is_none(),
        "placeholders are not instantiated"
    );
    // the non-hierarchical reference now links the copies
    let alarm = child(&s, &b, ns, "Alarm").unwrap();
    let pipe_node = s.find_node(&pipe).unwrap();
    assert!(
        pipe_node
            .forward_targets(ReferenceTypeId::HasCause.into())
            .any(|t| *t == alarm)
    );
    // the method is copied (with its arguments) and served by the handler of the type
    let start = child(&s, &b, ns, "Start").unwrap();
    assert!(child(&s, &start, 0, "InputArguments").is_some());
    let (h, inputs, _) = s.method_handler(&b, &start).unwrap();
    assert_eq!(inputs.len(), 1);
    let out = h(
        &MethodContext::new(b.clone(), start.clone(), &AccessContext::anonymous()),
        vec![Variant::Int32(3)],
    )
    .unwrap();
    assert_eq!(out, vec![Variant::from(b.clone()), Variant::Int32(3)]);
    // a handler can be bound on the instance
    s.bind_method(&start, Arc::new(|_, _| Ok(vec![Variant::Boolean(true)])))
        .unwrap();
    let (h, _, _) = s.method_handler(&b, &start).unwrap();
    assert_eq!(
        h(&MethodContext::default(), vec![]).unwrap(),
        vec![Variant::Boolean(true)]
    );

    // the base type gives a smaller instance (no Extra, no Pressure: optional there)
    let b2 = s
        .instantiate_object(
            &boiler_type,
            InstantiateOptions {
                browse_name: QualifiedName::new(ns, "Boiler2"),
                component_of: Some(objects()),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(matches!(b2.identifier, Identifier::Numeric(_)));
    assert!(child(&s, &b2, ns, "Pressure").is_none());
    assert!(child(&s, &b2, ns, "Extra").is_none());
    let pipe2 = child(&s, &b2, ns, "Pipe").unwrap();
    assert!(child(&s, &pipe2, ns, "Material").is_none());

    // all optionals
    let b3 = s
        .instantiate_object(
            &boiler_type,
            InstantiateOptions {
                browse_name: QualifiedName::new(ns, "Boiler3"),
                organized_by: Some(objects()),
                all_optionals: true,
                copy_modelling_rules: true,
                ..Default::default()
            },
        )
        .unwrap();
    let p3 = child(&s, &b3, ns, "Pressure").unwrap();
    assert_eq!(s.modelling_rule(&p3), Some(ModellingRule::Optional));
}

#[test]
fn instantiation_errors_leave_the_address_space_unchanged() {
    let mut s = AddressSpace::new_standard().unwrap();
    let (ns, boiler_type, _) = boiler_model(&mut s);
    let before = s.node_count();
    // abstract type
    let e = s
        .instantiate_object(
            &ObjectTypeId::BaseEventType.into(),
            InstantiateOptions {
                browse_name: QualifiedName::new(ns, "X"),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(matches!(e, AddressSpaceError::InvalidArgument(_)), "{e}");
    // wrong node class
    let e = s
        .instantiate_object(
            &VariableTypeId::PropertyType.into(),
            InstantiateOptions {
                browse_name: QualifiedName::new(ns, "X"),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(matches!(e, AddressSpaceError::InvalidNodeClass(_)));
    // empty browse name, unknown parent, two parents
    assert!(
        s.instantiate_object(&boiler_type, InstantiateOptions::default())
            .is_err()
    );
    let e = s
        .instantiate_object(
            &boiler_type,
            InstantiateOptions {
                browse_name: QualifiedName::new(ns, "X"),
                organized_by: Some(NodeId::numeric(ns, 999_999)),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(matches!(e, AddressSpaceError::NodeNotFound(_)));
    let e = s
        .instantiate_object(
            &boiler_type,
            InstantiateOptions {
                browse_name: QualifiedName::new(ns, "X"),
                organized_by: Some(objects()),
                component_of: Some(objects()),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(matches!(e, AddressSpaceError::InvalidArgument(_)));
    // a child id collides: nothing is created
    s.namespace(ns)
        .add_object(ObjectOptions {
            node_id: Some(NodeId::string(ns, "B-Pipe")),
            browse_name: "Taken".into(),
            organized_by: Some(objects()),
            ..Default::default()
        })
        .unwrap();
    let before_collision = s.node_count();
    assert_eq!(before_collision, before + 1);
    let e = s
        .instantiate_object(
            &boiler_type,
            InstantiateOptions {
                browse_name: QualifiedName::new(ns, "B"),
                organized_by: Some(objects()),
                node_id_strategy: NodeIdStrategy::BrowsePath,
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(e, AddressSpaceError::NodeIdExists(NodeId::string(ns, "B-Pipe")));
    assert_eq!(s.node_count(), before_collision);
    assert!(!s.contains(&NodeId::string(ns, "B")));
}

#[test]
fn recursive_mandatory_children_are_rejected() {
    let mut s = AddressSpace::new_standard().unwrap();
    let ns = s.register_namespace("urn:loop");
    let t = s.namespace(ns).add_object_type("LoopType", None, false).unwrap();
    let c = s
        .namespace(ns)
        .add_object(ObjectOptions {
            browse_name: "Again".into(),
            component_of: Some(t.clone()),
            type_definition: Some(t.clone()),
            ..Default::default()
        })
        .unwrap();
    s.set_modelling_rule(&c, Some(ModellingRule::Mandatory)).unwrap();
    let before = s.node_count();
    let e = s
        .instantiate_object(
            &t,
            InstantiateOptions {
                browse_name: QualifiedName::new(ns, "L"),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(matches!(e, AddressSpaceError::LimitExceeded(_)), "{e}");
    assert_eq!(s.node_count(), before);
}

#[test]
fn folder_type_and_interfaces() {
    let mut s = AddressSpace::new_standard().unwrap();
    let ns = s.register_namespace("urn:i");
    // an interface with a mandatory property, implemented by an object type
    let iface = s
        .namespace(ns)
        .add_object_type("IThingType", Some(&ObjectTypeId::BaseInterfaceType.into()), true)
        .unwrap();
    let p = s
        .namespace(ns)
        .add_variable(VariableOptions {
            browse_name: "Serial".into(),
            property_of: Some(iface.clone()),
            data_type: DataTypeId::String.into(),
            ..Default::default()
        })
        .unwrap();
    s.set_modelling_rule(&p, Some(ModellingRule::Mandatory)).unwrap();
    let t = s.namespace(ns).add_object_type("ThingType", None, false).unwrap();
    s.add_reference(&t, &ReferenceTypeId::HasInterface.into(), &iface, true)
        .unwrap();
    let thing = s
        .instantiate_object(
            &t,
            InstantiateOptions {
                browse_name: QualifiedName::new(ns, "Thing"),
                organized_by: Some(objects()),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(child(&s, &thing, ns, "Serial").is_some());
    let f = s
        .instantiate_object(
            &ObjectTypeId::FolderType.into(),
            InstantiateOptions {
                browse_name: QualifiedName::new(ns, "Folder"),
                organized_by: Some(objects()),
                event_notifier: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
    let dv = s.read(
        &f,
        AttributeId::EventNotifier,
        None,
        &QualifiedName::default(),
        TimestampsToReturn::Neither,
        0.0,
        &AccessContext::anonymous(),
    );
    assert_eq!(dv.value, Some(Variant::Byte(1)));
}
