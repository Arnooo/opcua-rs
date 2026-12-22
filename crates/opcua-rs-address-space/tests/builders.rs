//! Builders, value bindings, Read/Write semantics, methods and watchers.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};

use opcua_rs_address_space::*;
use opcua_rs_types::*;

const RW: AccessLevelType =
    AccessLevelType(AccessLevelType::CURRENT_READ.0 | AccessLevelType::CURRENT_WRITE.0);

fn setup() -> (AddressSpace, u16) {
    let mut s = AddressSpace::new_standard().unwrap();
    let ns = s.register_namespace("urn:test");
    (s, ns)
}

fn objects() -> NodeId {
    ObjectId::ObjectsFolder.into()
}

fn anon() -> AccessContext {
    AccessContext::anonymous()
}

fn read_value(s: &AddressSpace, id: &NodeId, range: Option<&str>) -> DataValue {
    let r = range.map(UaString::from);
    s.read(
        id,
        AttributeId::Value,
        r.as_ref(),
        &QualifiedName::default(),
        TimestampsToReturn::Both,
        0.0,
        &anon(),
    )
}

fn write_value(
    s: &mut AddressSpace,
    id: &NodeId,
    range: Option<&str>,
    v: impl Into<Variant>,
    ctx: &AccessContext,
) -> StatusCode {
    let r = range.map(UaString::from);
    s.write(id, AttributeId::Value, r.as_ref(), &DataValue::new(v.into()), ctx)
}

fn add_var(
    s: &mut AddressSpace,
    ns: u16,
    name: &str,
    dt: DataTypeId,
    rank: i32,
    v: Variant,
    access: AccessLevelType,
) -> NodeId {
    s.namespace(ns)
        .add_variable(VariableOptions {
            browse_name: name.into(),
            organized_by: Some(objects()),
            data_type: dt.into(),
            value_rank: rank,
            access_level: access,
            value: VariableValue::Static(DataValue::new(v)),
            ..Default::default()
        })
        .unwrap()
}

#[test]
fn namespaces() {
    let (mut s, ns) = setup();
    assert_eq!(ns, 1);
    assert_eq!(s.register_namespace("urn:test"), 1);
    assert_eq!(s.register_namespace("urn:other"), 2);
    assert_eq!(s.namespace_index("urn:other"), Some(2));
    assert_eq!(s.namespace_index("urn:none"), None);
    assert_eq!(
        s.namespace_uris(),
        ["http://opcfoundation.org/UA/", "urn:test", "urn:other"]
    );
    let dv = read_value(&s, &VariableId::Server_NamespaceArray.into(), None);
    assert_eq!(
        dv.value,
        Some(Variant::from(vec![
            "http://opcfoundation.org/UA/",
            "urn:test",
            "urn:other"
        ]))
    );
    assert!(matches!(
        s.namespace(9).add_object(ObjectOptions {
            browse_name: "X".into(),
            ..Default::default()
        }),
        Err(AddressSpaceError::NamespaceUnknown(9))
    ));
}

#[test]
fn folders_objects_and_ids() {
    let (mut s, ns) = setup();
    let before = s.node_count();
    let mut n = s.namespace(ns);
    let folder = n.add_folder(&objects(), "MyFolder");
    assert_eq!(folder, NodeId::numeric(ns, 1000));
    let obj = n
        .add_object(ObjectOptions {
            browse_name: "Pump".into(),
            component_of: Some(folder.clone()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(obj, NodeId::numeric(ns, 1001));
    let named = n
        .add_object(ObjectOptions {
            node_id: Some(NodeId::string(ns, "Pump2")),
            browse_name: "Pump2".into(),
            organized_by: Some(folder.clone()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(named, NodeId::string(ns, "Pump2"));
    // duplicates rejected
    let dup = n.add_object(ObjectOptions {
        node_id: Some(NodeId::string(ns, "Pump2")),
        browse_name: "Pump2".into(),
        ..Default::default()
    });
    assert!(matches!(dup, Err(AddressSpaceError::NodeIdExists(_))));
    assert_eq!(dup.unwrap_err().status_code(), StatusCode::BAD_NODE_ID_EXISTS);
    // explicit numeric id then generated ids skip it
    n.add_object(ObjectOptions {
        node_id: Some(NodeId::numeric(ns, 1002)),
        browse_name: "Explicit".into(),
        ..Default::default()
    })
    .unwrap();
    let next = n.add_folder(&objects(), "Next");
    assert_eq!(next, NodeId::numeric(ns, 1003));
    // parent errors
    assert_eq!(n.add_folder(&NodeId::numeric(ns, 9999), "Orphan"), NodeId::NULL);
    assert!(n.try_add_folder(&NodeId::numeric(ns, 9999), "Orphan").is_err());
    assert!(
        n.add_object(ObjectOptions {
            browse_name: "Both".into(),
            organized_by: Some(objects()),
            component_of: Some(objects()),
            ..Default::default()
        })
        .is_err()
    );
    assert_eq!(s.node_count(), before + 5);

    let f = s.find_node(&folder).unwrap();
    assert_eq!(f.browse_name, QualifiedName::new(ns, "MyFolder"));
    assert_eq!(f.type_definition().unwrap(), &ObjectTypeId::FolderType.node_id());
    let t = s
        .resolve_path(
            &ObjectId::RootFolder.into(),
            &format!("/Objects/{ns}:MyFolder.{ns}:Pump"),
        )
        .unwrap();
    assert_eq!(t, vec![obj.clone()]);

    // delete
    s.namespace(ns).delete_node(&obj).unwrap();
    assert!(s.find_node(&obj).is_none());
    assert!(
        s.find_node(&folder)
            .unwrap()
            .references
            .iter()
            .all(|r| r.target != obj)
    );
    let fc = s.find_node(&ObjectTypeId::BaseObjectType.into()).unwrap();
    assert!(fc.references.iter().all(|r| r.target != obj));
    assert!(s.delete_node(&obj).is_err());
    s.delete_node_recursive(&folder).unwrap();
    assert!(
        s.find_node(&named).is_some(),
        "organized (not aggregated) children are kept"
    );
}

#[test]
fn read_write_access_and_types() {
    let (mut s, ns) = setup();
    let ro = add_var(
        &mut s,
        ns,
        "RO",
        DataTypeId::Int32,
        -1,
        Variant::Int32(1),
        AccessLevelType::CURRENT_READ,
    );
    let rw = add_var(&mut s, ns, "RW", DataTypeId::Double, -1, Variant::Double(1.0), RW);
    let wo = add_var(
        &mut s,
        ns,
        "WO",
        DataTypeId::Int32,
        -1,
        Variant::Int32(1),
        AccessLevelType::CURRENT_WRITE,
    );
    let admin_only = s
        .namespace(ns)
        .add_variable(VariableOptions {
            browse_name: "Admin".into(),
            organized_by: Some(objects()),
            data_type: DataTypeId::Int32.into(),
            access_level: RW,
            user_access_level: Some(AccessLevelType::CURRENT_READ),
            value: Variant::Int32(5).into(),
            ..Default::default()
        })
        .unwrap();

    assert_eq!(
        write_value(&mut s, &ro, None, 2i32, &anon()),
        StatusCode::BAD_NOT_WRITABLE
    );
    assert_eq!(write_value(&mut s, &rw, None, 2.5f64, &anon()), StatusCode::GOOD);
    let dv = read_value(&s, &rw, None);
    assert_eq!(dv.value, Some(Variant::Double(2.5)));
    assert!(dv.source_timestamp.is_some() && dv.server_timestamp.is_some());
    assert_eq!(
        write_value(&mut s, &rw, None, 2i32, &anon()),
        StatusCode::BAD_TYPE_MISMATCH
    );
    assert_eq!(
        write_value(&mut s, &rw, None, vec![1.0f64], &anon()),
        StatusCode::BAD_TYPE_MISMATCH
    );
    assert_eq!(
        write_value(&mut s, &rw, None, Variant::Empty, &anon()),
        StatusCode::BAD_TYPE_MISMATCH
    );
    assert_eq!(read_value(&s, &wo, None).status(), StatusCode::BAD_NOT_READABLE);
    assert_eq!(
        write_value(&mut s, &admin_only, None, 6i32, &anon()),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    assert_eq!(
        write_value(&mut s, &admin_only, None, 6i32, &AccessContext::admin()),
        StatusCode::GOOD
    );
    let ual = s.read(
        &admin_only,
        AttributeId::UserAccessLevel,
        None,
        &QualifiedName::default(),
        TimestampsToReturn::Neither,
        0.0,
        &anon(),
    );
    assert_eq!(ual.value, Some(Variant::Byte(1)));
    let al = s.read(
        &admin_only,
        AttributeId::AccessLevel,
        None,
        &QualifiedName::default(),
        TimestampsToReturn::Neither,
        0.0,
        &anon(),
    );
    assert_eq!(al.value, Some(Variant::Byte(3)));

    // timestamps / status need the corresponding access bits
    let with_ts = DataValue::new(3.0f64).with_source_timestamp(DateTime::now());
    assert_eq!(
        s.write(&rw, AttributeId::Value, None, &with_ts, &anon()),
        StatusCode::BAD_WRITE_NOT_SUPPORTED
    );
    let with_status = DataValue::new(3.0f64).with_status(StatusCode::UNCERTAIN_INITIAL_VALUE);
    assert_eq!(
        s.write(&rw, AttributeId::Value, None, &with_status, &anon()),
        StatusCode::BAD_WRITE_NOT_SUPPORTED
    );

    // timestamps to return
    let r = |ts| {
        s.read(
            &rw,
            AttributeId::Value,
            None,
            &QualifiedName::default(),
            ts,
            0.0,
            &anon(),
        )
    };
    let src = r(TimestampsToReturn::Source);
    assert!(src.source_timestamp.is_some() && src.server_timestamp.is_none());
    let srv = r(TimestampsToReturn::Server);
    assert!(srv.source_timestamp.is_none() && srv.server_timestamp.is_some());
    let none = r(TimestampsToReturn::Neither);
    assert!(none.source_timestamp.is_none() && none.server_timestamp.is_none());

    // subtypes: a Duration variable accepts Double; UtcTime accepts DateTime
    let dur = add_var(
        &mut s,
        ns,
        "Dur",
        DataTypeId::Duration,
        -1,
        Variant::Double(0.0),
        RW,
    );
    assert_eq!(write_value(&mut s, &dur, None, 1.5f64, &anon()), StatusCode::GOOD);
    let bdt = add_var(
        &mut s,
        ns,
        "Any",
        DataTypeId::BaseDataType,
        -2,
        Variant::Empty,
        RW,
    );
    assert_eq!(write_value(&mut s, &bdt, None, "x", &anon()), StatusCode::GOOD);
    assert_eq!(
        write_value(&mut s, &bdt, None, vec![1u8, 2], &anon()),
        StatusCode::GOOD
    );
    let num = add_var(&mut s, ns, "Num", DataTypeId::Number, -1, Variant::Int32(0), RW);
    assert_eq!(write_value(&mut s, &num, None, 1.5f32, &anon()), StatusCode::GOOD);
    assert_eq!(
        write_value(&mut s, &num, None, "no", &anon()),
        StatusCode::BAD_TYPE_MISMATCH
    );
    let st = add_var(
        &mut s,
        ns,
        "State",
        DataTypeId::ServerState,
        -1,
        Variant::Int32(0),
        RW,
    );
    assert_eq!(write_value(&mut s, &st, None, 2i32, &anon()), StatusCode::GOOD);
    // structures: extension object of the right type (or subtype)
    let arg = add_var(&mut s, ns, "Arg", DataTypeId::Argument, -1, Variant::Empty, RW);
    let eo = ExtensionObject::from_value(Argument::default());
    assert_eq!(write_value(&mut s, &arg, None, eo, &anon()), StatusCode::GOOD);
    let wrong = ExtensionObject::from_value(BuildInfo::default());
    assert_eq!(
        write_value(&mut s, &arg, None, wrong, &anon()),
        StatusCode::BAD_TYPE_MISMATCH
    );

    // initial value checked by the builder
    assert!(
        s.namespace(ns)
            .add_variable(VariableOptions {
                browse_name: "Bad".into(),
                data_type: DataTypeId::Int32.into(),
                value: Variant::from("x").into(),
                ..Default::default()
            })
            .is_err()
    );

    // non-value attributes
    assert_eq!(
        s.write(
            &rw,
            AttributeId::DisplayName,
            None,
            &DataValue::new(LocalizedText::text("x")),
            &anon()
        ),
        StatusCode::BAD_NOT_WRITABLE
    );
    assert_eq!(
        s.write(&rw, AttributeId::Executable, None, &DataValue::new(true), &anon()),
        StatusCode::BAD_ATTRIBUTE_ID_INVALID
    );
}

#[test]
fn write_mask() {
    let (mut s, ns) = setup();
    let id = add_var(&mut s, ns, "Masked", DataTypeId::Int32, -1, Variant::Int32(0), RW);
    {
        // only via the public node API: enable DisplayName writes for admins
        let mut n = s.find_node(&id).unwrap().clone();
        n.write_mask = 1 << 6;
        n.user_write_mask = 0;
        s.delete_node(&id).unwrap();
        s.add_node(n).unwrap();
    }
    let v = DataValue::new(LocalizedText::text("Renamed"));
    assert_eq!(
        s.write(&id, AttributeId::DisplayName, None, &v, &anon()),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    assert_eq!(
        s.write(&id, AttributeId::DisplayName, None, &v, &AccessContext::admin()),
        StatusCode::GOOD
    );
    assert_eq!(s.find_node(&id).unwrap().display_name.text.as_str(), "Renamed");
    let bad = DataValue::new(1i32);
    assert_eq!(
        s.write(&id, AttributeId::DisplayName, None, &bad, &AccessContext::admin()),
        StatusCode::BAD_TYPE_MISMATCH
    );
}

#[test]
fn index_ranges() {
    let (mut s, ns) = setup();
    let arr = add_var(
        &mut s,
        ns,
        "Arr",
        DataTypeId::Int32,
        1,
        Variant::from(vec![0i32, 1, 2, 3, 4]),
        RW,
    );
    assert_eq!(
        read_value(&s, &arr, Some("1:2")).value,
        Some(Variant::from(vec![1i32, 2]))
    );
    assert_eq!(
        read_value(&s, &arr, Some("7")).status(),
        StatusCode::BAD_INDEX_RANGE_NO_DATA
    );
    assert_eq!(
        read_value(&s, &arr, Some("2:1")).status(),
        StatusCode::BAD_INDEX_RANGE_INVALID
    );
    assert_eq!(
        read_value(&s, &arr, Some("x")).status(),
        StatusCode::BAD_INDEX_RANGE_INVALID
    );
    assert_eq!(
        write_value(&mut s, &arr, Some("1:2"), vec![9i32, 8], &anon()),
        StatusCode::GOOD
    );
    assert_eq!(
        read_value(&s, &arr, None).value,
        Some(Variant::from(vec![0i32, 9, 8, 3, 4]))
    );
    assert_eq!(
        write_value(&mut s, &arr, Some("1:2"), vec![9i32], &anon()),
        StatusCode::BAD_INDEX_RANGE_INVALID
    );
    assert_eq!(
        write_value(&mut s, &arr, Some("4:6"), vec![1i32, 2, 3], &anon()),
        StatusCode::BAD_INDEX_RANGE_NO_DATA
    );
    assert_eq!(
        write_value(&mut s, &arr, Some("1:2"), vec![1.0f64, 2.0], &anon()),
        StatusCode::BAD_TYPE_MISMATCH
    );
    let st = add_var(
        &mut s,
        ns,
        "Str",
        DataTypeId::String,
        -1,
        Variant::from("hello world"),
        RW,
    );
    assert_eq!(
        read_value(&s, &st, Some("0:4")).value,
        Some(Variant::from("hello"))
    );
    assert_eq!(
        write_value(&mut s, &st, Some("0:4"), "HELLO", &anon()),
        StatusCode::GOOD
    );
    assert_eq!(
        read_value(&s, &st, None).value,
        Some(Variant::from("HELLO world"))
    );
    let scalar = add_var(&mut s, ns, "Scalar", DataTypeId::Int32, -1, Variant::Int32(1), RW);
    assert_eq!(
        read_value(&s, &scalar, Some("0")).status(),
        StatusCode::BAD_INDEX_RANGE_INVALID
    );
    // index range on a non-value attribute
    let r = UaString::from("0");
    let dv = s.read(
        &arr,
        AttributeId::BrowseName,
        Some(&r),
        &QualifiedName::default(),
        TimestampsToReturn::Neither,
        0.0,
        &anon(),
    );
    assert_eq!(dv.status(), StatusCode::BAD_INDEX_RANGE_NO_DATA);
}

#[test]
fn bound_values() {
    let (mut s, ns) = setup();
    let store = Arc::new(AtomicI32::new(10));
    let (g, w) = (store.clone(), store.clone());
    let id = s
        .namespace(ns)
        .add_variable(VariableOptions {
            browse_name: "Bound".into(),
            organized_by: Some(objects()),
            data_type: DataTypeId::Int32.into(),
            access_level: RW,
            value: VariableValue::Bound {
                get: Arc::new(move || DataValue::new(g.load(Ordering::SeqCst))),
                set: Some(Arc::new(move |dv: &DataValue| match dv.value {
                    Some(Variant::Int32(v)) if v >= 0 => {
                        w.store(v, Ordering::SeqCst);
                        StatusCode::GOOD
                    }
                    _ => StatusCode::BAD_OUT_OF_RANGE,
                })),
            },
            ..Default::default()
        })
        .unwrap();
    assert!(s.find_node(&id).unwrap().is_bound());
    let dv = read_value(&s, &id, None);
    assert_eq!(dv.value, Some(Variant::Int32(10)));
    assert!(dv.source_timestamp.is_some());
    store.store(11, Ordering::SeqCst);
    assert_eq!(read_value(&s, &id, None).value, Some(Variant::Int32(11)));
    assert_eq!(write_value(&mut s, &id, None, 42i32, &anon()), StatusCode::GOOD);
    assert_eq!(store.load(Ordering::SeqCst), 42);
    assert_eq!(
        write_value(&mut s, &id, None, -1i32, &anon()),
        StatusCode::BAD_OUT_OF_RANGE
    );
    assert_eq!(
        write_value(&mut s, &id, None, "x", &anon()),
        StatusCode::BAD_TYPE_MISMATCH
    );
    let (get, set) = s.value_binding(&id).unwrap();
    assert_eq!(get().value, Some(Variant::Int32(42)));
    assert!(set.is_some());

    // getter only: not writable
    let ro = s
        .namespace(ns)
        .add_variable(VariableOptions {
            browse_name: "Getter".into(),
            organized_by: Some(objects()),
            data_type: DataTypeId::Double.into(),
            access_level: RW,
            value: VariableValue::Bound {
                get: Arc::new(|| DataValue::new(1.0f64)),
                set: None,
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        write_value(&mut s, &ro, None, 2.0f64, &anon()),
        StatusCode::BAD_NOT_WRITABLE
    );
}

#[test]
fn watch_values() {
    let (mut s, ns) = setup();
    let id = add_var(
        &mut s,
        ns,
        "Watched",
        DataTypeId::Int32,
        -1,
        Variant::Int32(1),
        RW,
    );
    let mut rx = s.watch_value(&id).unwrap();
    assert_eq!(rx.borrow().value, Some(Variant::Int32(1)));
    assert!(!rx.has_changed().unwrap());
    assert_eq!(write_value(&mut s, &id, None, 2i32, &anon()), StatusCode::GOOD);
    assert!(rx.has_changed().unwrap());
    assert_eq!(rx.borrow_and_update().value, Some(Variant::Int32(2)));
    // failed writes do not notify
    assert_eq!(
        write_value(&mut s, &id, None, "x", &anon()),
        StatusCode::BAD_TYPE_MISMATCH
    );
    assert!(!rx.has_changed().unwrap());
    assert_eq!(s.set_value(&id, DataValue::new(3i32)), StatusCode::GOOD);
    let v = rx.borrow_and_update().clone();
    assert_eq!(v.value, Some(Variant::Int32(3)));
    assert!(v.server_timestamp.is_some());
    // a second receiver shares the channel
    let rx2 = s.watch_value(&id).unwrap();
    assert_eq!(rx2.borrow().value, Some(Variant::Int32(3)));
    assert!(s.watch_value(&objects()).is_none());
    assert!(s.watch_value(&NodeId::numeric(ns, 4242)).is_none());
    assert_eq!(
        s.set_value(&NodeId::numeric(ns, 4242), DataValue::new(1i32)),
        StatusCode::BAD_NODE_ID_UNKNOWN
    );
    assert_eq!(
        s.set_value(&objects(), DataValue::new(1i32)),
        StatusCode::BAD_NODE_CLASS_INVALID
    );

    // async usage
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    rt.block_on(async {
        let mut rx = s.watch_value(&id).unwrap();
        rx.borrow_and_update();
        s.set_value(&id, DataValue::new(4i32));
        rx.changed().await.unwrap();
        assert_eq!(rx.borrow().value, Some(Variant::Int32(4)));
    });
}

#[test]
fn methods() {
    let (mut s, ns) = setup();
    let obj = s
        .namespace(ns)
        .add_object(ObjectOptions {
            browse_name: "Calc".into(),
            organized_by: Some(objects()),
            ..Default::default()
        })
        .unwrap();
    let arg = |name: &str| Argument {
        name: name.into(),
        data_type: DataTypeId::Int32.into(),
        value_rank: -1,
        ..Default::default()
    };
    let add = s
        .namespace(ns)
        .add_method(MethodOptions {
            browse_name: "Add".into(),
            component_of: obj.clone(),
            input_arguments: vec![arg("a"), arg("b")],
            output_arguments: vec![arg("sum")],
            handler: Arc::new(|ctx: &MethodContext, args: Vec<Variant>| {
                assert_eq!(ctx.method_id.namespace, 1);
                match args.as_slice() {
                    [Variant::Int32(a), Variant::Int32(b)] => Ok(vec![Variant::Int32(a + b)]),
                    _ => Err(StatusCode::BAD_INVALID_ARGUMENT),
                }
            }),
            ..Default::default()
        })
        .unwrap();
    let (handler, inputs, outputs) = s.method_handler(&obj, &add).unwrap();
    assert_eq!(
        inputs.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(outputs.len(), 1);
    let mctx = MethodContext::new(obj.clone(), add.clone(), &anon());
    assert_eq!(
        handler(&mctx, vec![Variant::Int32(2), Variant::Int32(3)]),
        Ok(vec![Variant::Int32(5)])
    );
    // InputArguments property is browsable and typed
    let ia = s.resolve_path(&add, ".InputArguments").unwrap();
    let dt = s.read(
        &ia[0],
        AttributeId::DataType,
        None,
        &QualifiedName::default(),
        TimestampsToReturn::Neither,
        0.0,
        &anon(),
    );
    assert_eq!(dt.value, Some(Variant::from(DataTypeId::Argument.node_id())));

    // validation
    assert_eq!(
        s.method_handler(&objects(), &add).err(),
        Some(StatusCode::BAD_METHOD_INVALID)
    );
    assert_eq!(
        s.method_handler(&obj, &obj).err(),
        Some(StatusCode::BAD_METHOD_INVALID)
    );
    assert_eq!(
        s.method_handler(&NodeId::numeric(ns, 4242), &add).err(),
        Some(StatusCode::BAD_NODE_ID_UNKNOWN)
    );

    // methods declared on a type serve the instances
    let ty = s.namespace(ns).add_object_type("CalcType", None, false).unwrap();
    let reset = s
        .namespace(ns)
        .add_method(MethodOptions {
            browse_name: "Reset".into(),
            component_of: ty.clone(),
            handler: Arc::new(|_, _| Ok(vec![])),
            user_executable: false,
            ..Default::default()
        })
        .unwrap();
    let inst = s
        .namespace(ns)
        .add_object(ObjectOptions {
            browse_name: "Calc2".into(),
            organized_by: Some(objects()),
            type_definition: Some(ty.clone()),
            ..Default::default()
        })
        .unwrap();
    assert!(s.method_handler(&inst, &reset).is_ok());
    assert_eq!(
        s.method_handler_for(&inst, &reset, &anon()).err(),
        Some(StatusCode::BAD_USER_ACCESS_DENIED)
    );
    assert!(s.is_subtype_of(&ty, &ObjectTypeId::BaseObjectType.into()));
    let ue = s.read(
        &reset,
        AttributeId::UserExecutable,
        None,
        &QualifiedName::default(),
        TimestampsToReturn::Neither,
        0.0,
        &anon(),
    );
    assert_eq!(ue.value, Some(Variant::Boolean(false)));

    // bind_method on an existing method
    s.bind_method(
        &MethodId::Server_GetMonitoredItems.into(),
        Arc::new(|_, _| Ok(vec![])),
    )
    .unwrap();
    assert!(
        s.method_handler(
            &ObjectId::Server.into(),
            &MethodId::Server_GetMonitoredItems.into()
        )
        .is_ok()
    );
    assert!(s.bind_method(&objects(), Arc::new(|_, _| Ok(vec![]))).is_err());
}

#[test]
fn references() {
    let (mut s, ns) = setup();
    let a = s.namespace(ns).add_folder(&objects(), "A");
    let b = s.namespace(ns).add_folder(&objects(), "B");
    s.namespace(ns)
        .add_reference(&a, &ReferenceTypeId::HasComponent.into(), &b, true)
        .unwrap();
    // idempotent
    s.namespace(ns)
        .add_reference(&b, &ReferenceTypeId::HasComponent.into(), &a, false)
        .unwrap();
    let na = s.find_node(&a).unwrap();
    assert_eq!(na.references.iter().filter(|r| r.target == b).count(), 1);
    let nb = s.find_node(&b).unwrap();
    assert!(nb.references.iter().any(|r| r.target == a && !r.is_forward));
    assert!(
        s.namespace(ns)
            .add_reference(&a, &ObjectId::Server.into(), &b, true)
            .is_err()
    );
    assert!(s.delete_reference(&a, &ReferenceTypeId::HasComponent.into(), &b, true));
    assert!(!s.delete_reference(&a, &ReferenceTypeId::HasComponent.into(), &b, true));
    assert!(s.find_node(&b).unwrap().references.iter().all(|r| r.target != a));
}

#[test]
fn concurrent_reads_through_rwlock() {
    let (s, _) = setup();
    let shared = Arc::new(parking_lot::RwLock::new(s));
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let shared = shared.clone();
            std::thread::spawn(move || {
                let g = shared.read();
                g.browse(
                    &BrowseDescription {
                        node_id: ObjectId::ObjectsFolder.into(),
                        browse_direction: BrowseDirection::Forward,
                        result_mask: 63,
                        ..Default::default()
                    },
                    &AccessContext::default(),
                )
                .unwrap()
                .len()
            })
        })
        .collect();
    for h in handles {
        assert!(h.join().unwrap() > 0);
    }
}
