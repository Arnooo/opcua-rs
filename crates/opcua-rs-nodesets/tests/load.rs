//! Loading the committed snapshots (read from disk, so that the tests do not depend on the
//! enabled features).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use opcua_rs_address_space::{AccessContext, AddressSpace, InstantiateOptions, load_nodeset_xml};
use opcua_rs_nodesets::{Nodeset, NodesetError, is_loaded, load, load_with};
use opcua_rs_types::{
    AttributeId, BrowseDescription, BrowseDirection, DataValue, NodeClass, NodeId, QualifiedName,
    ReferenceTypeId, TimestampsToReturn, Variant,
};

fn snapshot(n: Nodeset) -> Option<Vec<u8>> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("snapshots")
        .join(format!("{}.bin.z", n.feature()));
    std::fs::read(path).ok()
}

fn xml(n: Nodeset) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/nodesets")
        .join(n.xml_file_name());
    std::fs::read_to_string(path).unwrap()
}

fn read(space: &AddressSpace, id: &NodeId, a: AttributeId) -> DataValue {
    space.read(
        id,
        a,
        None,
        &QualifiedName::default(),
        TimestampsToReturn::Neither,
        0.0,
        &AccessContext::anonymous(),
    )
}

#[test]
fn every_nodeset_loads_with_its_requirements() {
    for n in Nodeset::ALL.iter().copied() {
        let mut space = AddressSpace::new_standard().unwrap();
        let report = load_with(&mut space, n, &snapshot).unwrap_or_else(|e| panic!("{n}: {e}"));
        assert_eq!(report.loaded.len(), n.load_order().len(), "{n}");
        for (m, summary) in &report.loaded {
            assert!(summary.nodes_added > 0, "{m}");
            assert!(summary.warnings.is_empty(), "{m}: {:?}", summary.warnings);
            assert!(is_loaded(&space, *m));
        }
        // loading again is a no-op
        let again = load_with(&mut space, n, &snapshot).unwrap();
        assert!(again.loaded.is_empty());
        assert_eq!(again.skipped.len(), n.load_order().len());
    }
}

/// A snapshot loaded into an address space whose namespace indexes differ from the
/// canonical ones gives the same model as the XML file loaded there.
#[test]
fn remapped_snapshot_matches_the_xml_loader() {
    let n = Nodeset::Machinery;
    let mut from_snapshot = AddressSpace::new_standard().unwrap();
    let mut from_xml = AddressSpace::new_standard().unwrap();
    for space in [&mut from_snapshot, &mut from_xml] {
        space.register_namespace("urn:application");
        space.register_namespace("urn:other");
    }
    load_with(&mut from_snapshot, n, &snapshot).unwrap();
    for m in n.load_order() {
        load_nodeset_xml(&mut from_xml, &xml(m)).unwrap();
    }
    assert_eq!(from_snapshot.namespace_uris(), from_xml.namespace_uris());
    let machinery = from_xml.namespace_index(n.model_uri()).unwrap();
    assert_eq!(machinery, 5); // 0 UA, 1-2 application, 3 DI, 4 IA, 5 Machinery
    assert_eq!(from_snapshot.node_count(), from_xml.node_count());
    let mut checked = 0;
    for node in from_xml.nodes() {
        let other = from_snapshot
            .find_node(&node.node_id)
            .unwrap_or_else(|| panic!("{} missing", node.node_id));
        assert_eq!(other.browse_name, node.browse_name);
        assert_eq!(other.node_class(), node.node_class());
        let mut a: Vec<_> = node
            .references
            .iter()
            .map(|r| (r.reference_type.clone(), r.is_forward, r.target.clone()))
            .collect();
        let mut b: Vec<_> = other
            .references
            .iter()
            .map(|r| (r.reference_type.clone(), r.is_forward, r.target.clone()))
            .collect();
        a.sort();
        b.sort();
        assert_eq!(a, b, "references of {}", node.node_id);
        if node.node_id.namespace >= 3 {
            for attr in [
                AttributeId::DataType,
                AttributeId::Value,
                AttributeId::DataTypeDefinition,
            ] {
                let x = read(&from_xml, &node.node_id, attr);
                let y = read(&from_snapshot, &node.node_id, attr);
                assert_eq!(x.value, y.value, "{} {attr:?}", node.node_id);
            }
            checked += 1;
        }
    }
    assert!(checked > 700);
}

#[test]
fn not_enabled_nodeset_is_reported() {
    let mut space = AddressSpace::new_standard().unwrap();
    let err = load_with(&mut space, Nodeset::Di, &|_| None).unwrap_err();
    assert_eq!(err, NodesetError::NotEnabled(Nodeset::Di));
    if !Nodeset::Di.is_enabled() {
        assert_eq!(
            load(&mut space, Nodeset::Di).unwrap_err(),
            NodesetError::NotEnabled(Nodeset::Di)
        );
    }
    let corrupt = load_with(&mut space, Nodeset::Di, &|_| Some(vec![1, 2, 3])).unwrap_err();
    assert!(matches!(corrupt, NodesetError::Decompress(Nodeset::Di, _)));
}

#[test]
fn load_order_puts_requirements_first() {
    let order = Nodeset::MetalForming.load_order();
    let pos = |n: Nodeset| order.iter().position(|x| *x == n).unwrap();
    assert_eq!(order.last(), Some(&Nodeset::MetalForming));
    assert!(pos(Nodeset::Di) < pos(Nodeset::Ia));
    assert!(pos(Nodeset::Ia) < pos(Nodeset::Machinery));
    assert!(pos(Nodeset::MachineryJobs) < pos(Nodeset::MachineTool));
    assert!(pos(Nodeset::Padim) < pos(Nodeset::MachineryProcessValues));
    for n in Nodeset::ALL {
        assert_eq!(Nodeset::from_feature(n.feature()), Some(*n));
        assert_eq!(Nodeset::from_model_uri(n.model_uri()), Some(*n));
    }
}

/// Instantiate a DI `DeviceType` and a Machinery `MachineIdentificationType` from the
/// loaded models.
#[test]
fn instantiate_companion_types() {
    let mut space = AddressSpace::new_standard().unwrap();
    load_with(&mut space, Nodeset::Machinery, &snapshot).unwrap();
    let app = space.register_namespace("urn:application");
    let di = space.namespace_index(Nodeset::Di.model_uri()).unwrap();
    // DI DeviceType is abstract; ComponentType too: use a concrete subtype defined below
    let device_type = space
        .nodes()
        .find(|n| {
            n.browse_name == QualifiedName::new(di, "DeviceType") && n.node_class() == NodeClass::ObjectType
        })
        .map(|n| n.node_id.clone())
        .unwrap();
    let concrete = space
        .namespace(app)
        .add_object_type("MyDeviceType", Some(&device_type), false)
        .unwrap();
    let objects: NodeId = opcua_rs_types::ObjectId::ObjectsFolder.into();
    let dev = space
        .instantiate_object(
            &concrete,
            InstantiateOptions {
                browse_name: QualifiedName::new(app, "Device1"),
                organized_by: Some(objects),
                ..Default::default()
            },
        )
        .unwrap();
    // DeviceType mandatory children: SerialNumber, RevisionCounter, Manufacturer, Model...
    let children: Vec<String> = space
        .browse(
            &BrowseDescription {
                node_id: dev.clone(),
                browse_direction: BrowseDirection::Forward,
                reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
                include_subtypes: true,
                result_mask: 0x3F,
                ..Default::default()
            },
            &AccessContext::anonymous(),
        )
        .unwrap()
        .into_iter()
        .map(|r| r.browse_name.name.as_str().to_owned())
        .collect();
    for c in ["SerialNumber", "Manufacturer", "Model", "RevisionCounter"] {
        assert!(children.iter().any(|x| x == c), "{c} not in {children:?}");
    }
    let serial = space
        .find_child(&dev, &QualifiedName::new(di, "SerialNumber"))
        .unwrap()
        .clone();
    assert_eq!(serial.namespace, app);
    let dt = read(&space, &serial, AttributeId::DataType);
    assert_eq!(dt.value, Some(Variant::from(NodeId::numeric(0, 12))));
}
