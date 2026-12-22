//! Address space micro-benchmarks: standard nodeset construction, Read of 100 variables,
//! Browse of the Objects folder.
//!
//! `cargo bench -p opcua-rs-address-space --bench address_space`

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use opcua_rs_address_space::*;
use opcua_rs_types::*;

fn space_with_variables(n: usize) -> (AddressSpace, Vec<NodeId>) {
    let mut space = AddressSpace::new_standard().unwrap();
    let ns = space.register_namespace("urn:opcua-rs:bench");
    let mut b = space.namespace(ns);
    let ids = (0..n)
        .map(|i| {
            b.add_variable(VariableOptions {
                node_id: Some(NodeId::string(ns, format!("V{i}"))),
                browse_name: format!("V{i}"),
                organized_by: Some(ObjectId::ObjectsFolder.into()),
                data_type: DataTypeId::Double.into(),
                access_level: AccessLevelType::CURRENT_READ,
                value: VariableValue::Static(DataValue::new_now(i as f64)),
                ..Default::default()
            })
            .unwrap()
        })
        .collect();
    (space, ids)
}

fn bench(c: &mut Criterion) {
    let mut g = c.benchmark_group("AddressSpace");
    g.sample_size(20);
    g.bench_function("new_standard", |b| {
        b.iter(|| AddressSpace::new_standard().unwrap())
    });
    g.finish();

    let (space, ids) = space_with_variables(100);
    let ctx = AccessContext::anonymous();
    let enc = QualifiedName::default();
    let mut g = c.benchmark_group("AddressSpace");
    g.bench_function("read/100 values", |b| {
        b.iter(|| {
            ids.iter()
                .map(|id| {
                    space.read(
                        black_box(id),
                        AttributeId::Value,
                        None,
                        &enc,
                        TimestampsToReturn::Both,
                        0.0,
                        &ctx,
                    )
                })
                .collect::<Vec<_>>()
        })
    });
    g.bench_function("read/100 BrowseName", |b| {
        b.iter(|| {
            ids.iter()
                .map(|id| {
                    space.read(
                        black_box(id),
                        AttributeId::BrowseName,
                        None,
                        &enc,
                        TimestampsToReturn::Neither,
                        0.0,
                        &ctx,
                    )
                })
                .collect::<Vec<_>>()
        })
    });
    // ObjectsFolder: Server + the 100 bench variables + FolderType
    let desc = BrowseDescription {
        node_id: ObjectId::ObjectsFolder.into(),
        browse_direction: BrowseDirection::Forward,
        reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
        include_subtypes: true,
        node_class_mask: 0,
        result_mask: BrowseResultMask::All as u32,
    };
    let refs = space.browse(&desc, &ctx).unwrap().len();
    g.bench_function(format!("browse/ObjectsFolder ({refs} refs)"), |b| {
        b.iter(|| space.browse(black_box(&desc), &ctx).unwrap())
    });
    let server = BrowseDescription {
        node_id: ObjectId::Server.into(),
        ..desc.clone()
    };
    let refs = space.browse(&server, &ctx).unwrap().len();
    g.bench_function(format!("browse/Server ({refs} refs)"), |b| {
        b.iter(|| space.browse(black_box(&server), &ctx).unwrap())
    });
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
