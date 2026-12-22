//! The committed `src/ns0.bin` must match `schemas/Opc.Ua.NodeSet2.xml`. Regenerate with
//! `cargo run -p opcua-rs-address-space --example generate_ns0`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use opcua_rs_address_space::{AddressSpace, XmlLoadOptions, load_nodeset_xml_with_options};

#[test]
fn ns0_snapshot_is_up_to_date() {
    let xml = include_str!("../../../schemas/Opc.Ua.NodeSet2.xml");
    let mut space = AddressSpace::new_empty();
    let options = XmlLoadOptions {
        strict_values: true,
        ..Default::default()
    };
    let summary = load_nodeset_xml_with_options(&mut space, xml, &options).unwrap();
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    let fresh = space.to_snapshot().unwrap();
    let committed = include_bytes!("../src/ns0.bin");
    assert!(
        fresh.as_slice() == committed.as_slice(),
        "src/ns0.bin is stale: run `cargo run -p opcua-rs-address-space --example generate_ns0`"
    );
}
