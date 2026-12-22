//! Regenerates `src/ns0.bin`, the preprocessed standard nodeset embedded by
//! `AddressSpace::new_standard()`, from `schemas/Opc.Ua.NodeSet2.xml`.
//!
//! ```text
//! cargo run -p opcua-rs-address-space --example generate_ns0
//! ```
//!
//! The test `tests/ns0_up_to_date.rs` fails when the committed file is stale.

use std::path::PathBuf;

use opcua_rs_address_space::{AddressSpace, XmlLoadOptions, load_nodeset_xml_with_options};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let xml_path = crate_dir.join("../../schemas/Opc.Ua.NodeSet2.xml");
    let xml = std::fs::read_to_string(&xml_path)?;
    let mut space = AddressSpace::new_empty();
    let options = XmlLoadOptions {
        strict_values: true,
        ..Default::default()
    };
    let summary = load_nodeset_xml_with_options(&mut space, &xml, &options)?;
    let bytes = space.to_snapshot()?;
    let out = crate_dir.join("src/ns0.bin");
    std::fs::write(&out, &bytes)?;
    println!(
        "{} nodes, {} warnings, {} bytes written to {}",
        summary.nodes_added,
        summary.warnings.len(),
        bytes.len(),
        out.display()
    );
    Ok(())
}
