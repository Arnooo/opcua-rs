//! Regenerates `snapshots/*.bin.z`, the preprocessed companion nodesets, from the
//! UANodeSet files of `schemas/nodesets/`, and prints their sizes and load times.
//!
//! ```text
//! cargo run --release -p opcua-rs-nodesets --example generate_snapshots [feature...]
//! ```
//!
//! The test `tests/up_to_date.rs` fails when a committed snapshot is stale.

use std::path::PathBuf;
use std::time::Instant;

use opcua_rs_address_space::AddressSpace;
use opcua_rs_nodesets::{Nodeset, compress, generate_snapshot, load_with};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let xml_dir = crate_dir.join("../../schemas/nodesets");
    let out_dir = crate_dir.join("snapshots");
    let wanted: Vec<String> = std::env::args().skip(1).collect();
    let read_xml = |n: Nodeset| std::fs::read_to_string(xml_dir.join(n.xml_file_name()));
    let mut total_xml = 0;
    let mut total_raw = 0;
    let mut total_z = 0;
    println!("| nodeset | nodes | XML | snapshot | compressed | load (with requirements) |");
    println!("|---|---:|---:|---:|---:|---:|");
    for n in Nodeset::ALL.iter().copied() {
        if !wanted.is_empty() && !wanted.iter().any(|w| w == n.feature()) {
            continue;
        }
        let raw = generate_snapshot(n, &read_xml)?;
        let z = compress(&raw);
        std::fs::write(out_dir.join(format!("{}.bin.z", n.feature())), &z)?;
        let xml_len = std::fs::metadata(xml_dir.join(n.xml_file_name()))?.len();
        // load time from the fresh snapshots, requirements included
        let provider = |m: Nodeset| {
            if m == n {
                Some(z.clone())
            } else {
                std::fs::read(out_dir.join(format!("{}.bin.z", m.feature()))).ok()
            }
        };
        let mut space = AddressSpace::new_standard()?;
        let start = Instant::now();
        let report = load_with(&mut space, n, &provider)?;
        let elapsed = start.elapsed();
        let nodes = report.loaded.last().map_or(0, |(_, s)| s.nodes_added);
        println!(
            "| {} | {nodes} | {} KiB | {} KiB | {} KiB | {:.1} ms |",
            n.feature(),
            xml_len / 1024,
            raw.len() / 1024,
            z.len() / 1024,
            elapsed.as_secs_f64() * 1000.0
        );
        total_xml += xml_len;
        total_raw += raw.len();
        total_z += z.len();
    }
    println!(
        "| total | | {} KiB | {} KiB | {} KiB | |",
        total_xml / 1024,
        total_raw / 1024,
        total_z / 1024
    );
    Ok(())
}
