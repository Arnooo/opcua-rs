//! The committed `snapshots/*.bin.z` must match `schemas/nodesets/*.xml`. Regenerate with
//! `cargo run --release -p opcua-rs-nodesets --example generate_snapshots`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use opcua_rs_nodesets::{Nodeset, decompress, generate_snapshot};

fn dir(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel)
}

#[test]
fn snapshots_are_up_to_date() {
    let xml_dir = dir("../../schemas/nodesets");
    let read_xml = |n: Nodeset| std::fs::read_to_string(xml_dir.join(n.xml_file_name()));
    let mut stale = Vec::new();
    for n in Nodeset::ALL.iter().copied() {
        let fresh = generate_snapshot(n, &read_xml).unwrap_or_else(|e| panic!("{n}: {e}"));
        let committed = std::fs::read(dir("snapshots").join(format!("{}.bin.z", n.feature())))
            .unwrap_or_else(|e| panic!("{n}: {e}"));
        if decompress(n, &committed).unwrap() != fresh {
            stale.push(n.feature());
        }
    }
    assert!(
        stale.is_empty(),
        "stale snapshots {stale:?}: run `cargo run --release -p opcua-rs-nodesets --example generate_snapshots`"
    );
}

#[test]
fn every_vendored_file_has_a_nodeset() {
    let xml_dir = dir("../../schemas/nodesets");
    for e in std::fs::read_dir(xml_dir).unwrap() {
        let name = e.unwrap().file_name().to_string_lossy().into_owned();
        if name.ends_with(".xml") {
            assert!(
                Nodeset::ALL.iter().any(|n| n.xml_file_name() == name),
                "{name} has no Nodeset"
            );
        }
    }
}

#[test]
fn requirements_match_the_xml_files() {
    let xml_dir = dir("../../schemas/nodesets");
    for n in Nodeset::ALL.iter().copied() {
        let xml = std::fs::read_to_string(xml_dir.join(n.xml_file_name())).unwrap();
        // every RequiredModel (other than namespace 0) is a requirement, and conversely
        let mut required: Vec<&str> = xml
            .split("<RequiredModel ")
            .skip(1)
            .filter_map(|s| s.split("ModelUri=\"").nth(1))
            .filter_map(|s| s.split('"').next())
            .filter(|u| *u != "http://opcfoundation.org/UA/")
            .collect();
        required.sort_unstable();
        let mut declared: Vec<&str> = n.requires().iter().map(|d| d.model_uri()).collect();
        declared.sort_unstable();
        assert_eq!(required, declared, "{n}");
        assert!(xml.contains(&format!("ModelUri=\"{}\"", n.model_uri())), "{n}");
    }
}

/// The Cargo features enable exactly the features of the required models.
#[test]
fn features_match_requirements() {
    let toml = std::fs::read_to_string(dir("Cargo.toml")).unwrap();
    for n in Nodeset::ALL.iter().copied() {
        let line = toml
            .lines()
            .find(|l| l.starts_with(&format!("{} = [", n.feature())))
            .unwrap_or_else(|| panic!("no feature {n}"));
        let listed: Vec<&str> = line
            .split('[')
            .nth(1)
            .unwrap()
            .trim_end_matches(']')
            .split(',')
            .map(|f| f.trim().trim_matches('"'))
            .filter(|f| !f.is_empty())
            .collect();
        // a feature may rely on the transitive features of the models it lists
        let mut enabled: Vec<Nodeset> = Vec::new();
        for f in &listed {
            let m = Nodeset::from_feature(f).unwrap_or_else(|| panic!("{n}: unknown feature {f}"));
            for x in m.load_order() {
                if !enabled.contains(&x) {
                    enabled.push(x);
                }
            }
        }
        let mut needed = n.load_order();
        needed.retain(|x| *x != n);
        for x in &needed {
            assert!(enabled.contains(x), "feature {n} does not enable {x}");
        }
        assert!(
            enabled.iter().all(|x| needed.contains(x)),
            "feature {n} enables too much"
        );
        assert!(toml.contains(&format!("\"{}\"", n.feature())), "{n} not in `all`");
    }
}
