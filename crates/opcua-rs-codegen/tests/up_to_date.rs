//! Fails if the committed generated code differs from what the generator produces now.
//! Fix with `cargo run -p opcua-rs-codegen`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

#[test]
fn generated_code_is_up_to_date() {
    let mut paths = opcua_rs_codegen::Paths::default();
    let committed_dir = paths.out_dir.clone();
    let tmp = std::env::temp_dir().join(format!("opcua-rs-codegen-check-{}", std::process::id()));
    paths.out_dir = tmp.clone();
    opcua_rs_codegen::write(&paths).expect("generation failed");

    let names = |dir: &std::path::Path| -> BTreeSet<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".rs"))
            .collect()
    };
    let fresh = names(&tmp);
    assert_eq!(
        fresh,
        names(&committed_dir),
        "set of generated files changed; run `cargo run -p opcua-rs-codegen`"
    );
    let mut stale = Vec::new();
    for name in &fresh {
        let a = std::fs::read_to_string(tmp.join(name)).unwrap();
        let b = std::fs::read_to_string(committed_dir.join(name)).unwrap();
        if a != b {
            stale.push(name.clone());
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        stale.is_empty(),
        "generated files out of date: {stale:?}; run `cargo run -p opcua-rs-codegen`"
    );
}

#[test]
fn generation_is_deterministic() {
    let paths = opcua_rs_codegen::Paths::default();
    let a = opcua_rs_codegen::generate(&paths).unwrap();
    let b = opcua_rs_codegen::generate(&paths).unwrap();
    assert_eq!(a, b);
}
