//! Startup time of the standard address space. Run in release to get the relevant number:
//! `cargo test --release -p opcua-rs-address-space --test startup -- --nocapture`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::Instant;

use opcua_rs_address_space::AddressSpace;

fn rss_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmRSS:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

#[test]
fn new_standard_timing() {
    // warm-up (page in the embedded snapshot)
    drop(AddressSpace::new_standard().unwrap());
    let before = rss_kib();
    let mut best = f64::MAX;
    let mut spaces = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        let space = AddressSpace::new_standard().unwrap();
        best = best.min(t.elapsed().as_secs_f64() * 1000.0);
        spaces.push(space);
    }
    let after = rss_kib();
    let count = spaces[0].node_count();
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    println!("new_standard(): {count} nodes, best of 5 = {best:.1} ms ({profile})");
    if let (Some(b), Some(a)) = (before, after) {
        println!(
            "approx. memory per standard address space: {} KiB",
            a.saturating_sub(b) / 5
        );
    }
    if !cfg!(debug_assertions) {
        assert!(best < 100.0, "new_standard() took {best:.1} ms in release");
    }
}
