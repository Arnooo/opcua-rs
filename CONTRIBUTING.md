# Contributing

1. `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings` and
   `cargo test --workspace` must pass.
2. New decoding paths need a test with hostile input (huge lengths, deep nesting) and, when
   relevant, a fuzz target.
3. Generated code (`crates/opcua-rs-types/src/generated/`) is never edited by hand: change
   `opcua-rs-codegen` and re-run `cargo run -p opcua-rs-codegen`.
4. Keep the public API close to node-opcua concepts (see `docs/ARCHITECTURE.md`), with
   idiomatic Rust naming.
5. Interoperability tests (`tests/interop/`) need Node.js ≥ 20; they run against a pinned
   node-opcua version.
