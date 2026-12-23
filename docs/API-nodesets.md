# opcua-rs-nodesets — API reference

Companion specification nodesets for opcua-rs. Port of node-opcua `node-opcua-nodesets` and
the `node-opcua-nodeset-*` packages (DI, Machinery, Robotics...).

## Usage

```toml
[dependencies]
opcua-rs-nodesets = { version = "0.1", features = ["machinery", "robotics"] }
```

```rust
use opcua_rs_address_space::AddressSpace;
use opcua_rs_nodesets::{Nodeset, load};

let mut space = AddressSpace::new_standard()?;
let report = load(&mut space, Nodeset::Machinery)?;   // DI, IA, then Machinery
for (model, summary) in &report.loaded {
    println!("{model}: {} nodes, namespaces {:?}", summary.nodes_added, summary.namespace_indices);
}
let machinery = space.namespace_index(Nodeset::Machinery.model_uri()).unwrap();
```

| node-opcua | opcua-rs |
|---|---|
| `generateAddressSpace(addressSpace, [nodesets.standard, nodesets.di, nodesets.machinery])` | `AddressSpace::new_standard()?` + `load(&mut space, Nodeset::Machinery)?` |
| `nodesets.adi` / `nodesets.robotics` / ... | `Nodeset::Adi` / `Nodeset::Robotics` / ... (feature `adi`, `robotics`, ...) |
| `require("node-opcua-nodeset-machinery")` (types + ids) | `cargo run -p opcua-rs-codegen -- nodeset <file.xml> --out <dir>` (see below) |

## API

| item | description |
|---|---|
| `enum Nodeset` | one variant per model; `ALL`, `feature()`, `xml_file_name()`, `model_uri()`, `requires()` (direct requirements), `load_order()` (transitive requirements first, then the model), `is_enabled()`, `embedded_snapshot()`, `from_model_uri()`, `from_feature()`, `Display` = feature name |
| `load(&mut space, nodeset) -> Result<LoadReport, NodesetError>` | loads the requirements then the model, skipping the models already present (`is_loaded`) |
| `load_with(&mut space, nodeset, &provider)` | same with the compressed snapshots given by `provider(Nodeset) -> Option<Vec<u8>>` (files instead of the embedded copies) |
| `load_all_enabled(&mut space)` | every enabled nodeset |
| `is_loaded(&space, nodeset)` | the model namespace is registered and holds nodes |
| `LoadReport { loaded: Vec<(Nodeset, NodesetLoadSummary)>, skipped: Vec<Nodeset> }` | what `load` did |
| `NodesetError::{NotEnabled, Decompress, Io, AddressSpace}` | errors (`#[non_exhaustive]`) |
| `generate_snapshot(nodeset, &read_xml)`, `compress`, `decompress`, `MAX_SNAPSHOT_SIZE` | tooling: build / (de)compress the snapshots |

Namespace remapping: a snapshot holds the namespace table of the address space it was built
in (namespace 0, then the required models, then the model). Loading registers those URIs in
the target address space and remaps every namespace index (see
`AddressSpace::load_namespace_snapshot` in `docs/API-address-space.md`), so the models can be
loaded into an address space that already has other namespaces, in any order compatible
with their requirements. Loading a model whose NodeIds already exist fails with
`NodesetError::AddressSpace(_, AddressSpaceError::NodeIdExists(_))` and leaves the address
space unchanged (the namespaces may already be registered).

## Features and nodesets

One Cargo feature per nodeset; a feature enables the features of the models it requires
(e.g. `machine-tool` enables `di`, `ia`, `machinery`, `isa95-jobcontrol`, `machinery-jobs`).
`all` enables every nodeset. No feature is enabled by default. The tests read the snapshot
files directly, so they cover every nodeset whatever the enabled features.

Sources: OPC Foundation [UA-Nodeset](https://github.com/OPCFoundation/UA-Nodeset) at the
commit of `schemas/UPSTREAM_COMMIT`, vendored unmodified in `schemas/nodesets/` (MIT licence,
`schemas/nodesets/LICENSE.OPCFoundation.md`, also shipped in the crate). Every file carries an
MIT licence header except `Opc.Ua.Eumabois.Nodeset2.xml`, which has none and is covered by the
repository licence. All are redistributable; none was excluded.

Sizes and load times (`cargo run --release -p opcua-rs-nodesets --example generate_snapshots`,
load time into a fresh standard address space **including the required models**, release
build, shared VM):

| feature | nodes | XML | snapshot | compressed | load |
|---|---:|---:|---:|---:|---:|
| di | 447 | 288 KiB | 62 KiB | 12 KiB | 1.3 ms |
| ia | 122 | 106 KiB | 34 KiB | 7 KiB | 1.9 ms |
| machinery | 182 | 104 KiB | 33 KiB | 6 KiB | 2.4 ms |
| machinery-result | 124 | 153 KiB | 50 KiB | 7 KiB | 0.8 ms |
| isa95-jobcontrol | 258 | 269 KiB | 80 KiB | 10 KiB | 0.9 ms |
| machinery-jobs | 60 | 70 KiB | 22 KiB | 4 KiB | 1.5 ms |
| irdi | 271 | 108 KiB | 32 KiB | 5 KiB | 0.7 ms |
| padim | 788 | 617 KiB | 132 KiB | 17 KiB | 4.1 ms |
| machinery-process-values | 138 | 96 KiB | 16 KiB | 3 KiB | 10.3 ms |
| adi | 685 | 433 KiB | 92 KiB | 18 KiB | 2.9 ms |
| amb | 92 | 79 KiB | 21 KiB | 5 KiB | 0.6 ms |
| autoid | 305 | 303 KiB | 87 KiB | 14 KiB | 2.2 ms |
| cnc | 1104 | 795 KiB | 172 KiB | 19 KiB | 2.3 ms |
| commercial-kitchen-equipment | 906 | 739 KiB | 164 KiB | 20 KiB | 3.4 ms |
| fx-data | 186 | 197 KiB | 71 KiB | 9 KiB | 0.8 ms |
| fx-ac | 511 | 393 KiB | 70 KiB | 12 KiB | 3.3 ms |
| fx-cm | 545 | 513 KiB | 147 KiB | 20 KiB | 3.3 ms |
| gds | 405 | 354 KiB | 55 KiB | 8 KiB | 1.0 ms |
| glass-flat | 421 | 249 KiB | 44 KiB | 8 KiB | 3.6 ms |
| i4aas | 345 | 279 KiB | 66 KiB | 12 KiB | 1.1 ms |
| ijt-base | 782 | 1082 KiB | 294 KiB | 40 KiB | 10.9 ms |
| ijt-tightening | 36 | 43 KiB | 8 KiB | 2 KiB | 8.7 ms |
| io-link | 229 | 206 KiB | 30 KiB | 5 KiB | 1.7 ms |
| io-link-iodd | 8 | 7 KiB | 1 KiB | 0.4 KiB | 0.1 ms |
| isa95 | 388 | 209 KiB | 55 KiB | 9 KiB | 1.2 ms |
| lads | 650 | 406 KiB | 118 KiB | 25 KiB | 5.2 ms |
| machine-tool | 589 | 424 KiB | 91 KiB | 17 KiB | 5.3 ms |
| machine-vision | 790 | 786 KiB | 139 KiB | 19 KiB | 2.4 ms |
| metal-forming | 155 | 85 KiB | 17 KiB | 3 KiB | 12.7 ms |
| packml | 248 | 163 KiB | 41 KiB | 8 KiB | 1.0 ms |
| robotics | 531 | 378 KiB | 84 KiB | 15 KiB | 4.2 ms |
| scales | 1348 | 861 KiB | 194 KiB | 30 KiB | 8.3 ms |
| st-general-types | 129 | 77 KiB | 14 KiB | 2 KiB | 4.6 ms |
| st-mss | 251 | 150 KiB | 28 KiB | 4 KiB | 12.3 ms |
| weihenstephan | 59 | 43 KiB | 12 KiB | 3 KiB | 4.5 ms |
| woodworking | 1816 | 1021 KiB | 265 KiB | 27 KiB | 27.5 ms |
| eumabois | 212 | 144 KiB | 45 KiB | 6 KiB | 10.9 ms |
| **total** | 16 116 | 12.0 MiB | 2.8 MiB | **449 KiB** | |

The snapshots are zlib-compressed with `miniz_oxide` (pure Rust, MIT / Zlib / Apache-2.0);
decompression is bounded by `MAX_SNAPSHOT_SIZE` (64 MiB).

## Regenerating

After updating `schemas/nodesets/` (and `Nodeset` / the features when files are added):

```text
cargo run --release -p opcua-rs-nodesets --example generate_snapshots [feature...]
```

`tests/up_to_date.rs` fails when a committed snapshot differs from the XML (it compares the
decompressed bytes), when a vendored file has no `Nodeset`, when `requires()` differs from the
`RequiredModel`s of the file, or when the features do not match the requirements.

## Code generation: `opcua-rs-codegen nodeset`

Port of node-opcua `node-opcua-convert-nodeset-to-javascript`. Generates Rust types and NodeId
constants for the DataTypes of a nodeset and of the models it requires (the required files are
searched in the directory of the file, in `--search <dir>` directories, in
`schemas/nodesets/`, or given with `--require <file.xml>`):

```text
cargo run -p opcua-rs-codegen -- nodeset schemas/nodesets/Opc.Ua.Machinery.NodeSet2.xml --out src/models
#   src/models/mod.rs, di.rs, ia.rs, machinery.rs
```

Each module (the generated code depends on `opcua-rs-types` and `bytes`) contains:

* `NAMESPACE_URI`, `DEFAULT_NAMESPACE_INDEX` (index in the generator load order: 0, the
  requirements, the model), `namespace_index()` / `set_namespace_index(i)` — set it from the
  address space (`space.namespace_index(NAMESPACE_URI)`) or the server NamespaceArray before
  using the NodeIds;
* structures (`#[derive(Debug, Clone, PartialEq, Default)]`, optional fields as `Option`,
  arrays as `Option<Vec<_>>`, recursive fields boxed, nested structures decoded with a
  recursion level), unions (`enum` with a `Null` variant), enumerations (`#[repr(i32)]`,
  `TryFrom<i32>`), option sets (newtype with bit constants), aliases of built-in types, all
  with `BinaryEncode` / `BinaryDecode`; `UaStructure` for structures with a binary encoding;
  fields of other models refer to `super::<module>::Type`, namespace 0 types to
  `opcua_rs_types::Type`, abstract structures to `ExtensionObject`, abstract built-ins to
  `Variant`;
* `decode_body(&encoding_id, &mut decoder)` decoding an extension object body of the model;
* `ids::{data_types, object_types, variable_types, reference_types, objects, variables,
  methods, views}::NAME` NodeId identifiers (NodeIds.csv-style names: `TYPE_CHILD_GRANDCHILD`).

Types that cannot be generated (multi-dimensional array fields, mandatory recursive fields)
are skipped with a comment and a warning. The output for DI and IJT Base (with AMB, IA,
Machinery, Machinery Result) is committed in `crates/opcua-rs-codegen/tests/nodesets/`,
compiled by `tests/nodeset.rs` and checked against the dynamic codec; the generated code of
all 37 vendored nodesets compiles without warnings.
