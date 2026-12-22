# Vendored OPC UA schemas

Unmodified copies of files from the OPC Foundation
[UA-Nodeset](https://github.com/OPCFoundation/UA-Nodeset) repository (`Schema/` folder),
commit recorded in `UPSTREAM_COMMIT`. Licence: MIT, see `LICENSE.OPCFoundation.txt`.

| File | Used by |
|---|---|
| `Opc.Ua.Types.bsd` | `opcua-rs-codegen` → structures and enumerations of `opcua-rs-types` |
| `NodeIds.csv` | `opcua-rs-codegen` → well-known NodeId constants |
| `StatusCode.csv` | `opcua-rs-codegen` → status code constants |
| `AttributeIds.csv` | `opcua-rs-codegen` → attribute ids |
| `Opc.Ua.NodeSet2.xml` | `opcua-rs-address-space` → standard namespace 0 |

To update: replace the files from a newer UA-Nodeset commit, update `UPSTREAM_COMMIT`,
run `cargo run -p opcua-rs-codegen` and review the diff.
