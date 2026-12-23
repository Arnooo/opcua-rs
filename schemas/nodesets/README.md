# Vendored companion nodesets

Unmodified copies of UANodeSet files of the OPC Foundation
[UA-Nodeset](https://github.com/OPCFoundation/UA-Nodeset) repository, at the commit recorded
in `../UPSTREAM_COMMIT` (the same files as node-opcua `node-opcua-nodesets`, from the newer
commit). Licence: MIT, see `LICENSE.OPCFoundation.md` (the repository licence; every file
also carries the MIT licence header, except `Opc.Ua.Eumabois.Nodeset2.xml` which has no
header).

| File | UA-Nodeset path |
|---|---|
| `Opc.Ua.Di.NodeSet2.xml` | `DI/` |
| `Opc.Ua.IA.NodeSet2.xml` | `IA/` |
| `Opc.Ua.Machinery.NodeSet2.xml` | `Machinery/` |
| `Opc.Ua.Machinery.Jobs.Nodeset2.xml` | `Machinery/Jobs/` |
| `Opc.Ua.Machinery_Result.NodeSet2.xml` | `Machinery/Result/` |
| `Opc.Ua.Machinery.ProcessValues.NodeSet2.xml` | `Machinery/ProcessValues/` |
| `Opc.Ua.Adi.NodeSet2.xml` | `ADI/` |
| `Opc.Ua.AMB.NodeSet2.xml` | `AMB/` |
| `Opc.Ua.AutoID.NodeSet2.xml` | `AutoID/` |
| `Opc.Ua.CNC.NodeSet.xml` | `CNC/` |
| `Opc.Ua.CommercialKitchenEquipment.NodeSet2.xml` | `CommercialKitchenEquipment/` |
| `opc.ua.fx.data.nodeset2.xml`, `opc.ua.fx.ac.nodeset2.xml`, `opc.ua.fx.cm.nodeset2.xml` | `UAFX/` |
| `Opc.Ua.Gds.NodeSet2.xml` | `GDS/` |
| `Opc.Ua.Glass.NodeSet2.xml` | `Glass/Flat/` |
| `Opc.Ua.I4AAS.NodeSet2.xml` | `I4AAS/` |
| `Opc.Ua.Ijt.Base.NodeSet2.xml` | `IJT/Base/` |
| `Opc.Ua.Ijt.Tightening.NodeSet2.xml` | `IJT/Tightening/` |
| `Opc.Ua.IOLink.NodeSet2.xml`, `Opc.Ua.IOLinkIODD.NodeSet2.xml` | `IOLink/` |
| `Opc.ISA95.NodeSet2.xml` | `ISA-95/` |
| `opc.ua.isa95-jobcontrol.nodeset2.xml` | `ISA95-JOBCONTROL/` |
| `Opc.Ua.LADS.NodeSet2.xml` | `LADS/` |
| `Opc.Ua.MachineTool.NodeSet2.xml` | `MachineTool/` |
| `Opc.Ua.MachineVision.NodeSet2.xml` | `MachineVision/` |
| `Opc.Ua.MetalForming.NodeSet2.xml` | `MetalForming/` |
| `Opc.Ua.PackML.NodeSet2.xml` | `PackML/` |
| `Opc.Ua.IRDI.NodeSet2.xml`, `Opc.Ua.PADIM.NodeSet2.xml` | `PADIM/` |
| `Opc.Ua.Robotics.NodeSet2.xml` | `Robotics/` |
| `Opc.Ua.Scales.NodeSet2.xml` | `Scales/` |
| `Opc.Ua.STGeneralTypes.NodeSet2.xml` | `SurfaceTechnology/GeneralTypes/` |
| `Opc.Ua.ST-Mss.NodeSet2.xml` | `SurfaceTechnology/OCT-MSS/` |
| `Opc.Ua.Weihenstephan.NodeSet2.xml` | `Weihenstephan/` |
| `Opc.Ua.Woodworking.NodeSet2.xml`, `Opc.Ua.Eumabois.Nodeset2.xml` | `Woodworking/` |

Used by `crates/opcua-rs-nodesets` (preprocessed snapshots, see `docs/API-nodesets.md`) and by
the tests of `opcua-rs-codegen nodeset`. To update: copy the files from a newer UA-Nodeset
commit, run `cargo run --release -p opcua-rs-nodesets --example generate_snapshots` and the
codegen command printed by its stale test, and review the diff.
