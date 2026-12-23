//! Companion specification nodesets for opcua-rs (port of node-opcua `node-opcua-nodesets`
//! and the `node-opcua-nodeset-*` packages).
//!
//! The UANodeSet files of the OPC Foundation
//! [UA-Nodeset](https://github.com/OPCFoundation/UA-Nodeset) repository (vendored in
//! `schemas/nodesets/`, MIT licence) are preprocessed into compact, zlib-compressed binary
//! namespace snapshots — the format of the embedded namespace 0 — so that loading a model
//! needs no XML parsing. Each nodeset is behind a Cargo feature of the same name (`di`,
//! `machinery`, `robotics`...; `all` enables every one); a feature enables the features of
//! the models it requires.
//!
//! [`load`] registers the namespaces, loads the required models first (in dependency
//! order, skipping those already present) and remaps every namespace index to the target
//! address space.
//!
//! ```
//! # #[cfg(feature = "machinery")] {
//! use opcua_rs_address_space::AddressSpace;
//! use opcua_rs_nodesets::{Nodeset, load};
//!
//! let mut space = AddressSpace::new_standard().expect("standard address space");
//! let report = load(&mut space, Nodeset::Machinery)?;
//! assert_eq!(report.loaded.len(), 3); // DI, IA, Machinery
//! assert!(space.namespace_index("http://opcfoundation.org/UA/Machinery/").is_some());
//! # }
//! # Ok::<(), opcua_rs_nodesets::NodesetError>(())
//! ```
//!
//! Regenerate the snapshots after updating `schemas/nodesets/` with
//! `cargo run --release -p opcua-rs-nodesets --example generate_snapshots`; the test
//! `tests/up_to_date.rs` fails when a committed snapshot is stale.

#![forbid(unsafe_code)]

use std::fmt;

use opcua_rs_address_space::{
    AddressSpace, AddressSpaceError, NodesetLoadSummary, XmlLoadOptions, load_nodeset_xml_with_options,
};

/// Maximum size of a decompressed snapshot (64 MiB).
pub const MAX_SNAPSHOT_SIZE: usize = 64 * 1024 * 1024;

/// Errors of this crate.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum NodesetError {
    /// The Cargo feature of the nodeset is not enabled (no embedded snapshot).
    #[error("nodeset {0:?} is not embedded: enable the `{feature}` feature of opcua-rs-nodesets", feature = .0.feature())]
    NotEnabled(Nodeset),
    /// The compressed snapshot is corrupt or too large.
    #[error("cannot decompress the snapshot of {0:?}: {1}")]
    Decompress(Nodeset, String),
    /// Reading the XML file of a nodeset failed (snapshot generation).
    #[error("cannot read the nodeset file of {0:?}: {1}")]
    Io(Nodeset, String),
    /// The address space rejected the nodeset.
    #[error("cannot load {0:?}: {1}")]
    AddressSpace(Nodeset, AddressSpaceError),
}

macro_rules! nodesets {
    ($(
        $(#[doc = $doc:literal])*
        $variant:ident => ($feat:literal, $file:literal, $uri:literal, [$($dep:ident),*])
    ),* $(,)?) => {
        /// A companion specification nodeset.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[non_exhaustive]
        pub enum Nodeset {
            $( $(#[doc = $doc])* $variant, )*
        }

        impl Nodeset {
            /// Every nodeset of the crate, enabled or not.
            pub const ALL: &'static [Nodeset] = &[$(Nodeset::$variant),*];

            /// The Cargo feature embedding the nodeset (also its snapshot file stem).
            pub const fn feature(self) -> &'static str {
                match self { $(Self::$variant => $feat),* }
            }

            /// The UANodeSet file in `schemas/nodesets/`.
            pub const fn xml_file_name(self) -> &'static str {
                match self { $(Self::$variant => $file),* }
            }

            /// The model (namespace) URI.
            pub const fn model_uri(self) -> &'static str {
                match self { $(Self::$variant => $uri),* }
            }

            /// The models this one requires directly (namespace 0 excluded).
            pub const fn requires(self) -> &'static [Nodeset] {
                match self { $(Self::$variant => &[$(Nodeset::$dep),*]),* }
            }

            /// The embedded compressed snapshot, `None` when the feature is disabled.
            pub fn embedded_snapshot(self) -> Option<&'static [u8]> {
                match self {
                    $(Self::$variant => {
                        #[cfg(feature = $feat)]
                        let s: Option<&'static [u8]> =
                            Some(include_bytes!(concat!("../snapshots/", $feat, ".bin.z")));
                        #[cfg(not(feature = $feat))]
                        let s: Option<&'static [u8]> = None;
                        s
                    })*
                }
            }
        }
    };
}

nodesets! {
    /// OPC 10000-100 Devices (DI).
    Di => ("di", "Opc.Ua.Di.NodeSet2.xml", "http://opcfoundation.org/UA/DI/", []),
    /// OPC 10000-200 Industrial Automation (IA).
    Ia => ("ia", "Opc.Ua.IA.NodeSet2.xml", "http://opcfoundation.org/UA/IA/", [Di]),
    /// OPC 40001-1 Machinery Basic Building Blocks.
    Machinery => ("machinery", "Opc.Ua.Machinery.NodeSet2.xml", "http://opcfoundation.org/UA/Machinery/", [Di, Ia]),
    /// OPC 40001-101 Machinery Result Transfer.
    MachineryResult => ("machinery-result", "Opc.Ua.Machinery_Result.NodeSet2.xml", "http://opcfoundation.org/UA/Machinery/Result/", []),
    /// OPC 10031-4 ISA-95 Job Control.
    Isa95JobControl => ("isa95-jobcontrol", "opc.ua.isa95-jobcontrol.nodeset2.xml", "http://opcfoundation.org/UA/ISA95-JOBCONTROL_V2/", []),
    /// OPC 40001-3 Machinery Job Management.
    MachineryJobs => ("machinery-jobs", "Opc.Ua.Machinery.Jobs.Nodeset2.xml", "http://opcfoundation.org/UA/Machinery/Jobs/", [Isa95JobControl]),
    /// IRDI dictionary (used by PA-DIM).
    Irdi => ("irdi", "Opc.Ua.IRDI.NodeSet2.xml", "http://opcfoundation.org/UA/Dictionary/IRDI", []),
    /// OPC 30081 Process Automation Device Information Model (PA-DIM).
    Padim => ("padim", "Opc.Ua.PADIM.NodeSet2.xml", "http://opcfoundation.org/UA/PADIM/", [Di, Irdi]),
    /// OPC 40001-2 Machinery Process Values.
    MachineryProcessValues => ("machinery-process-values", "Opc.Ua.Machinery.ProcessValues.NodeSet2.xml", "http://opcfoundation.org/UA/Machinery/ProcessValues/", [Di, Irdi, Padim]),
    /// OPC 10020 Analyser Devices (ADI).
    Adi => ("adi", "Opc.Ua.Adi.NodeSet2.xml", "http://opcfoundation.org/UA/ADI/", [Di]),
    /// Asset Management Basics (AMB).
    Amb => ("amb", "Opc.Ua.AMB.NodeSet2.xml", "http://opcfoundation.org/UA/AMB/", []),
    /// OPC 30010 AutoID Devices.
    AutoId => ("autoid", "Opc.Ua.AutoID.NodeSet2.xml", "http://opcfoundation.org/UA/AutoID/", [Di]),
    /// OPC 40502 CNC Systems.
    Cnc => ("cnc", "Opc.Ua.CNC.NodeSet.xml", "http://opcfoundation.org/UA/CNC", []),
    /// OPC 30200 Commercial Kitchen Equipment.
    CommercialKitchenEquipment => ("commercial-kitchen-equipment", "Opc.Ua.CommercialKitchenEquipment.NodeSet2.xml", "http://opcfoundation.org/UA/CommercialKitchenEquipment/", [Di]),
    /// OPC 10000-81 Field eXchange (UAFX) Data.
    FxData => ("fx-data", "opc.ua.fx.data.nodeset2.xml", "http://opcfoundation.org/UA/FX/Data/", []),
    /// OPC 10000-81 Field eXchange (UAFX) Automation Component.
    FxAc => ("fx-ac", "opc.ua.fx.ac.nodeset2.xml", "http://opcfoundation.org/UA/FX/AC/", [Di, FxData]),
    /// OPC 10000-82 Field eXchange (UAFX) Connection Manager.
    FxCm => ("fx-cm", "opc.ua.fx.cm.nodeset2.xml", "http://opcfoundation.org/UA/FX/CM/", [Di, FxData]),
    /// OPC 10000-12 Global Discovery Server (GDS).
    Gds => ("gds", "Opc.Ua.Gds.NodeSet2.xml", "http://opcfoundation.org/UA/GDS/", []),
    /// OPC 40301 Flat Glass Processing.
    GlassFlat => ("glass-flat", "Opc.Ua.Glass.NodeSet2.xml", "http://opcfoundation.org/UA/Glass/Flat/", [Di, Machinery]),
    /// OPC 30270 Industrie 4.0 Asset Administration Shell (I4AAS).
    I4aas => ("i4aas", "Opc.Ua.I4AAS.NodeSet2.xml", "http://opcfoundation.org/UA/I4AAS/", []),
    /// OPC 40450-1 Joining Technologies (IJT) Base.
    IjtBase => ("ijt-base", "Opc.Ua.Ijt.Base.NodeSet2.xml", "http://opcfoundation.org/UA/IJT/Base/", [Di, Amb, Ia, Machinery, MachineryResult]),
    /// OPC 40450-2 Joining Technologies (IJT) Tightening.
    IjtTightening => ("ijt-tightening", "Opc.Ua.Ijt.Tightening.NodeSet2.xml", "http://opcfoundation.org/UA/IJT/Tightening/", [Di, Amb, Ia, Machinery, MachineryResult, IjtBase]),
    /// OPC 30100 IO-Link Devices and IO-Link Masters.
    IoLink => ("io-link", "Opc.Ua.IOLink.NodeSet2.xml", "http://opcfoundation.org/UA/IOLink/", [Di]),
    /// OPC 30100 IO-Link IODD.
    IoLinkIodd => ("io-link-iodd", "Opc.Ua.IOLinkIODD.NodeSet2.xml", "http://opcfoundation.org/UA/IOLink/IODD/", []),
    /// OPC 10030 ISA-95 Common Object Model.
    Isa95 => ("isa95", "Opc.ISA95.NodeSet2.xml", "http://www.OPCFoundation.org/UA/2013/01/ISA95", []),
    /// OPC 30500 Laboratory and Analytical Device Standard (LADS).
    Lads => ("lads", "Opc.Ua.LADS.NodeSet2.xml", "http://opcfoundation.org/UA/LADS/", [Di, Amb, Machinery]),
    /// OPC 40501-1 Machine Tools.
    MachineTool => ("machine-tool", "Opc.Ua.MachineTool.NodeSet2.xml", "http://opcfoundation.org/UA/MachineTool/", [Di, Machinery, Ia, Isa95JobControl, MachineryJobs]),
    /// OPC 40100-1 Machine Vision.
    MachineVision => ("machine-vision", "Opc.Ua.MachineVision.NodeSet2.xml", "http://opcfoundation.org/UA/MachineVision", []),
    /// OPC 40080-1 Metal Forming.
    MetalForming => ("metal-forming", "Opc.Ua.MetalForming.NodeSet2.xml", "http://opcfoundation.org/UA/MetalForming/", [Di, Ia, Machinery, Irdi, Padim, MachineryProcessValues, MachineTool]),
    /// OPC 30050 PackML.
    PackMl => ("packml", "Opc.Ua.PackML.NodeSet2.xml", "http://opcfoundation.org/UA/PackML/", []),
    /// OPC 40010-1 Robotics.
    Robotics => ("robotics", "Opc.Ua.Robotics.NodeSet2.xml", "http://opcfoundation.org/UA/Robotics/", [Di, Ia]),
    /// OPC 40200 Weighing Technology (Scales) V2.
    Scales => ("scales", "Opc.Ua.Scales.NodeSet2.xml", "http://opcfoundation.org/UA/Scales/V2/", [Di, Ia, Machinery, PackMl]),
    /// Surface Technology General Types.
    StGeneralTypes => ("st-general-types", "Opc.Ua.STGeneralTypes.NodeSet2.xml", "http://opcfoundation.org/UA/SurfaceTechnology/GeneralTypes/", [Di, Ia, Machinery, Isa95JobControl, MachineryJobs]),
    /// Surface Technology OCT-MSS (cleaning and pretreatment machines).
    StMss => ("st-mss", "Opc.Ua.ST-Mss.NodeSet2.xml", "http://opcfoundation.org/UA/SurfaceTechnology/OCT-MSS/", [Di, Ia, Machinery, Isa95JobControl, MachineryJobs, StGeneralTypes, Irdi, Padim, MachineryProcessValues]),
    /// OPC 40091 Weihenstephan Standards.
    Weihenstephan => ("weihenstephan", "Opc.Ua.Weihenstephan.NodeSet2.xml", "http://opcfoundation.org/UA/Weihenstephan/", [Di, Machinery, PackMl]),
    /// OPC 40550-1 Woodworking.
    Woodworking => ("woodworking", "Opc.Ua.Woodworking.NodeSet2.xml", "http://opcfoundation.org/UA/Woodworking/", [Di, Machinery, Isa95JobControl, MachineryJobs]),
    /// EUMABOIS woodworking machines (based on Woodworking).
    Eumabois => ("eumabois", "Opc.Ua.Eumabois.Nodeset2.xml", "http://opcfoundation.org/UA/Eumabois/", [Di, Machinery, Woodworking]),
}

impl fmt::Display for Nodeset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.feature())
    }
}

impl Nodeset {
    /// The nodeset of a model URI.
    pub fn from_model_uri(uri: &str) -> Option<Nodeset> {
        Self::ALL.iter().copied().find(|n| n.model_uri() == uri)
    }

    /// The nodeset of a feature name.
    pub fn from_feature(feature: &str) -> Option<Nodeset> {
        Self::ALL.iter().copied().find(|n| n.feature() == feature)
    }

    /// `true` if the snapshot is embedded (feature enabled).
    pub fn is_enabled(self) -> bool {
        self.embedded_snapshot().is_some()
    }

    /// The models to load for this one, in load order: the transitive requirements first,
    /// then the nodeset itself.
    pub fn load_order(self) -> Vec<Nodeset> {
        fn visit(n: Nodeset, out: &mut Vec<Nodeset>, depth: usize) {
            if depth > 32 || out.contains(&n) {
                return;
            }
            for d in n.requires() {
                visit(*d, out, depth + 1);
            }
            if !out.contains(&n) {
                out.push(n);
            }
        }
        let mut out = Vec::new();
        visit(self, &mut out, 0);
        out
    }
}

/// What [`load`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadReport {
    /// The nodesets loaded, in load order, with the loader summary.
    pub loaded: Vec<(Nodeset, NodesetLoadSummary)>,
    /// The nodesets already present in the address space.
    pub skipped: Vec<Nodeset>,
}

/// `true` if the model of `nodeset` is present in `space` (its namespace is registered and
/// holds nodes).
pub fn is_loaded(space: &AddressSpace, nodeset: Nodeset) -> bool {
    space
        .namespace_index(nodeset.model_uri())
        .is_some_and(|ns| space.nodes().any(|n| n.node_id.namespace == ns))
}

/// Load an embedded nodeset and the models it requires (node-opcua
/// `generateAddressSpace(addressSpace, [nodesets.standard, nodesets.di, ...])`).
///
/// Fails with [`NodesetError::NotEnabled`] when the feature of a needed model is disabled
/// (cannot happen through the feature dependencies), or when the address space rejects a
/// model (e.g. one of its NodeIds already exists).
pub fn load(space: &mut AddressSpace, nodeset: Nodeset) -> Result<LoadReport, NodesetError> {
    load_with(space, nodeset, &|n| n.embedded_snapshot().map(<[u8]>::to_vec))
}

/// [`load`] with the compressed snapshots provided by `snapshot` (for tools and tests that
/// read the snapshot files instead of the embedded copies).
pub fn load_with(
    space: &mut AddressSpace,
    nodeset: Nodeset,
    snapshot: &dyn Fn(Nodeset) -> Option<Vec<u8>>,
) -> Result<LoadReport, NodesetError> {
    let mut report = LoadReport::default();
    for n in nodeset.load_order() {
        if is_loaded(space, n) {
            report.skipped.push(n);
            continue;
        }
        let compressed = snapshot(n).ok_or(NodesetError::NotEnabled(n))?;
        let bytes = decompress(n, &compressed)?;
        let summary = space
            .load_namespace_snapshot(&bytes)
            .map_err(|e| NodesetError::AddressSpace(n, e))?;
        report.loaded.push((n, summary));
    }
    Ok(report)
}

/// Load every enabled nodeset.
pub fn load_all_enabled(space: &mut AddressSpace) -> Result<LoadReport, NodesetError> {
    let mut report = LoadReport::default();
    for n in Nodeset::ALL.iter().copied().filter(|n| n.is_enabled()) {
        let r = load(space, n)?;
        report.loaded.extend(r.loaded);
    }
    Ok(report)
}

/// Decompress a snapshot (zlib, at most [`MAX_SNAPSHOT_SIZE`] bytes).
pub fn decompress(nodeset: Nodeset, compressed: &[u8]) -> Result<Vec<u8>, NodesetError> {
    miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(compressed, MAX_SNAPSHOT_SIZE)
        .map_err(|e| NodesetError::Decompress(nodeset, format!("{:?}", e.status)))
}

/// Compress a snapshot (zlib, best compression).
pub fn compress(snapshot: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(snapshot, 10)
}

/// Build the (uncompressed) namespace snapshot of a nodeset from its XML file and the XML
/// files of its requirements, loaded in [`Nodeset::load_order`] into a standard address
/// space. `read_xml` returns the content of a `schemas/nodesets/` file. Deterministic.
pub fn generate_snapshot(
    nodeset: Nodeset,
    read_xml: &dyn Fn(Nodeset) -> std::io::Result<String>,
) -> Result<Vec<u8>, NodesetError> {
    let mut space = AddressSpace::new_standard().map_err(|e| NodesetError::AddressSpace(nodeset, e))?;
    let options = XmlLoadOptions {
        strict_values: true,
        ..Default::default()
    };
    for n in nodeset.load_order() {
        let xml = read_xml(n).map_err(|e| NodesetError::Io(n, e.to_string()))?;
        let summary = load_nodeset_xml_with_options(&mut space, &xml, &options)
            .map_err(|e| NodesetError::AddressSpace(n, e))?;
        if let Some(w) = summary.warnings.first() {
            return Err(NodesetError::AddressSpace(
                n,
                AddressSpaceError::InvalidArgument(format!("nodeset warning: {w}")),
            ));
        }
    }
    let ns = space
        .namespace_index(nodeset.model_uri())
        .ok_or(NodesetError::AddressSpace(
            nodeset,
            AddressSpaceError::InvalidArgument("model namespace not registered".into()),
        ))?;
    let required: Vec<String> = nodeset
        .load_order()
        .iter()
        .filter(|n| **n != nodeset)
        .map(|n| n.model_uri().to_owned())
        .collect();
    space
        .to_namespace_snapshot(ns, &required)
        .map_err(|e| NodesetError::AddressSpace(nodeset, e))
}
