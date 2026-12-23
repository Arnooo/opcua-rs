//! In-memory OPC UA address space with the standard nodeset (port of node-opcua
//! address-space, address-space-base, nodesets and model).
//!
//! Part of [opcua-rs](https://github.com/Arnooo/opcua-rs), a Rust port of node-opcua.
//!
//! * [`AddressSpace::new_standard`] builds namespace 0 from a compact binary snapshot of
//!   `Opc.Ua.NodeSet2.xml` embedded at compile time (no XML parsing at startup).
//! * [`NamespaceBuilder`] adds folders, objects, variables (stored or bound to callbacks) and
//!   methods, like node-opcua `namespace.addObject / addVariable / addMethod`.
//! * Service-level operations — [`AddressSpace::read`], [`AddressSpace::write`],
//!   [`AddressSpace::browse`], [`AddressSpace::translate_browse_path`],
//!   [`AddressSpace::method_handler`] — enforce attribute validity, access levels and data
//!   types; [`AddressSpace::watch_value`] notifies value changes to monitored items.
//! * [`load_nodeset_xml`] loads companion / custom UANodeSet files with namespace remapping.
//!
//! # Example
//!
//! ```
//! use opcua_rs_address_space::*;
//! use opcua_rs_types::*;
//!
//! let mut space = AddressSpace::new_standard()?;
//! let ns = space.register_namespace("urn:example");
//! let objects: NodeId = ObjectId::ObjectsFolder.into();
//! let mut namespace = space.namespace(ns);
//! let device = namespace.add_object(ObjectOptions {
//!     browse_name: "Device".into(),
//!     organized_by: Some(objects),
//!     ..Default::default()
//! })?;
//! let temperature = namespace.add_variable(VariableOptions {
//!     browse_name: "Temperature".into(),
//!     component_of: Some(device),
//!     data_type: DataTypeId::Double.into(),
//!     access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
//!     value: VariableValue::Static(DataValue::new(21.5f64)),
//!     ..Default::default()
//! })?;
//! let ctx = AccessContext::anonymous();
//! let status = space.write(&temperature, AttributeId::Value, None, &DataValue::new(22.0f64), &ctx);
//! assert!(status.is_good());
//! let dv = space.read(&temperature, AttributeId::Value, None, &QualifiedName::default(),
//!                     TimestampsToReturn::Both, 0.0, &ctx);
//! assert_eq!(dv.value, Some(Variant::Double(22.0)));
//! # Ok::<(), AddressSpaceError>(())
//! ```

#![forbid(unsafe_code)]

mod address_space;
mod alarms;
mod aliases;
mod builder;
pub mod dynamic;
mod error;
pub mod events;
mod history;
mod ids;
mod instantiate;
mod node;
mod node_management;
mod range;
mod relative_path;
mod roles;
mod security;
mod server_object;
mod services;
mod session_scope;
mod snapshot;
mod xml;

pub use address_space::AddressSpace;
pub use alarms::{
    ConditionOptions, ConditionState, DialogOptions, DiscreteAlarmOptions, LimitAlarmKind, LimitAlarmOptions,
    LimitSeverities, OffNormalAlarmOptions, Shelving,
};
pub use builder::{MethodOptions, NamespaceBuilder, ObjectOptions, VariableOptions};
pub use error::AddressSpaceError;
pub use events::{
    CompiledEventFilter, Event, EventDelivery, EventFields, EventFilterLimits, EventReceiver,
    FilterCompilation, FilterTarget, parse_field_path,
};
pub use history::ValueObserver;
pub use ids::OPC_UA_NAMESPACE;
pub use instantiate::{
    InstantiateOptions, MAX_INSTANTIATE_DEPTH, MAX_INSTANTIATE_NODES, ModellingRule, NodeIdStrategy,
};
pub use node::{
    AccessContext, ChannelProtection, DataTypeAttributes, MethodAttributes, MethodContext, MethodHandler,
    Node, NodeKind, ObjectAttributes, ObjectTypeAttributes, Reference, ReferenceTypeAttributes,
    UserValueGetter, ValueGetter, ValueSetter, VariableAttributes, VariableTypeAttributes, VariableValue,
    ViewAttributes,
};
pub use range::IndexRange;
pub use relative_path::parse_relative_path;
pub use roles::{IdentityCriteria, MAX_ROLE_ENTRIES, MAX_ROLES, RoleClaims, RoleInfo, WellKnownRole};
pub use security::{ADMIN_ONLY_PERMISSIONS, ALL_PERMISSIONS};
pub use server_object::{ServerLimits, ServerObjectInfo};
pub use session_scope::{SessionListener, SessionScope};
pub use snapshot::NamespaceSnapshotInfo;
pub use xml::{NodesetLoadSummary, XmlLoadOptions, load_nodeset_xml, load_nodeset_xml_with_options};
