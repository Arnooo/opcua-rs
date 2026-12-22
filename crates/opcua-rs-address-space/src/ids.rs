//! Namespace 0 node ids used internally.

use opcua_rs_types::{DataTypeId, NodeId, ObjectId, ObjectTypeId, ReferenceTypeId, VariableTypeId};

pub(crate) const HIERARCHICAL_REFERENCES: NodeId = ReferenceTypeId::HierarchicalReferences.node_id();
pub(crate) const AGGREGATES: NodeId = ReferenceTypeId::Aggregates.node_id();
pub(crate) const HAS_SUBTYPE: NodeId = ReferenceTypeId::HasSubtype.node_id();
pub(crate) const HAS_COMPONENT: NodeId = ReferenceTypeId::HasComponent.node_id();
pub(crate) const HAS_PROPERTY: NodeId = ReferenceTypeId::HasProperty.node_id();
pub(crate) const ORGANIZES: NodeId = ReferenceTypeId::Organizes.node_id();
pub(crate) const HAS_TYPE_DEFINITION: NodeId = ReferenceTypeId::HasTypeDefinition.node_id();
pub(crate) const HAS_ENCODING: NodeId = ReferenceTypeId::HasEncoding.node_id();
pub(crate) const HAS_MODELLING_RULE: NodeId = ReferenceTypeId::HasModellingRule.node_id();

pub(crate) const FOLDER_TYPE: NodeId = ObjectTypeId::FolderType.node_id();
pub(crate) const BASE_OBJECT_TYPE: NodeId = ObjectTypeId::BaseObjectType.node_id();
pub(crate) const BASE_DATA_VARIABLE_TYPE: NodeId = VariableTypeId::BaseDataVariableType.node_id();
pub(crate) const PROPERTY_TYPE: NodeId = VariableTypeId::PropertyType.node_id();
pub(crate) const MODELLING_RULE_MANDATORY: NodeId = ObjectId::ModellingRule_Mandatory.node_id();

pub(crate) const STRUCTURE: NodeId = DataTypeId::Structure.node_id();
pub(crate) const ENUMERATION: NodeId = DataTypeId::Enumeration.node_id();
pub(crate) const ARGUMENT: NodeId = DataTypeId::Argument.node_id();

pub(crate) const NAMESPACE_ARRAY: NodeId = opcua_rs_types::VariableId::Server_NamespaceArray.node_id();

/// Browse name of the binary encoding objects.
pub(crate) const DEFAULT_BINARY: &str = "Default Binary";

/// The OPC UA namespace URI (namespace 0).
pub const OPC_UA_NAMESPACE: &str = "http://opcfoundation.org/UA/";
