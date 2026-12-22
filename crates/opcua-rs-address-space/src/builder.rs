//! node-opcua style builders (`namespace.addFolder`, `addObject`, `addVariable`,
//! `addMethod`...).

use std::sync::Arc;

use opcua_rs_types::{
    AccessLevelType, Argument, DataValue, ExtensionObject, LocalizedText, NodeClass, NodeId, QualifiedName,
    StatusCode, Variant, VariantArray,
};

use crate::address_space::AddressSpace;
use crate::error::AddressSpaceError;
use crate::ids;
use crate::node::{
    MethodAttributes, MethodHandler, Node, NodeKind, ObjectAttributes, ObjectTypeAttributes,
    VariableAttributes, VariableTypeAttributes, VariableValue,
};

/// Options of [`NamespaceBuilder::add_object`] (node-opcua `namespace.addObject({...})`).
#[derive(Debug, Clone, Default)]
pub struct ObjectOptions {
    /// Explicit node id (generated in the namespace when `None`).
    pub node_id: Option<NodeId>,
    /// Browse name (in the builder namespace; `"2:Name"` selects another namespace).
    pub browse_name: String,
    /// Display name (defaults to the browse name).
    pub display_name: Option<LocalizedText>,
    /// Description.
    pub description: Option<LocalizedText>,
    /// Parent referencing the object with `Organizes`.
    pub organized_by: Option<NodeId>,
    /// Parent referencing the object with `HasComponent`.
    pub component_of: Option<NodeId>,
    /// Type definition (default `BaseObjectType`).
    pub type_definition: Option<NodeId>,
    /// EventNotifier.
    pub event_notifier: u8,
}

/// Options of [`NamespaceBuilder::add_variable`] (node-opcua `namespace.addVariable({...})`).
#[derive(Debug, Clone)]
pub struct VariableOptions {
    /// Explicit node id (generated in the namespace when `None`).
    pub node_id: Option<NodeId>,
    /// Browse name.
    pub browse_name: String,
    /// Display name (defaults to the browse name).
    pub display_name: Option<LocalizedText>,
    /// Description.
    pub description: Option<LocalizedText>,
    /// Parent referencing the variable with `HasComponent`.
    pub component_of: Option<NodeId>,
    /// Parent referencing the variable with `Organizes`.
    pub organized_by: Option<NodeId>,
    /// Parent referencing the variable with `HasProperty` (type definition defaults to
    /// `PropertyType`).
    pub property_of: Option<NodeId>,
    /// DataType (default `BaseDataType`).
    pub data_type: NodeId,
    /// ValueRank (default -1, scalar).
    pub value_rank: i32,
    /// ArrayDimensions.
    pub array_dimensions: Option<Vec<u32>>,
    /// AccessLevel (default CurrentRead).
    pub access_level: AccessLevelType,
    /// UserAccessLevel of non-administrators (default: same as `access_level`).
    pub user_access_level: Option<AccessLevelType>,
    /// MinimumSamplingInterval in ms (default 0: change driven / as fast as possible).
    pub minimum_sampling_interval: f64,
    /// Historizing.
    pub historizing: bool,
    /// The value, stored or bound.
    pub value: VariableValue,
    /// Type definition (default `BaseDataVariableType`, `PropertyType` for properties).
    pub type_definition: Option<NodeId>,
}

impl Default for VariableOptions {
    fn default() -> Self {
        Self {
            node_id: None,
            browse_name: String::new(),
            display_name: None,
            description: None,
            component_of: None,
            organized_by: None,
            property_of: None,
            data_type: NodeId::numeric(0, 24),
            value_rank: -1,
            array_dimensions: None,
            access_level: AccessLevelType::CURRENT_READ,
            user_access_level: None,
            minimum_sampling_interval: 0.0,
            historizing: false,
            value: VariableValue::default(),
            type_definition: None,
        }
    }
}

/// Options of [`NamespaceBuilder::add_method`] (node-opcua `namespace.addMethod(obj, {...})`
/// + `method.bindMethod(...)`).
#[derive(Clone)]
pub struct MethodOptions {
    /// Explicit node id (generated in the namespace when `None`).
    pub node_id: Option<NodeId>,
    /// Browse name.
    pub browse_name: String,
    /// Display name (defaults to the browse name).
    pub display_name: Option<LocalizedText>,
    /// Description.
    pub description: Option<LocalizedText>,
    /// The object (or object type) owning the method (`HasComponent`).
    pub component_of: NodeId,
    /// Input arguments (creates an `InputArguments` property when not empty).
    pub input_arguments: Vec<Argument>,
    /// Output arguments (creates an `OutputArguments` property when not empty).
    pub output_arguments: Vec<Argument>,
    /// The implementation.
    pub handler: MethodHandler,
    /// UserExecutable for non-administrators (default `true`).
    pub user_executable: bool,
}

impl Default for MethodOptions {
    fn default() -> Self {
        Self {
            node_id: None,
            browse_name: String::new(),
            display_name: None,
            description: None,
            component_of: NodeId::NULL,
            input_arguments: Vec::new(),
            output_arguments: Vec::new(),
            handler: Arc::new(|_, _| Err(StatusCode::BAD_NOT_IMPLEMENTED)),
            user_executable: true,
        }
    }
}

impl std::fmt::Debug for MethodOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MethodOptions")
            .field("node_id", &self.node_id)
            .field("browse_name", &self.browse_name)
            .field("component_of", &self.component_of)
            .field("input_arguments", &self.input_arguments)
            .field("output_arguments", &self.output_arguments)
            .finish_non_exhaustive()
    }
}

/// Adds nodes to one namespace of an [`AddressSpace`] (node-opcua `Namespace`).
#[derive(Debug)]
pub struct NamespaceBuilder<'a> {
    space: &'a mut AddressSpace,
    index: u16,
}

impl<'a> NamespaceBuilder<'a> {
    pub(crate) fn new(space: &'a mut AddressSpace, index: u16) -> Self {
        Self { space, index }
    }

    /// The namespace index.
    pub fn index(&self) -> u16 {
        self.index
    }

    /// The underlying address space.
    pub fn address_space(&mut self) -> &mut AddressSpace {
        self.space
    }

    fn check_namespace(&self) -> Result<(), AddressSpaceError> {
        if usize::from(self.index) >= self.space.namespace_uris().len() {
            return Err(AddressSpaceError::NamespaceUnknown(self.index));
        }
        Ok(())
    }

    fn browse_name(&self, name: &str) -> Result<QualifiedName, AddressSpaceError> {
        if name.is_empty() {
            return Err(AddressSpaceError::InvalidArgument("empty browse name".into()));
        }
        if let Some((ns, rest)) = name.split_once(':')
            && let Ok(ns) = ns.parse::<u16>()
        {
            return Ok(QualifiedName::new(ns, rest));
        }
        Ok(QualifiedName::new(self.index, name))
    }

    fn new_id(&mut self, explicit: Option<NodeId>) -> Result<NodeId, AddressSpaceError> {
        self.check_namespace()?;
        match explicit {
            Some(id) => {
                if id.is_null() {
                    return Err(AddressSpaceError::InvalidArgument("null node id".into()));
                }
                if usize::from(id.namespace) >= self.space.namespace_uris().len() {
                    return Err(AddressSpaceError::NamespaceUnknown(id.namespace));
                }
                if self.space.contains(&id) {
                    return Err(AddressSpaceError::NodeIdExists(id));
                }
                Ok(id)
            }
            None => Ok(self.space.generate_node_id(self.index)),
        }
    }

    fn require(&self, id: &NodeId, classes: &[NodeClass]) -> Result<(), AddressSpaceError> {
        match self.space.find_node(id) {
            None => Err(AddressSpaceError::NodeNotFound(id.clone())),
            Some(n) if !classes.is_empty() && !classes.contains(&n.node_class()) => {
                Err(AddressSpaceError::InvalidNodeClass(id.clone()))
            }
            Some(_) => Ok(()),
        }
    }

    fn insert(
        &mut self,
        mut node: Node,
        parent: Option<(&NodeId, NodeId)>,
        type_definition: Option<NodeId>,
    ) -> Result<NodeId, AddressSpaceError> {
        if let Some((p, _)) = parent {
            self.require(p, &[])?;
        }
        if let Some(td) = &type_definition {
            self.require(td, &[])?;
        }
        let id = node.node_id.clone();
        node.references.clear();
        self.space.add_node(node)?;
        if let Some((p, rt)) = parent {
            self.space.add_reference(p, &rt, &id, true)?;
        }
        if let Some(td) = type_definition {
            self.space
                .add_reference(&id, &ids::HAS_TYPE_DEFINITION, &td, true)?;
        }
        Ok(id)
    }

    /// Add a `FolderType` object organized by `parent` (node-opcua `namespace.addFolder`).
    /// Returns the new node id, or `NodeId::NULL` on failure (see
    /// [`try_add_folder`](Self::try_add_folder) for the error).
    pub fn add_folder(&mut self, parent: &NodeId, browse_name: &str) -> NodeId {
        match self.try_add_folder(parent, browse_name) {
            Ok(id) => id,
            Err(e) => {
                tracing::warn!(%parent, browse_name, error = %e, "add_folder failed");
                NodeId::NULL
            }
        }
    }

    /// [`add_folder`](Self::add_folder) with error reporting.
    pub fn try_add_folder(
        &mut self,
        parent: &NodeId,
        browse_name: &str,
    ) -> Result<NodeId, AddressSpaceError> {
        self.add_object(ObjectOptions {
            browse_name: browse_name.to_owned(),
            organized_by: Some(parent.clone()),
            type_definition: Some(ids::FOLDER_TYPE),
            ..Default::default()
        })
    }

    /// Add an object (node-opcua `namespace.addObject`).
    pub fn add_object(&mut self, o: ObjectOptions) -> Result<NodeId, AddressSpaceError> {
        let browse_name = self.browse_name(&o.browse_name)?;
        let parent = parent_of(o.organized_by.as_ref(), o.component_of.as_ref(), None)?;
        if let Some((p, _)) = &parent {
            self.require(p, &[NodeClass::Object, NodeClass::ObjectType, NodeClass::View])?;
        }
        let type_definition = o.type_definition.unwrap_or(ids::BASE_OBJECT_TYPE);
        self.require(&type_definition, &[NodeClass::ObjectType])?;
        let id = self.new_id(o.node_id)?;
        let mut node = Node::new(
            id,
            browse_name.clone(),
            o.display_name
                .unwrap_or_else(|| LocalizedText::text(browse_name.name.clone())),
            NodeKind::Object(ObjectAttributes {
                event_notifier: o.event_notifier,
            }),
        );
        node.description = o.description.unwrap_or_default();
        self.insert(
            node,
            parent.as_ref().map(|(p, r)| (*p, r.clone())),
            Some(type_definition),
        )
    }

    /// Add an object type, subtype of `base` (default `BaseObjectType`).
    pub fn add_object_type(
        &mut self,
        browse_name: &str,
        base: Option<&NodeId>,
        is_abstract: bool,
    ) -> Result<NodeId, AddressSpaceError> {
        let browse_name = self.browse_name(browse_name)?;
        let base = base.cloned().unwrap_or(ids::BASE_OBJECT_TYPE);
        self.require(&base, &[NodeClass::ObjectType])?;
        let id = self.new_id(None)?;
        let node = Node::new(
            id,
            browse_name.clone(),
            LocalizedText::text(browse_name.name.clone()),
            NodeKind::ObjectType(ObjectTypeAttributes { is_abstract }),
        );
        self.insert(node, Some((&base, ids::HAS_SUBTYPE)), None)
    }

    /// Add a variable (node-opcua `namespace.addVariable`).
    ///
    /// A static initial value is checked against `data_type` / `value_rank`
    /// (`InvalidArgument` on mismatch); an empty value is allowed.
    pub fn add_variable(&mut self, v: VariableOptions) -> Result<NodeId, AddressSpaceError> {
        let browse_name = self.browse_name(&v.browse_name)?;
        let parent = parent_of(
            v.organized_by.as_ref(),
            v.component_of.as_ref(),
            v.property_of.as_ref(),
        )?;
        if let Some((p, _)) = &parent {
            self.require(p, &[])?;
        }
        self.require(&v.data_type, &[NodeClass::DataType])?;
        let type_definition = v.type_definition.unwrap_or(if v.property_of.is_some() {
            ids::PROPERTY_TYPE
        } else {
            ids::BASE_DATA_VARIABLE_TYPE
        });
        self.require(&type_definition, &[NodeClass::VariableType])?;
        let mut value = v.value;
        if let VariableValue::Static(dv) = &mut value {
            if let Some(x) = &dv.value
                && !matches!(x, Variant::Empty)
            {
                let s = self
                    .space
                    .check_value(&v.data_type, v.value_rank, v.array_dimensions.as_deref(), x);
                if s.is_bad() {
                    return Err(AddressSpaceError::InvalidArgument(format!(
                        "initial value does not match the data type / value rank ({s})"
                    )));
                }
            }
            let now = opcua_rs_types::DateTime::now();
            dv.source_timestamp.get_or_insert(now);
            dv.server_timestamp.get_or_insert(now);
        }
        let id = self.new_id(v.node_id)?;
        let mut node = Node::new(
            id,
            browse_name.clone(),
            v.display_name
                .unwrap_or_else(|| LocalizedText::text(browse_name.name.clone())),
            NodeKind::Variable(VariableAttributes {
                value,
                data_type: v.data_type,
                value_rank: v.value_rank,
                array_dimensions: v.array_dimensions,
                access_level: v.access_level,
                user_access_level: v.user_access_level.unwrap_or(v.access_level),
                minimum_sampling_interval: v.minimum_sampling_interval,
                historizing: v.historizing,
            }),
        );
        node.description = v.description.unwrap_or_default();
        self.insert(
            node,
            parent.as_ref().map(|(p, r)| (*p, r.clone())),
            Some(type_definition),
        )
    }

    /// Add a property (`HasProperty`, `PropertyType`) with a static value.
    pub fn add_property(
        &mut self,
        parent: &NodeId,
        browse_name: &str,
        data_type: NodeId,
        value: Variant,
    ) -> Result<NodeId, AddressSpaceError> {
        let value_rank = value.value_rank();
        self.add_variable(VariableOptions {
            browse_name: browse_name.to_owned(),
            property_of: Some(parent.clone()),
            data_type,
            value_rank,
            value: VariableValue::Static(DataValue::new(value)),
            ..Default::default()
        })
    }

    /// Add a variable type, subtype of `base` (default `BaseDataVariableType`).
    pub fn add_variable_type(
        &mut self,
        browse_name: &str,
        base: Option<&NodeId>,
        data_type: NodeId,
        value_rank: i32,
        is_abstract: bool,
    ) -> Result<NodeId, AddressSpaceError> {
        let browse_name = self.browse_name(browse_name)?;
        let base = base.cloned().unwrap_or(ids::BASE_DATA_VARIABLE_TYPE);
        self.require(&base, &[NodeClass::VariableType])?;
        self.require(&data_type, &[NodeClass::DataType])?;
        let id = self.new_id(None)?;
        let node = Node::new(
            id,
            browse_name.clone(),
            LocalizedText::text(browse_name.name.clone()),
            NodeKind::VariableType(VariableTypeAttributes {
                value: DataValue::default(),
                data_type,
                value_rank,
                array_dimensions: None,
                is_abstract,
            }),
        );
        self.insert(node, Some((&base, ids::HAS_SUBTYPE)), None)
    }

    /// Add a method with its InputArguments / OutputArguments properties (node-opcua
    /// `namespace.addMethod` + `bindMethod`).
    pub fn add_method(&mut self, m: MethodOptions) -> Result<NodeId, AddressSpaceError> {
        let browse_name = self.browse_name(&m.browse_name)?;
        self.require(&m.component_of, &[NodeClass::Object, NodeClass::ObjectType])?;
        let id = self.new_id(m.node_id)?;
        let mut node = Node::new(
            id,
            browse_name.clone(),
            m.display_name
                .unwrap_or_else(|| LocalizedText::text(browse_name.name.clone())),
            NodeKind::Method(MethodAttributes {
                executable: true,
                user_executable: m.user_executable,
                handler: Some(m.handler),
            }),
        );
        node.description = m.description.unwrap_or_default();
        let id = self.insert(node, Some((&m.component_of, ids::HAS_COMPONENT)), None)?;
        let is_type = self
            .space
            .find_node(&m.component_of)
            .is_some_and(|n| n.node_class() == NodeClass::ObjectType);
        if is_type {
            self.space.add_reference(
                &id,
                &ids::HAS_MODELLING_RULE,
                &ids::MODELLING_RULE_MANDATORY,
                true,
            )?;
        }
        for (name, args) in [
            ("InputArguments", m.input_arguments),
            ("OutputArguments", m.output_arguments),
        ] {
            if args.is_empty() {
                continue;
            }
            let list: Vec<ExtensionObject> = args.into_iter().map(ExtensionObject::from_value).collect();
            let n = u32::try_from(list.len()).unwrap_or(u32::MAX);
            let value = Variant::Array(Box::new(VariantArray::new(list.into())));
            self.add_variable(VariableOptions {
                browse_name: format!("0:{name}"),
                property_of: Some(id.clone()),
                data_type: ids::ARGUMENT,
                value_rank: 1,
                array_dimensions: Some(vec![n]),
                value: VariableValue::Static(DataValue::new(value)),
                ..Default::default()
            })?;
        }
        Ok(id)
    }

    /// Add a reference (node-opcua `node.addReference({ referenceType, nodeId, isForward })`).
    pub fn add_reference(
        &mut self,
        source: &NodeId,
        reference_type: &NodeId,
        target: &NodeId,
        is_forward: bool,
    ) -> Result<(), AddressSpaceError> {
        self.require(reference_type, &[NodeClass::ReferenceType])?;
        self.require(source, &[])?;
        self.require(target, &[])?;
        self.space
            .add_reference(source, reference_type, target, is_forward)
    }

    /// Delete a node and its references (node-opcua `namespace.deleteNode`).
    pub fn delete_node(&mut self, id: &NodeId) -> Result<(), AddressSpaceError> {
        self.space.delete_node(id)
    }
}

fn parent_of<'p>(
    organized_by: Option<&'p NodeId>,
    component_of: Option<&'p NodeId>,
    property_of: Option<&'p NodeId>,
) -> Result<Option<(&'p NodeId, NodeId)>, AddressSpaceError> {
    let all = [
        organized_by.map(|p| (p, ids::ORGANIZES)),
        component_of.map(|p| (p, ids::HAS_COMPONENT)),
        property_of.map(|p| (p, ids::HAS_PROPERTY)),
    ];
    let mut found = all.into_iter().flatten();
    let first = found.next();
    if found.next().is_some() {
        return Err(AddressSpaceError::InvalidArgument(
            "only one of organized_by / component_of / property_of may be set".into(),
        ));
    }
    Ok(first)
}
