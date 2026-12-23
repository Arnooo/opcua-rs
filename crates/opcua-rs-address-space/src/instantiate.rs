//! Type instantiation (port of node-opcua `UAObjectType.instantiate()` /
//! `UAVariableType.instantiate()`).
//!
//! The instance gets a copy of every InstanceDeclaration of its type definition and of the
//! supertypes and interfaces of that type (most derived declaration wins when browse names
//! clash) whose ModellingRule is `Mandatory`, plus the `Optional` ones listed in
//! [`InstantiateOptions::optionals`]. Placeholders (`MandatoryPlaceholder`,
//! `OptionalPlaceholder`), `ExposesItsArray` and declarations without modelling rule are not
//! instantiated. Each copied child is itself instantiated recursively from its own
//! declaration children and from its type definition. References between declarations of
//! the same type (non-hierarchical, e.g. `HasCause`) are recreated between the copies.
//! Methods are copied without handler: calls fall back to the handler bound on the
//! declaration of the type (see [`AddressSpace::method_handler`]), or a handler can be bound
//! on the instance method with [`AddressSpace::bind_method`].

use std::collections::{HashMap, HashSet};

use opcua_rs_types::{
    AccessLevelType, DataValue, Identifier, LocalizedText, NodeClass, NodeId, ObjectId, QualifiedName,
    ReferenceTypeId,
};

use crate::address_space::AddressSpace;
use crate::error::AddressSpaceError;
use crate::ids;
use crate::node::{Node, NodeKind, ObjectAttributes, Reference, VariableAttributes, VariableValue};

/// Maximum nesting depth of an instantiated hierarchy.
pub const MAX_INSTANTIATE_DEPTH: usize = 32;
/// Maximum number of nodes created by one instantiation.
pub const MAX_INSTANTIATE_NODES: usize = 100_000;

/// The ModellingRule of an InstanceDeclaration (Part 3 §6.4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModellingRule {
    /// `Mandatory`: instantiated.
    Mandatory,
    /// `Optional`: instantiated on request.
    Optional,
    /// `ExposesItsArray`.
    ExposesItsArray,
    /// `MandatoryPlaceholder`: not instantiated.
    MandatoryPlaceholder,
    /// `OptionalPlaceholder`: not instantiated.
    OptionalPlaceholder,
}

impl ModellingRule {
    /// The NodeId of the modelling rule object.
    pub const fn node_id(self) -> NodeId {
        match self {
            Self::Mandatory => ObjectId::ModellingRule_Mandatory.node_id(),
            Self::Optional => ObjectId::ModellingRule_Optional.node_id(),
            Self::ExposesItsArray => ObjectId::ModellingRule_ExposesItsArray.node_id(),
            Self::MandatoryPlaceholder => ObjectId::ModellingRule_MandatoryPlaceholder.node_id(),
            Self::OptionalPlaceholder => ObjectId::ModellingRule_OptionalPlaceholder.node_id(),
        }
    }

    /// The modelling rule of this NodeId.
    pub fn from_node_id(id: &NodeId) -> Option<Self> {
        [
            Self::Mandatory,
            Self::Optional,
            Self::ExposesItsArray,
            Self::MandatoryPlaceholder,
            Self::OptionalPlaceholder,
        ]
        .into_iter()
        .find(|r| &r.node_id() == id)
    }
}

/// How the NodeIds of the instance and its children are chosen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NodeIdStrategy {
    /// Numeric ids generated in the target namespace (`ns=<ns>;i=1000` and up).
    #[default]
    Numeric,
    /// Stable string ids built from the browse path: the root id is
    /// [`InstantiateOptions::node_id`] (its string or GUID identifier) or the browse name of the root;
    /// a child id is `<parent id>-<child browse name>` (node-opcua convention).
    BrowsePath,
}

/// Options of [`AddressSpace::instantiate_object`] / [`AddressSpace::instantiate_variable`]
/// (node-opcua `type.instantiate({...})`).
#[derive(Debug, Clone, Default)]
pub struct InstantiateOptions {
    /// Browse name of the instance (required).
    pub browse_name: QualifiedName,
    /// Display name (defaults to the browse name).
    pub display_name: Option<LocalizedText>,
    /// Description (defaults to the description of the type).
    pub description: Option<LocalizedText>,
    /// Explicit NodeId of the instance.
    pub node_id: Option<NodeId>,
    /// Namespace of the created nodes (default: namespace of `node_id`, else of
    /// `browse_name` when not 0, else namespace 1 when registered, else 0).
    pub namespace: Option<u16>,
    /// NodeId allocation of the instance and its children.
    pub node_id_strategy: NodeIdStrategy,
    /// Parent referencing the instance with `Organizes`.
    pub organized_by: Option<NodeId>,
    /// Parent referencing the instance with `HasComponent`.
    pub component_of: Option<NodeId>,
    /// Parent referencing the instance with `HasProperty` (variables only).
    pub property_of: Option<NodeId>,
    /// Optional children to instantiate, as browse-name paths relative to the instance
    /// (`"EngineeringUnits"`, `"Child.SubChild"`; names without namespace prefix).
    pub optionals: Vec<String>,
    /// Instantiate every `Optional` child.
    pub all_optionals: bool,
    /// Keep the `HasModellingRule` references on the copies (instantiation inside a type).
    pub copy_modelling_rules: bool,
    /// ModellingRule of the instance itself (when it is an InstanceDeclaration of a type).
    pub modelling_rule: Option<ModellingRule>,
    /// EventNotifier of an object instance (default: 0).
    pub event_notifier: Option<u8>,
    /// Variables: DataType (default: the one of the variable type).
    pub data_type: Option<NodeId>,
    /// Variables: ValueRank (default: the one of the variable type).
    pub value_rank: Option<i32>,
    /// Variables: ArrayDimensions.
    pub array_dimensions: Option<Vec<u32>>,
    /// Variables: value (default: the default value of the variable type).
    pub value: Option<VariableValue>,
    /// Variables: AccessLevel (default CurrentRead).
    pub access_level: Option<AccessLevelType>,
    /// Variables: UserAccessLevel (default: `access_level`).
    pub user_access_level: Option<AccessLevelType>,
    /// Variables: MinimumSamplingInterval.
    pub minimum_sampling_interval: Option<f64>,
    /// Variables: Historizing.
    pub historizing: Option<bool>,
}

/// One node to create.
struct Planned {
    /// The declaration copied (`None` for the root).
    decl: Option<NodeId>,
    /// Index of the parent in the plan (`None` for the root).
    parent: Option<usize>,
    /// Reference from the parent.
    reference_type: NodeId,
    /// Browse name.
    browse_name: QualifiedName,
    /// NodeId assigned in the mutable phase.
    id: NodeId,
}

impl AddressSpace {
    /// The ModellingRule of a node (`HasModellingRule` target).
    pub fn modelling_rule(&self, id: &NodeId) -> Option<ModellingRule> {
        self.nodes
            .get(id)?
            .forward_targets(ids::HAS_MODELLING_RULE)
            .find_map(ModellingRule::from_node_id)
    }

    /// Set (replace) the ModellingRule of a node, typically an InstanceDeclaration built
    /// with the [`NamespaceBuilder`](crate::NamespaceBuilder) under an ObjectType
    /// (node-opcua `modellingRule: "Mandatory"`).
    pub fn set_modelling_rule(
        &mut self,
        id: &NodeId,
        rule: Option<ModellingRule>,
    ) -> Result<(), AddressSpaceError> {
        let current: Vec<NodeId> = self
            .nodes
            .get(id)
            .ok_or_else(|| AddressSpaceError::NodeNotFound(id.clone()))?
            .forward_targets(ids::HAS_MODELLING_RULE)
            .cloned()
            .collect();
        for t in current {
            self.delete_reference(id, &ids::HAS_MODELLING_RULE, &t, true);
        }
        if let Some(r) = rule {
            self.add_reference(id, &ids::HAS_MODELLING_RULE, &r.node_id(), true)?;
        }
        Ok(())
    }

    /// `type_id` followed by its supertypes and the interfaces (with their supertypes) of
    /// each of them.
    fn type_chain(&self, type_id: &NodeId) -> Vec<NodeId> {
        let mut out: Vec<NodeId> = Vec::new();
        let mut cur = Some(type_id.clone());
        for _ in 0..64 {
            let Some(t) = cur else { break };
            if !out.contains(&t) {
                out.push(t.clone());
            }
            cur = self.supertype(&t).cloned();
        }
        let interfaces: Vec<NodeId> = out
            .iter()
            .filter_map(|t| self.nodes.get(t))
            .flat_map(|n| {
                n.forward_targets(ReferenceTypeId::HasInterface.node_id())
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .collect();
        for i in interfaces {
            let mut cur = Some(i);
            for _ in 0..64 {
                let Some(t) = cur else { break };
                if !out.contains(&t) {
                    out.push(t.clone());
                }
                cur = self.supertype(&t).cloned();
            }
        }
        out
    }

    /// Forward Aggregates / Organizes children of a node, as (reference type, child).
    fn member_refs(&self, id: &NodeId) -> Vec<(NodeId, NodeId)> {
        let Some(node) = self.nodes.get(id) else {
            return Vec::new();
        };
        node.references
            .iter()
            .filter(|r| {
                r.is_forward
                    && (self.is_subtype_of(&r.reference_type, &ids::AGGREGATES)
                        || self.is_subtype_of(&r.reference_type, &ids::ORGANIZES))
            })
            .map(|r| (r.reference_type.clone(), r.target.clone()))
            .collect()
    }

    /// Plan the children of `parent_index` (declaration `decl`, type definition `type_def`).
    #[allow(clippy::too_many_arguments)]
    fn plan_children(
        &self,
        plan: &mut Vec<Planned>,
        parent_index: usize,
        decl: Option<&NodeId>,
        type_def: Option<&NodeId>,
        path: &str,
        opts: &InstantiateOptions,
        depth: usize,
    ) -> Result<(), AddressSpaceError> {
        if depth > MAX_INSTANTIATE_DEPTH {
            return Err(AddressSpaceError::LimitExceeded(format!(
                "instantiation deeper than {MAX_INSTANTIATE_DEPTH} levels (recursive type?)"
            )));
        }
        let decl_is_method = decl
            .and_then(|d| self.nodes.get(d))
            .is_some_and(|n| n.node_class() == NodeClass::Method);
        // (reference type, declaration, always copied)
        let mut members: Vec<(NodeId, NodeId, bool)> = Vec::new();
        let mut names: HashSet<QualifiedName> = HashSet::new();
        let mut push =
            |members: &mut Vec<(NodeId, NodeId, bool)>, list: Vec<(NodeId, NodeId)>, always: bool| {
                for (rt, child) in list {
                    let Some(n) = self.nodes.get(&child) else { continue };
                    if names.insert(n.browse_name.clone()) {
                        members.push((rt, child, always));
                    }
                }
            };
        if let Some(d) = decl {
            push(&mut members, self.member_refs(d), decl_is_method);
        }
        if let Some(t) = type_def {
            for ty in self.type_chain(t) {
                push(&mut members, self.member_refs(&ty), false);
            }
        }
        for (rt, child, always) in members {
            let Some(node) = self.nodes.get(&child) else {
                continue;
            };
            let child_path = if path.is_empty() {
                node.browse_name.name.as_str().to_owned()
            } else {
                format!("{path}.{}", node.browse_name.name.as_str())
            };
            let include = always
                || match self.modelling_rule(&child) {
                    Some(ModellingRule::Mandatory) => true,
                    Some(ModellingRule::Optional) => {
                        opts.all_optionals || opts.optionals.iter().any(|o| o == &child_path)
                    }
                    _ => false,
                };
            if !include {
                continue;
            }
            if plan.len() >= MAX_INSTANTIATE_NODES {
                return Err(AddressSpaceError::LimitExceeded(
                    "instantiation creates too many nodes".into(),
                ));
            }
            plan.push(Planned {
                decl: Some(child.clone()),
                parent: Some(parent_index),
                reference_type: rt,
                browse_name: node.browse_name.clone(),
                id: NodeId::NULL,
            });
            let index = plan.len() - 1;
            let child_type = match node.node_class() {
                NodeClass::Object | NodeClass::Variable => node.type_definition().cloned(),
                _ => None,
            };
            self.plan_children(
                plan,
                index,
                Some(&child),
                child_type.as_ref(),
                &child_path,
                opts,
                depth + 1,
            )?;
        }
        Ok(())
    }

    pub(crate) fn instantiate(
        &mut self,
        type_id: &NodeId,
        expected: NodeClass,
        opts: InstantiateOptions,
        parent_override: Option<(NodeId, NodeId)>,
    ) -> Result<NodeId, AddressSpaceError> {
        let ty = self
            .nodes
            .get(type_id)
            .ok_or_else(|| AddressSpaceError::NodeNotFound(type_id.clone()))?;
        let is_abstract = match &ty.kind {
            NodeKind::ObjectType(t) if expected == NodeClass::ObjectType => t.is_abstract,
            NodeKind::VariableType(t) if expected == NodeClass::VariableType => t.is_abstract,
            _ => return Err(AddressSpaceError::InvalidNodeClass(type_id.clone())),
        };
        if is_abstract {
            return Err(AddressSpaceError::InvalidArgument(format!(
                "type {type_id} is abstract and cannot be instantiated"
            )));
        }
        if opts.browse_name.is_null() || opts.browse_name.name.is_empty() {
            return Err(AddressSpaceError::InvalidArgument("empty browse name".into()));
        }
        let parents = [
            opts.organized_by.clone().map(|p| (p, ids::ORGANIZES)),
            opts.component_of.clone().map(|p| (p, ids::HAS_COMPONENT)),
            opts.property_of.clone().map(|p| (p, ids::HAS_PROPERTY)),
        ];
        let mut parents = parents.into_iter().flatten();
        let mut parent = parents.next();
        if parents.next().is_some() {
            return Err(AddressSpaceError::InvalidArgument(
                "only one of organized_by / component_of / property_of may be set".into(),
            ));
        }
        if parent_override.is_some() {
            parent = parent_override;
        }
        if let Some((p, rt)) = &parent {
            if !self.nodes.contains_key(p) {
                return Err(AddressSpaceError::NodeNotFound(p.clone()));
            }
            if *rt == ids::HAS_PROPERTY && expected != NodeClass::VariableType {
                return Err(AddressSpaceError::InvalidArgument(
                    "only variables can be properties".into(),
                ));
            }
        }
        let ns = opts
            .namespace
            .or(opts.node_id.as_ref().map(|n| n.namespace))
            .or((opts.browse_name.namespace_index != 0).then_some(opts.browse_name.namespace_index))
            .unwrap_or(if self.namespaces.len() > 1 { 1 } else { 0 });
        if usize::from(ns) >= self.namespaces.len() {
            return Err(AddressSpaceError::NamespaceUnknown(ns));
        }

        // ---- planning (read only)
        let mut plan = vec![Planned {
            decl: None,
            parent: None,
            reference_type: parent.as_ref().map(|(_, r)| r.clone()).unwrap_or(NodeId::NULL),
            browse_name: opts.browse_name.clone(),
            id: NodeId::NULL,
        }];
        self.plan_children(&mut plan, 0, None, Some(type_id), "", &opts, 1)?;

        // ---- node ids
        let mut taken: HashSet<NodeId> = HashSet::new();
        let mut string_ids: Vec<String> = Vec::with_capacity(plan.len());
        for i in 0..plan.len() {
            let id = if i == 0 {
                match &opts.node_id {
                    Some(id) => id.clone(),
                    None => match opts.node_id_strategy {
                        NodeIdStrategy::Numeric => self.generate_node_id(ns),
                        NodeIdStrategy::BrowsePath => {
                            NodeId::string(ns, opts.browse_name.name.as_str().to_owned())
                        }
                    },
                }
            } else {
                match opts.node_id_strategy {
                    NodeIdStrategy::Numeric => loop {
                        let id = self.generate_node_id(ns);
                        if !taken.contains(&id) {
                            break id;
                        }
                    },
                    NodeIdStrategy::BrowsePath => {
                        let parent = plan.get(i).and_then(|p| p.parent).unwrap_or(0);
                        let base = string_ids.get(parent).cloned().unwrap_or_default();
                        let name = plan
                            .get(i)
                            .map(|p| p.browse_name.name.as_str().to_owned())
                            .unwrap_or_default();
                        NodeId::string(ns, format!("{base}-{name}"))
                    }
                }
            };
            if id.is_null() {
                return Err(AddressSpaceError::InvalidArgument("null node id".into()));
            }
            if usize::from(id.namespace) >= self.namespaces.len() {
                return Err(AddressSpaceError::NamespaceUnknown(id.namespace));
            }
            if self.nodes.contains_key(&id) || !taken.insert(id.clone()) {
                return Err(AddressSpaceError::NodeIdExists(id));
            }
            string_ids.push(match &id.identifier {
                Identifier::String(s) => s.as_str().to_owned(),
                Identifier::Guid(g) => g.to_string(),
                _ => opts.browse_name.name.as_str().to_owned(),
            });
            if let Some(p) = plan.get_mut(i) {
                p.id = id;
            }
        }

        // ---- build nodes (read only)
        let decl_map: HashMap<NodeId, NodeId> = plan
            .iter()
            .filter_map(|p| p.decl.clone().map(|d| (d, p.id.clone())))
            .collect();
        let mut new_nodes: Vec<Node> = Vec::with_capacity(plan.len());
        let ty = self
            .nodes
            .get(type_id)
            .ok_or_else(|| AddressSpaceError::NodeNotFound(type_id.clone()))?;
        for (i, p) in plan.iter().enumerate() {
            let mut node = if i == 0 {
                let kind = match &ty.kind {
                    NodeKind::VariableType(t) => {
                        let access = opts.access_level.unwrap_or(AccessLevelType::CURRENT_READ);
                        let mut value = opts
                            .value
                            .clone()
                            .unwrap_or_else(|| VariableValue::Static(t.value.clone()));
                        stamp(&mut value);
                        NodeKind::Variable(VariableAttributes {
                            value,
                            data_type: opts.data_type.clone().unwrap_or_else(|| t.data_type.clone()),
                            value_rank: opts.value_rank.unwrap_or(t.value_rank),
                            array_dimensions: opts
                                .array_dimensions
                                .clone()
                                .or_else(|| t.array_dimensions.clone()),
                            access_level: access,
                            user_access_level: opts.user_access_level.unwrap_or(access),
                            minimum_sampling_interval: opts.minimum_sampling_interval.unwrap_or(0.0),
                            historizing: opts.historizing.unwrap_or(false),
                        })
                    }
                    _ => NodeKind::Object(ObjectAttributes {
                        event_notifier: opts.event_notifier.unwrap_or(0),
                    }),
                };
                let mut n = Node::new(
                    p.id.clone(),
                    opts.browse_name.clone(),
                    opts.display_name
                        .clone()
                        .unwrap_or_else(|| LocalizedText::text(opts.browse_name.name.clone())),
                    kind,
                );
                n.description = opts.description.clone().unwrap_or_else(|| ty.description.clone());
                n.references.push(Reference {
                    reference_type: ids::HAS_TYPE_DEFINITION,
                    is_forward: true,
                    target: type_id.clone(),
                });
                if let Some(rule) = opts.modelling_rule {
                    n.references.push(Reference {
                        reference_type: ids::HAS_MODELLING_RULE,
                        is_forward: true,
                        target: rule.node_id(),
                    });
                }
                if let Some((parent, rt)) = &parent {
                    n.references.push(Reference {
                        reference_type: rt.clone(),
                        is_forward: false,
                        target: parent.clone(),
                    });
                }
                n
            } else {
                let decl_id = p
                    .decl
                    .as_ref()
                    .ok_or_else(|| AddressSpaceError::InvalidArgument("plan".into()))?;
                let decl = self
                    .nodes
                    .get(decl_id)
                    .ok_or_else(|| AddressSpaceError::NodeNotFound(decl_id.clone()))?;
                let mut kind = decl.kind.clone();
                match &mut kind {
                    NodeKind::Method(m) => m.handler = None,
                    NodeKind::Variable(v) => {
                        if let VariableValue::Bound { get, .. } = &v.value {
                            v.value = VariableValue::Static(get());
                        }
                        stamp(&mut v.value);
                    }
                    _ => {}
                }
                let mut n = Node::new(
                    p.id.clone(),
                    decl.browse_name.clone(),
                    decl.display_name.clone(),
                    kind,
                );
                n.description = decl.description.clone();
                n.write_mask = decl.write_mask;
                n.user_write_mask = decl.user_write_mask;
                let parent_id = p
                    .parent
                    .and_then(|i| plan.get(i))
                    .map(|pp| pp.id.clone())
                    .unwrap_or_default();
                n.references.push(Reference {
                    reference_type: p.reference_type.clone(),
                    is_forward: false,
                    target: parent_id,
                });
                for r in &decl.references {
                    if !r.is_forward {
                        continue;
                    }
                    if r.reference_type == ids::HAS_TYPE_DEFINITION {
                        n.references.push(r.clone());
                        continue;
                    }
                    if r.reference_type == ids::HAS_MODELLING_RULE {
                        if opts.copy_modelling_rules {
                            n.references.push(r.clone());
                        }
                        continue;
                    }
                    if self.is_subtype_of(&r.reference_type, &ids::HIERARCHICAL_REFERENCES) {
                        continue;
                    }
                    // non-hierarchical reference: re-target to the copy when it points
                    // inside the instantiated hierarchy
                    let target = decl_map
                        .get(&r.target)
                        .cloned()
                        .unwrap_or_else(|| r.target.clone());
                    n.references.push(Reference {
                        reference_type: r.reference_type.clone(),
                        is_forward: true,
                        target,
                    });
                }
                n
            };
            node.references.dedup();
            new_nodes.push(node);
        }

        // ---- insert
        let root = plan.first().map(|p| p.id.clone()).unwrap_or_default();
        for node in new_nodes {
            self.add_node(node)?;
        }
        Ok(root)
    }

    /// Instantiate an ObjectType (node-opcua `objectType.instantiate(options)`): creates the
    /// object, its mandatory (and requested optional) children recursively, and returns the
    /// NodeId of the object.
    ///
    /// Errors: `NodeNotFound` (type or parent), `InvalidNodeClass` (not an ObjectType),
    /// `InvalidArgument` (abstract type, empty browse name, several parents),
    /// `NodeIdExists`, `NamespaceUnknown`, `LimitExceeded` (recursive mandatory children).
    /// The address space is unchanged on error.
    pub fn instantiate_object(
        &mut self,
        type_id: &NodeId,
        options: InstantiateOptions,
    ) -> Result<NodeId, AddressSpaceError> {
        self.instantiate(type_id, NodeClass::ObjectType, options, None)
    }

    /// Instantiate a VariableType (node-opcua `variableType.instantiate(options)`), e.g. an
    /// `AnalogItemType` with its mandatory `EURange` property.
    pub fn instantiate_variable(
        &mut self,
        type_id: &NodeId,
        options: InstantiateOptions,
    ) -> Result<NodeId, AddressSpaceError> {
        self.instantiate(type_id, NodeClass::VariableType, options, None)
    }
}

fn stamp(value: &mut VariableValue) {
    if let VariableValue::Static(dv) = value {
        let now = opcua_rs_types::DateTime::now();
        if dv.value.is_some() || dv.status.is_some() {
            dv.source_timestamp = Some(now);
            dv.server_timestamp = Some(now);
        } else {
            *dv = DataValue {
                source_timestamp: Some(now),
                server_timestamp: Some(now),
                ..Default::default()
            };
        }
    }
}
