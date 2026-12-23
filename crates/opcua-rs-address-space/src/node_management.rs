//! NodeManagement services at the model level (Part 4 §5.7: AddNodes, AddReferences,
//! DeleteNodes, DeleteReferences). Port of node-opcua `addNodes` / `addReferences` /
//! `deleteNodes` / `deleteReferences` of `ServerEngine` + `namespace.addXXX`.
//!
//! Every operation checks the caller's permissions on the node it modifies (AddNode on the
//! parent, DeleteNode on the deleted node, AddReference / RemoveReference on the source).
//! When no RolePermissions apply these permissions belong to the ConfigureAdmin and
//! SecurityAdmin roles only (administrators have both): anonymous and plain authenticated
//! users get `BadUserAccessDenied`. The nodes of namespace 0 cannot be deleted; nodes can be added
//! below its objects, not to its types (except subtypes).

use opcua_rs_types::{
    AccessLevelType, AddNodesItem, AddNodesResult, AddReferencesItem,
    DataTypeAttributes as UaDataTypeAttributes, DataValue, DeleteNodesItem, DeleteReferencesItem,
    ExpandedNodeId, ExtensionObject, ExtensionObjectBody, LocalizedText,
    MethodAttributes as UaMethodAttributes, NodeClass, NodeId, ObjectAttributes as UaObjectAttributes,
    ObjectTypeAttributes as UaObjectTypeAttributes, PermissionType,
    ReferenceTypeAttributes as UaReferenceTypeAttributes, StatusCode, UaStructure,
    VariableAttributes as UaVariableAttributes, VariableTypeAttributes as UaVariableTypeAttributes, Variant,
    ViewAttributes as UaViewAttributes,
};

use crate::address_space::AddressSpace;
use crate::ids;
use crate::instantiate::InstantiateOptions;
use crate::node::{
    AccessContext, DataTypeAttributes, MethodAttributes, Node, NodeKind, ObjectTypeAttributes,
    ReferenceTypeAttributes, VariableTypeAttributes, VariableValue, ViewAttributes,
};

/// `NodeAttributesMask` bits (Part 4 §7.20).
mod mask {
    pub const ACCESS_LEVEL: u32 = 1;
    pub const ARRAY_DIMENSIONS: u32 = 1 << 1;
    pub const CONTAINS_NO_LOOPS: u32 = 1 << 3;
    pub const DATA_TYPE: u32 = 1 << 4;
    pub const DESCRIPTION: u32 = 1 << 5;
    pub const DISPLAY_NAME: u32 = 1 << 6;
    pub const EVENT_NOTIFIER: u32 = 1 << 7;
    pub const EXECUTABLE: u32 = 1 << 8;
    pub const HISTORIZING: u32 = 1 << 9;
    pub const INVERSE_NAME: u32 = 1 << 10;
    pub const IS_ABSTRACT: u32 = 1 << 11;
    pub const MINIMUM_SAMPLING_INTERVAL: u32 = 1 << 12;
    pub const SYMMETRIC: u32 = 1 << 15;
    pub const USER_ACCESS_LEVEL: u32 = 1 << 16;
    pub const USER_EXECUTABLE: u32 = 1 << 17;
    pub const USER_WRITE_MASK: u32 = 1 << 18;
    pub const VALUE_RANK: u32 = 1 << 19;
    pub const WRITE_MASK: u32 = 1 << 20;
    pub const VALUE: u32 = 1 << 21;
}

/// Maximum number of operations of one NodeManagement call (`BadTooManyOperations` above).
pub const MAX_NODE_MANAGEMENT_OPERATIONS: usize = 10_000;

fn decode_attributes<T: UaStructure>(eo: &ExtensionObject) -> Option<T> {
    match &eo.body {
        ExtensionObjectBody::None => None,
        _ => eo.inner_as::<T>().cloned().or_else(|| {
            eo.decode_inner::<T>(&opcua_rs_types::DecodingOptions::default())
                .ok()
        }),
    }
}

/// `true` when bit `b` of the `SpecifiedAttributes` mask is set (unspecified attributes take
/// their default value).
fn has(m: u32, b: u32) -> bool {
    m & b != 0
}

fn display(m: u32, d: &LocalizedText, browse_name: &str) -> LocalizedText {
    if has(m, mask::DISPLAY_NAME) && !d.text.as_str().is_empty() {
        d.clone()
    } else {
        LocalizedText::text(browse_name)
    }
}

/// Attributes common to every node class.
struct Common {
    display_name: LocalizedText,
    description: LocalizedText,
    write_mask: u32,
    user_write_mask: u32,
}

fn common(
    m: u32,
    display_name: &LocalizedText,
    description: &LocalizedText,
    wm: u32,
    uwm: u32,
    name: &str,
) -> Common {
    Common {
        display_name: display(m, display_name, name),
        description: if has(m, mask::DESCRIPTION) {
            description.clone()
        } else {
            LocalizedText::default()
        },
        write_mask: if has(m, mask::WRITE_MASK) { wm } else { 0 },
        user_write_mask: if has(m, mask::USER_WRITE_MASK) { uwm } else { 0 },
    }
}

impl AddressSpace {
    /// A local NodeId from an ExpandedNodeId (server index 0; a namespace URI must be
    /// registered).
    fn local_id(&self, e: &ExpandedNodeId) -> Option<NodeId> {
        if e.server_index != 0 {
            return None;
        }
        if e.namespace_uri.is_null() || e.namespace_uri.as_str().is_empty() {
            return Some(e.node_id.clone());
        }
        let ns = self.namespace_index(e.namespace_uri.as_str())?;
        let mut id = e.node_id.clone();
        id.namespace = ns;
        Some(id)
    }

    fn class_of(&self, id: &NodeId) -> Option<NodeClass> {
        self.nodes.get(id).map(Node::node_class)
    }

    /// Is a reference of type `rt` allowed from a `source` node to a `target` node?
    fn reference_allowed(&self, source: NodeClass, rt: &NodeId, target: NodeClass) -> bool {
        use NodeClass as C;
        let is_type = |c: C| {
            matches!(
                c,
                C::ObjectType | C::VariableType | C::ReferenceType | C::DataType
            )
        };
        if self.is_subtype_of(rt, &ids::HAS_SUBTYPE) {
            return is_type(source) && source == target;
        }
        if *rt == ids::HAS_TYPE_DEFINITION {
            return matches!(
                (source, target),
                (C::Object, C::ObjectType) | (C::Variable, C::VariableType)
            );
        }
        if is_type(target) {
            // types hang below their supertype only
            return false;
        }
        if self.is_subtype_of(rt, &ids::HAS_PROPERTY) {
            return target == C::Variable && source != C::ReferenceType;
        }
        if self.is_subtype_of(rt, &ids::HAS_COMPONENT) {
            return match target {
                C::Method => matches!(source, C::Object | C::ObjectType),
                C::Object | C::Variable => {
                    matches!(
                        source,
                        C::Object | C::ObjectType | C::Variable | C::VariableType | C::View
                    )
                }
                _ => false,
            };
        }
        true
    }

    fn check_reference_type(&self, rt: &NodeId) -> Result<(), StatusCode> {
        match self.nodes.get(rt).map(|n| &n.kind) {
            Some(NodeKind::ReferenceType(r)) if r.is_abstract => Err(StatusCode::BAD_REFERENCE_NOT_ALLOWED),
            Some(NodeKind::ReferenceType(_)) => Ok(()),
            _ => Err(StatusCode::BAD_REFERENCE_TYPE_ID_INVALID),
        }
    }

    /// The default namespace of nodes added without requested NodeId (namespace 1).
    fn own_namespace(&self) -> Option<u16> {
        (self.namespaces.len() > 1).then_some(1)
    }

    // ----------------------------------------------------------------- AddNodes

    /// AddNodes service (Part 4 §5.7.2): one result per item.
    ///
    /// Validation and status codes: `BadParentNodeIdInvalid` (parent unknown or not local),
    /// `BadReferenceTypeIdInvalid`, `BadReferenceNotAllowed` (abstract or non-hierarchical
    /// reference type, or a reference type that cannot link the parent and the new node),
    /// `BadNodeIdRejected` (remote, unknown namespace, namespace 0, no own namespace),
    /// `BadNodeIdExists`, `BadBrowseNameInvalid`, `BadBrowseNameDuplicated` (sibling with the
    /// same browse name), `BadNodeClassInvalid`, `BadTypeDefinitionInvalid` (missing,
    /// unknown, abstract or wrong class for Objects / Variables; present for other
    /// classes), `BadNodeAttributesInvalid` (attributes of another class or undecodable),
    /// `BadTypeMismatch` (value not matching the data type), `BadUserAccessDenied` (no
    /// AddNode permission on the parent). Objects and Variables are instantiated from their
    /// type definition (mandatory children are created).
    pub fn add_nodes(&mut self, items: &[AddNodesItem], ctx: &AccessContext) -> Vec<AddNodesResult> {
        if items.len() > MAX_NODE_MANAGEMENT_OPERATIONS {
            return items
                .iter()
                .map(|_| AddNodesResult {
                    status_code: StatusCode::BAD_TOO_MANY_OPERATIONS,
                    added_node_id: NodeId::NULL,
                })
                .collect();
        }
        items
            .iter()
            .map(|item| match self.add_nodes_item(item, ctx) {
                Ok(id) => AddNodesResult {
                    status_code: StatusCode::GOOD,
                    added_node_id: id,
                },
                Err(s) => AddNodesResult {
                    status_code: s,
                    added_node_id: NodeId::NULL,
                },
            })
            .collect()
    }

    fn add_nodes_item(&mut self, item: &AddNodesItem, ctx: &AccessContext) -> Result<NodeId, StatusCode> {
        let parent = self
            .local_id(&item.parent_node_id)
            .filter(|p| self.nodes.contains_key(p))
            .ok_or(StatusCode::BAD_PARENT_NODE_ID_INVALID)?;
        let parent_class = self
            .class_of(&parent)
            .ok_or(StatusCode::BAD_PARENT_NODE_ID_INVALID)?;
        let rt = item.reference_type_id.clone();
        self.check_reference_type(&rt)?;
        if !self.is_subtype_of(&rt, &ids::HIERARCHICAL_REFERENCES) {
            return Err(StatusCode::BAD_REFERENCE_NOT_ALLOWED);
        }
        let class = item.node_class;
        if class == NodeClass::Unspecified {
            return Err(StatusCode::BAD_NODE_CLASS_INVALID);
        }
        let requested = if item.requested_new_node_id.is_null() {
            None
        } else {
            let id = self
                .local_id(&item.requested_new_node_id)
                .ok_or(StatusCode::BAD_NODE_ID_REJECTED)?;
            if id.namespace == 0 || usize::from(id.namespace) >= self.namespaces.len() {
                return Err(StatusCode::BAD_NODE_ID_REJECTED);
            }
            if self.nodes.contains_key(&id) {
                return Err(StatusCode::BAD_NODE_ID_EXISTS);
            }
            Some(id)
        };
        if item.browse_name.is_null() || item.browse_name.name.is_empty() {
            return Err(StatusCode::BAD_BROWSE_NAME_INVALID);
        }
        if !self.reference_allowed(parent_class, &rt, class) {
            return Err(StatusCode::BAD_REFERENCE_NOT_ALLOWED);
        }
        if self.find_child(&parent, &item.browse_name).is_some() {
            return Err(StatusCode::BAD_BROWSE_NAME_DUPLICATED);
        }
        // type definition
        let type_definition = if item.type_definition.is_null() {
            None
        } else {
            Some(
                self.local_id(&item.type_definition)
                    .ok_or(StatusCode::BAD_TYPE_DEFINITION_INVALID)?,
            )
        };
        match (class, &type_definition) {
            (NodeClass::Object, Some(td)) => match self.nodes.get(td).map(|n| &n.kind) {
                Some(NodeKind::ObjectType(t)) if !t.is_abstract => {}
                _ => return Err(StatusCode::BAD_TYPE_DEFINITION_INVALID),
            },
            (NodeClass::Variable, Some(td)) => {
                match self.nodes.get(td).map(|n| &n.kind) {
                    Some(NodeKind::VariableType(t)) if !t.is_abstract => {}
                    _ => return Err(StatusCode::BAD_TYPE_DEFINITION_INVALID),
                }
                if self.is_subtype_of(&rt, &ids::HAS_PROPERTY) && *td != ids::PROPERTY_TYPE {
                    return Err(StatusCode::BAD_TYPE_DEFINITION_INVALID);
                }
            }
            (NodeClass::Object | NodeClass::Variable, None) => {
                return Err(StatusCode::BAD_TYPE_DEFINITION_INVALID);
            }
            (_, Some(_)) => return Err(StatusCode::BAD_TYPE_DEFINITION_INVALID),
            (_, None) => {}
        }
        if !self.has_permission(&parent, ctx, PermissionType::ADD_NODE)
            || (self.is_role_configuration(&parent) && !self.is_security_admin(ctx))
            || self.is_standard_member(&parent, &rt)
        {
            return Err(StatusCode::BAD_USER_ACCESS_DENIED);
        }
        if self.nodes.len() >= self.client_node_limit {
            return Err(StatusCode::BAD_RESOURCE_UNAVAILABLE);
        }
        let ns = match &requested {
            Some(id) => id.namespace,
            None => self.own_namespace().ok_or(StatusCode::BAD_NODE_ID_REJECTED)?,
        };
        let name = item.browse_name.name.as_str().to_owned();
        let attrs = &item.node_attributes;
        let invalid = StatusCode::BAD_NODE_ATTRIBUTES_INVALID;
        match class {
            NodeClass::Object => {
                let a: UaObjectAttributes = match decode_attributes(attrs) {
                    Some(a) => a,
                    None if matches!(attrs.body, ExtensionObjectBody::None) => UaObjectAttributes::default(),
                    None => return Err(invalid),
                };
                let m = a.specified_attributes;
                let c = common(
                    m,
                    &a.display_name,
                    &a.description,
                    a.write_mask,
                    a.user_write_mask,
                    &name,
                );
                let td = type_definition.unwrap_or(ids::BASE_OBJECT_TYPE);
                let id = self
                    .instantiate(
                        &td,
                        NodeClass::ObjectType,
                        InstantiateOptions {
                            browse_name: item.browse_name.clone(),
                            display_name: Some(c.display_name.clone()),
                            description: Some(c.description.clone()),
                            node_id: requested,
                            namespace: Some(ns),
                            event_notifier: has(m, mask::EVENT_NOTIFIER).then_some(a.event_notifier),
                            ..Default::default()
                        },
                        Some((parent, rt)),
                    )
                    .map_err(|e| e.status_code())?;
                self.apply_common(&id, &c);
                Ok(id)
            }
            NodeClass::Variable => {
                let a: UaVariableAttributes = match decode_attributes(attrs) {
                    Some(a) => a,
                    None if matches!(attrs.body, ExtensionObjectBody::None) => {
                        UaVariableAttributes::default()
                    }
                    None => return Err(invalid),
                };
                let m = a.specified_attributes;
                let c = common(
                    m,
                    &a.display_name,
                    &a.description,
                    a.write_mask,
                    a.user_write_mask,
                    &name,
                );
                let td = type_definition.unwrap_or(ids::BASE_DATA_VARIABLE_TYPE);
                let data_type =
                    (has(m, mask::DATA_TYPE) && !a.data_type.is_null()).then(|| a.data_type.clone());
                if let Some(dt) = &data_type
                    && !self.is_data_type(dt)
                {
                    return Err(invalid);
                }
                let value_rank = has(m, mask::VALUE_RANK).then_some(a.value_rank);
                let dims = if has(m, mask::ARRAY_DIMENSIONS) {
                    a.array_dimensions.clone()
                } else {
                    None
                };
                let value = if has(m, mask::VALUE) && !matches!(a.value, Variant::Empty) {
                    let dt = data_type
                        .clone()
                        .or_else(|| match self.nodes.get(&td).map(|n| &n.kind) {
                            Some(NodeKind::VariableType(t)) => Some(t.data_type.clone()),
                            _ => None,
                        });
                    let rank = value_rank.or_else(|| match self.nodes.get(&td).map(|n| &n.kind) {
                        Some(NodeKind::VariableType(t)) => Some(t.value_rank),
                        _ => None,
                    });
                    if let (Some(dt), Some(rank)) = (dt, rank) {
                        let s = self.check_value(&dt, rank, dims.as_deref(), &a.value);
                        if s.is_bad() {
                            return Err(s);
                        }
                    }
                    Some(VariableValue::Static(DataValue::new_now(a.value.clone())))
                } else {
                    None
                };
                let access = has(m, mask::ACCESS_LEVEL).then_some(AccessLevelType(a.access_level));
                let user_access = if has(m, mask::USER_ACCESS_LEVEL) {
                    Some(AccessLevelType(a.user_access_level))
                } else {
                    access
                };
                let id = self
                    .instantiate(
                        &td,
                        NodeClass::VariableType,
                        InstantiateOptions {
                            browse_name: item.browse_name.clone(),
                            display_name: Some(c.display_name.clone()),
                            description: Some(c.description.clone()),
                            node_id: requested,
                            namespace: Some(ns),
                            data_type,
                            value_rank,
                            array_dimensions: dims,
                            value,
                            access_level: access,
                            user_access_level: user_access,
                            minimum_sampling_interval: has(m, mask::MINIMUM_SAMPLING_INTERVAL)
                                .then_some(a.minimum_sampling_interval),
                            historizing: has(m, mask::HISTORIZING).then_some(a.historizing),
                            ..Default::default()
                        },
                        Some((parent, rt)),
                    )
                    .map_err(|e| e.status_code())?;
                self.apply_common(&id, &c);
                Ok(id)
            }
            _ => {
                let (c, kind) = self.plain_node_attributes(class, attrs, &name)?;
                let id = match requested {
                    Some(id) => id,
                    None => self.generate_node_id(ns),
                };
                let mut node = Node::new(id.clone(), item.browse_name.clone(), c.display_name.clone(), kind);
                node.description = c.description.clone();
                node.write_mask = c.write_mask;
                node.user_write_mask = c.user_write_mask;
                self.add_node(node).map_err(|e| e.status_code())?;
                if let Err(e) = self.add_reference(&parent, &rt, &id, true) {
                    let _ = self.delete_node(&id);
                    return Err(e.status_code());
                }
                Ok(id)
            }
        }
    }

    fn apply_common(&mut self, id: &NodeId, c: &Common) {
        if let Some(n) = self.nodes.get_mut(id) {
            n.write_mask = c.write_mask;
            n.user_write_mask = c.user_write_mask;
        }
    }

    fn plain_node_attributes(
        &self,
        class: NodeClass,
        attrs: &ExtensionObject,
        name: &str,
    ) -> Result<(Common, NodeKind), StatusCode> {
        let invalid = StatusCode::BAD_NODE_ATTRIBUTES_INVALID;
        let none = matches!(attrs.body, ExtensionObjectBody::None);
        macro_rules! get {
            ($t:ty) => {
                match decode_attributes::<$t>(attrs) {
                    Some(a) => a,
                    None if none => <$t>::default(),
                    None => return Err(invalid),
                }
            };
        }
        Ok(match class {
            NodeClass::Method => {
                let a = get!(UaMethodAttributes);
                let m = a.specified_attributes;
                (
                    common(
                        m,
                        &a.display_name,
                        &a.description,
                        a.write_mask,
                        a.user_write_mask,
                        name,
                    ),
                    NodeKind::Method(MethodAttributes {
                        executable: none || !has(m, mask::EXECUTABLE) || a.executable,
                        user_executable: none || !has(m, mask::USER_EXECUTABLE) || a.user_executable,
                        handler: None,
                    }),
                )
            }
            NodeClass::ObjectType => {
                let a = get!(UaObjectTypeAttributes);
                let m = a.specified_attributes;
                (
                    common(
                        m,
                        &a.display_name,
                        &a.description,
                        a.write_mask,
                        a.user_write_mask,
                        name,
                    ),
                    NodeKind::ObjectType(ObjectTypeAttributes {
                        is_abstract: has(m, mask::IS_ABSTRACT) && a.is_abstract,
                    }),
                )
            }
            NodeClass::VariableType => {
                let a = get!(UaVariableTypeAttributes);
                let m = a.specified_attributes;
                let data_type = if has(m, mask::DATA_TYPE) && !a.data_type.is_null() {
                    if !self.is_data_type(&a.data_type) {
                        return Err(invalid);
                    }
                    a.data_type.clone()
                } else {
                    NodeId::numeric(0, 24)
                };
                let value_rank = if has(m, mask::VALUE_RANK) {
                    a.value_rank
                } else {
                    -2
                };
                (
                    common(
                        m,
                        &a.display_name,
                        &a.description,
                        a.write_mask,
                        a.user_write_mask,
                        name,
                    ),
                    NodeKind::VariableType(VariableTypeAttributes {
                        value: if has(m, mask::VALUE) && !matches!(a.value, Variant::Empty) {
                            DataValue::new(a.value.clone())
                        } else {
                            DataValue::default()
                        },
                        data_type,
                        value_rank,
                        array_dimensions: if has(m, mask::ARRAY_DIMENSIONS) {
                            a.array_dimensions.clone()
                        } else {
                            None
                        },
                        is_abstract: has(m, mask::IS_ABSTRACT) && a.is_abstract,
                    }),
                )
            }
            NodeClass::ReferenceType => {
                let a = get!(UaReferenceTypeAttributes);
                let m = a.specified_attributes;
                (
                    common(
                        m,
                        &a.display_name,
                        &a.description,
                        a.write_mask,
                        a.user_write_mask,
                        name,
                    ),
                    NodeKind::ReferenceType(ReferenceTypeAttributes {
                        is_abstract: has(m, mask::IS_ABSTRACT) && a.is_abstract,
                        symmetric: has(m, mask::SYMMETRIC) && a.symmetric,
                        inverse_name: (has(m, mask::INVERSE_NAME)
                            && !a.inverse_name.text.as_str().is_empty())
                        .then(|| a.inverse_name.clone()),
                    }),
                )
            }
            NodeClass::DataType => {
                let a = get!(UaDataTypeAttributes);
                let m = a.specified_attributes;
                (
                    common(
                        m,
                        &a.display_name,
                        &a.description,
                        a.write_mask,
                        a.user_write_mask,
                        name,
                    ),
                    NodeKind::DataType(DataTypeAttributes {
                        is_abstract: has(m, mask::IS_ABSTRACT) && a.is_abstract,
                        definition: None,
                    }),
                )
            }
            NodeClass::View => {
                let a = get!(UaViewAttributes);
                let m = a.specified_attributes;
                (
                    common(
                        m,
                        &a.display_name,
                        &a.description,
                        a.write_mask,
                        a.user_write_mask,
                        name,
                    ),
                    NodeKind::View(ViewAttributes {
                        contains_no_loops: has(m, mask::CONTAINS_NO_LOOPS) && a.contains_no_loops,
                        event_notifier: if has(m, mask::EVENT_NOTIFIER) {
                            a.event_notifier
                        } else {
                            0
                        },
                    }),
                )
            }
            _ => return Err(StatusCode::BAD_NODE_CLASS_INVALID),
        })
    }

    // ----------------------------------------------------------------- AddReferences

    /// AddReferences service (Part 4 §5.7.3): one status per item.
    ///
    /// `BadSourceNodeIdInvalid`, `BadReferenceTypeIdInvalid`, `BadReferenceNotAllowed`
    /// (abstract type, HasSubtype between different classes, HasTypeDefinition to a non
    /// type, a second type definition...), `BadReferenceLocalOnly` (target on another
    /// server), `BadTargetNodeIdInvalid`, `BadNodeClassInvalid` (target class differs from
    /// `target_node_class`), `BadDuplicateReferenceNotAllowed`, `BadUserAccessDenied` (no
    /// AddReference permission on the source).
    pub fn add_references(&mut self, items: &[AddReferencesItem], ctx: &AccessContext) -> Vec<StatusCode> {
        if items.len() > MAX_NODE_MANAGEMENT_OPERATIONS {
            return vec![StatusCode::BAD_TOO_MANY_OPERATIONS; items.len()];
        }
        items
            .iter()
            .map(|i| match self.add_references_item(i, ctx) {
                Ok(()) => StatusCode::GOOD,
                Err(s) => s,
            })
            .collect()
    }

    fn add_references_item(
        &mut self,
        item: &AddReferencesItem,
        ctx: &AccessContext,
    ) -> Result<(), StatusCode> {
        let source = &item.source_node_id;
        let source_class = self
            .class_of(source)
            .ok_or(StatusCode::BAD_SOURCE_NODE_ID_INVALID)?;
        let rt = &item.reference_type_id;
        self.check_reference_type(rt)?;
        if (!item.target_server_uri.is_null() && !item.target_server_uri.as_str().is_empty())
            || item.target_node_id.server_index != 0
        {
            return Err(StatusCode::BAD_REFERENCE_LOCAL_ONLY);
        }
        let target = self
            .local_id(&item.target_node_id)
            .ok_or(StatusCode::BAD_TARGET_NODE_ID_INVALID)?;
        let target_class = self
            .class_of(&target)
            .ok_or(StatusCode::BAD_TARGET_NODE_ID_INVALID)?;
        if item.target_node_class != NodeClass::Unspecified && item.target_node_class != target_class {
            return Err(StatusCode::BAD_NODE_CLASS_INVALID);
        }
        let (src_class, tgt_class) = if item.is_forward {
            (source_class, target_class)
        } else {
            (target_class, source_class)
        };
        let (src, tgt) = if item.is_forward {
            (source, &target)
        } else {
            (&target, source)
        };
        if self.is_subtype_of(rt, &ids::HAS_SUBTYPE) || *rt == ids::HAS_TYPE_DEFINITION {
            if !self.reference_allowed(src_class, rt, tgt_class) {
                return Err(StatusCode::BAD_REFERENCE_NOT_ALLOWED);
            }
            if *rt == ids::HAS_TYPE_DEFINITION
                && self.nodes.get(src).and_then(|n| n.type_definition()).is_some()
            {
                return Err(StatusCode::BAD_REFERENCE_NOT_ALLOWED);
            }
            if self.is_subtype_of(rt, &ids::HAS_SUBTYPE)
                && (self.supertype(tgt).is_some() || self.is_subtype_of(src, tgt))
            {
                // a type has one supertype; no cycles
                return Err(StatusCode::BAD_REFERENCE_NOT_ALLOWED);
            }
        }
        let duplicate = self.nodes.get(source).is_some_and(|n| {
            n.references
                .iter()
                .any(|r| r.is_forward == item.is_forward && &r.reference_type == rt && r.target == target)
        });
        if duplicate {
            return Err(StatusCode::BAD_DUPLICATE_REFERENCE_NOT_ALLOWED);
        }
        if !self.has_permission(source, ctx, PermissionType::ADD_REFERENCE) {
            return Err(StatusCode::BAD_USER_ACCESS_DENIED);
        }
        self.check_role_configuration(&[source, &target], ctx)?;
        // an inverse reference is a reference of the target to the source
        if !item.is_forward && !self.has_permission(&target, ctx, PermissionType::ADD_REFERENCE) {
            return Err(StatusCode::BAD_USER_ACCESS_DENIED);
        }
        if (source.namespace == 0 && target.namespace == 0) || self.is_standard_member(src, rt) {
            return Err(StatusCode::BAD_USER_ACCESS_DENIED);
        }
        self.add_reference(source, rt, &target, item.is_forward)
            .map_err(|e| e.status_code())
    }

    // ----------------------------------------------------------------- DeleteNodes

    /// DeleteNodes service (Part 4 §5.7.4): one status per item.
    ///
    /// `BadNodeIdUnknown`, `BadUserAccessDenied` (no DeleteNode permission, or a namespace 0
    /// node). The aggregated children (HasComponent, HasProperty...) without other parent
    /// are deleted with the node. With `delete_target_references` the references of other
    /// nodes pointing to the deleted node are removed too; without it only the references
    /// whose source is the deleted node disappear (the others are left dangling, as the
    /// specification says).
    pub fn delete_nodes(&mut self, items: &[DeleteNodesItem], ctx: &AccessContext) -> Vec<StatusCode> {
        if items.len() > MAX_NODE_MANAGEMENT_OPERATIONS {
            return vec![StatusCode::BAD_TOO_MANY_OPERATIONS; items.len()];
        }
        items
            .iter()
            .map(|i| match self.delete_nodes_item(i, ctx) {
                Ok(()) => StatusCode::GOOD,
                Err(s) => s,
            })
            .collect()
    }

    fn delete_nodes_item(&mut self, item: &DeleteNodesItem, ctx: &AccessContext) -> Result<(), StatusCode> {
        let id = &item.node_id;
        if !self.nodes.contains_key(id) {
            return Err(StatusCode::BAD_NODE_ID_UNKNOWN);
        }
        if id.namespace == 0 || !self.has_permission(id, ctx, PermissionType::DELETE_NODE) {
            return Err(StatusCode::BAD_USER_ACCESS_DENIED);
        }
        // the children deleted with the node need the same rights
        let deleted = self.deleted_with(id);
        for n in &deleted {
            if n.namespace == 0 || !self.has_permission(n, ctx, PermissionType::DELETE_NODE) {
                return Err(StatusCode::BAD_USER_ACCESS_DENIED);
            }
        }
        self.check_role_configuration(&deleted.iter().collect::<Vec<_>>(), ctx)?;
        // children first (full clean-up)
        for n in deleted.iter().rev().filter(|n| *n != id) {
            let _ = self.delete_node(n);
        }
        if item.delete_target_references {
            return self.delete_node(id).map_err(|e| e.status_code());
        }
        // then the node, keeping the references of others
        self.note_role_deleted(id);
        let Some(node) = self.nodes.remove(id) else {
            return Ok(());
        };
        for r in &node.references {
            if !r.is_forward {
                continue; // the other node is the source: keep its reference
            }
            if let Some(other) = self.nodes.get_mut(&r.target) {
                other
                    .references
                    .retain(|o| !(o.target == *id && o.reference_type == r.reference_type && !o.is_forward));
            }
        }
        self.forget_node(id);
        Ok(())
    }

    /// A reference `rt` from a type of namespace 0 that is not to a subtype: it would change what
    /// the server itself makes from the standard types (session diagnostics, roles...).
    fn is_standard_member(&self, source: &NodeId, rt: &NodeId) -> bool {
        source.namespace == 0
            && !self.is_subtype_of(rt, &ids::HAS_SUBTYPE)
            && matches!(
                self.class_of(source),
                Some(
                    NodeClass::ObjectType
                        | NodeClass::VariableType
                        | NodeClass::DataType
                        | NodeClass::ReferenceType
                )
            )
    }

    /// The RoleSet, its roles and their properties decide who is an administrator: only a
    /// SecurityAdmin may change their structure (a ConfigureAdmin could otherwise grant
    /// itself more roles through node management).
    fn check_role_configuration(&self, ids: &[&NodeId], ctx: &AccessContext) -> Result<(), StatusCode> {
        if ids.iter().any(|id| self.is_role_configuration(id)) && !self.is_security_admin(ctx) {
            Err(StatusCode::BAD_USER_ACCESS_DENIED)
        } else {
            Ok(())
        }
    }

    // ----------------------------------------------------------------- DeleteReferences

    /// DeleteReferences service (Part 4 §5.7.5): one status per item.
    ///
    /// `BadSourceNodeIdInvalid`, `BadReferenceTypeIdInvalid`, `BadTargetNodeIdInvalid`
    /// (remote target), `BadUserAccessDenied` (no RemoveReference permission, or a reference
    /// between two namespace 0 nodes), `BadNotFound` (no such reference). With
    /// `delete_bidirectional` the opposite direction stored on the target is removed too.
    pub fn delete_references(
        &mut self,
        items: &[DeleteReferencesItem],
        ctx: &AccessContext,
    ) -> Vec<StatusCode> {
        if items.len() > MAX_NODE_MANAGEMENT_OPERATIONS {
            return vec![StatusCode::BAD_TOO_MANY_OPERATIONS; items.len()];
        }
        items
            .iter()
            .map(|i| match self.delete_references_item(i, ctx) {
                Ok(()) => StatusCode::GOOD,
                Err(s) => s,
            })
            .collect()
    }

    fn delete_references_item(
        &mut self,
        item: &DeleteReferencesItem,
        ctx: &AccessContext,
    ) -> Result<(), StatusCode> {
        let source = &item.source_node_id;
        if !self.nodes.contains_key(source) {
            return Err(StatusCode::BAD_SOURCE_NODE_ID_INVALID);
        }
        let rt = &item.reference_type_id;
        if self.class_of(rt) != Some(NodeClass::ReferenceType) {
            return Err(StatusCode::BAD_REFERENCE_TYPE_ID_INVALID);
        }
        let target = self
            .local_id(&item.target_node_id)
            .ok_or(StatusCode::BAD_TARGET_NODE_ID_INVALID)?;
        if !self.has_permission(source, ctx, PermissionType::REMOVE_REFERENCE)
            || (!item.is_forward
                && item.delete_bidirectional
                && self.nodes.contains_key(&target)
                && !self.has_permission(&target, ctx, PermissionType::REMOVE_REFERENCE))
            || (source.namespace == 0 && target.namespace == 0)
        {
            return Err(StatusCode::BAD_USER_ACCESS_DENIED);
        }
        self.check_role_configuration(&[source, &target], ctx)?;
        if item.delete_bidirectional {
            return if self.delete_reference(source, rt, &target, item.is_forward) {
                Ok(())
            } else {
                Err(StatusCode::BAD_NOT_FOUND)
            };
        }
        let Some(n) = self.nodes.get_mut(source) else {
            return Err(StatusCode::BAD_SOURCE_NODE_ID_INVALID);
        };
        let before = n.references.len();
        n.references
            .retain(|r| !(r.is_forward == item.is_forward && &r.reference_type == rt && r.target == target));
        if n.references.len() == before {
            return Err(StatusCode::BAD_NOT_FOUND);
        }
        if *rt == ids::HAS_SUBTYPE && !item.is_forward && self.supertypes.get(source) == Some(&target) {
            self.supertypes.remove(source);
        }
        Ok(())
    }
}
