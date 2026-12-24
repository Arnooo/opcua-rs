//! UANodeSet XML loader (port of node-opcua `generateAddressSpace` /
//! `node-opcua-address-space` `loadNodeSet2`).
//!
//! # Security
//!
//! The loader is meant for trusted-but-checked files (companion specifications, vendor
//! models). It is bounded nevertheless:
//!
//! * the document size, element count, nesting depth, attributes per element, node count and
//!   value nesting are limited by [`XmlLoadOptions`];
//! * `<!DOCTYPE ...>` is rejected, so no internal or external entity can be declared: quick-xml
//!   never resolves entities by itself and the loader only accepts the five predefined XML
//!   entities and character references (no "billion laughs", no XXE, no network or file
//!   access).

mod dom;
mod values;

use std::collections::{HashMap, HashSet};

use opcua_rs_types::{
    AccessLevelType, AccessRestrictionType, DataValue, EnumDefinition, EnumField, ExtensionObject,
    LocalizedText, NodeId, PermissionType, RolePermissionType, StructureDefinition, StructureField,
    StructureType,
};

use crate::address_space::AddressSpace;
use crate::error::{AddressSpaceError, xml_err};
use crate::ids;
use crate::node::{
    DataTypeAttributes, MethodAttributes, Node, NodeKind, ObjectAttributes, ObjectTypeAttributes,
    ReferenceTypeAttributes, VariableAttributes, VariableTypeAttributes, VariableValue, ViewAttributes,
};
use crate::security::NodeSecurity;
use values::XmlCtx;

/// Limits and behaviour of [`load_nodeset_xml_with_options`].
#[derive(Debug, Clone)]
pub struct XmlLoadOptions {
    /// Maximum document size in bytes (default 64 MiB).
    pub max_file_size: usize,
    /// Maximum number of nodes in the document (default 500 000).
    pub max_nodes: usize,
    /// Maximum number of XML elements (default 20 000 000).
    pub max_elements: usize,
    /// Maximum element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum number of attributes on one element (default 64).
    pub max_attributes: usize,
    /// Maximum number of NamespaceUris entries (default 1 000).
    pub max_namespaces: usize,
    /// Fail on the first value that cannot be converted (default `false`: the variable is
    /// created without value and a warning is recorded).
    pub strict_values: bool,
}

impl Default for XmlLoadOptions {
    fn default() -> Self {
        Self {
            max_file_size: 64 * 1024 * 1024,
            max_nodes: 500_000,
            max_elements: 20_000_000,
            max_depth: 64,
            max_attributes: 64,
            max_namespaces: 1_000,
            strict_values: false,
        }
    }
}

/// Result of a successful load.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodesetLoadSummary {
    /// Number of nodes added.
    pub nodes_added: usize,
    /// Server namespace index of each `NamespaceUris` entry of the file (index 0 of the
    /// file is always namespace 0).
    pub namespace_indices: Vec<u16>,
    /// Non-fatal problems (values that could not be converted...).
    pub warnings: Vec<String>,
}

/// Load a UANodeSet XML document (companion or custom nodeset) into `space` with the default
/// [`XmlLoadOptions`].
///
/// The namespaces of the file (`NamespaceUris`) are registered in the address space and every
/// namespace index in node ids, browse names and values is remapped to the server index.
/// Nodes are validated (syntax, duplicates) before the address space is modified; only the
/// namespace registration happens before that validation.
pub fn load_nodeset_xml(
    space: &mut AddressSpace,
    xml: &str,
) -> Result<NodesetLoadSummary, AddressSpaceError> {
    load_nodeset_xml_with_options(space, xml, &XmlLoadOptions::default())
}

struct ParsedNode<'a> {
    node: Node,
    security: NodeSecurity,
    refs: Vec<(NodeId, bool, NodeId)>,
    value: Option<&'a dom::Element>,
    definition: Option<&'a dom::Element>,
}

fn attr_parse<T: std::str::FromStr>(
    e: &dom::Element,
    name: &str,
    default: T,
) -> Result<T, AddressSpaceError> {
    match e.attr(name) {
        Some(v) => v
            .trim()
            .parse()
            .map_err(|_| xml_err(format!("invalid {name}={v:?} on {}", e.name))),
        None => Ok(default),
    }
}

fn attr_bool(e: &dom::Element, name: &str, default: bool) -> Result<bool, AddressSpaceError> {
    match e.attr(name).map(str::trim) {
        Some("true" | "1") => Ok(true),
        Some("false" | "0") => Ok(false),
        Some(v) => Err(xml_err(format!("invalid {name}={v:?}"))),
        None => Ok(default),
    }
}

fn array_dimensions(e: &dom::Element) -> Result<Option<Vec<u32>>, AddressSpaceError> {
    match e.attr("ArrayDimensions") {
        Some(s) if !s.trim().is_empty() => s
            .split(',')
            .map(|d| {
                d.trim()
                    .parse::<u32>()
                    .map_err(|_| xml_err(format!("invalid ArrayDimensions {s:?}")))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        _ => Ok(None),
    }
}

/// `<RolePermissions><RolePermission Permissions="..">i=..</RolePermission>...`
fn role_permissions(
    ctx: &XmlCtx<'_>,
    e: &dom::Element,
) -> Result<Option<Vec<RolePermissionType>>, AddressSpaceError> {
    let Some(list) = e.child("RolePermissions") else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for r in list.children_named("RolePermission") {
        out.push(RolePermissionType {
            role_id: ctx.node_id(r.text())?,
            permissions: PermissionType(attr_parse(r, "Permissions", 0u32)?),
        });
    }
    Ok(Some(out))
}

fn security(ctx: &XmlCtx<'_>, e: &dom::Element) -> Result<NodeSecurity, AddressSpaceError> {
    Ok(NodeSecurity {
        explicit: false,
        role_permissions: role_permissions(ctx, e)?,
        access_restrictions: match e.attr("AccessRestrictions") {
            Some(_) => Some(AccessRestrictionType(attr_parse(e, "AccessRestrictions", 0u16)?)),
            None => None,
        },
    })
}

fn parse_node<'a>(
    ctx: &XmlCtx<'_>,
    e: &'a dom::Element,
) -> Result<Option<ParsedNode<'a>>, AddressSpaceError> {
    let kind = match e.name.as_str() {
        "UAObject" => NodeKind::Object(ObjectAttributes {
            event_notifier: attr_parse(e, "EventNotifier", 0u8)?,
        }),
        "UAVariable" => NodeKind::Variable(VariableAttributes {
            value: VariableValue::Static(DataValue::default()),
            data_type: match e.attr("DataType") {
                Some(d) => ctx.node_id(d)?,
                None => NodeId::numeric(0, 24),
            },
            value_rank: attr_parse(e, "ValueRank", -1i32)?,
            array_dimensions: array_dimensions(e)?,
            access_level: AccessLevelType(attr_parse(e, "AccessLevel", 1u8)?),
            user_access_level: AccessLevelType(attr_parse(e, "UserAccessLevel", 1u8)?),
            minimum_sampling_interval: attr_parse(e, "MinimumSamplingInterval", 0f64)?,
            historizing: attr_bool(e, "Historizing", false)?,
        }),
        "UAMethod" => NodeKind::Method(MethodAttributes {
            executable: attr_bool(e, "Executable", true)?,
            user_executable: attr_bool(e, "UserExecutable", true)?,
            handler: None,
        }),
        "UAObjectType" => NodeKind::ObjectType(ObjectTypeAttributes {
            is_abstract: attr_bool(e, "IsAbstract", false)?,
        }),
        "UAVariableType" => NodeKind::VariableType(VariableTypeAttributes {
            value: DataValue::default(),
            data_type: match e.attr("DataType") {
                Some(d) => ctx.node_id(d)?,
                None => NodeId::numeric(0, 24),
            },
            value_rank: attr_parse(e, "ValueRank", -1i32)?,
            array_dimensions: array_dimensions(e)?,
            is_abstract: attr_bool(e, "IsAbstract", false)?,
        }),
        "UAReferenceType" => NodeKind::ReferenceType(ReferenceTypeAttributes {
            is_abstract: attr_bool(e, "IsAbstract", false)?,
            symmetric: attr_bool(e, "Symmetric", false)?,
            inverse_name: e.child("InverseName").map(|i| ctx.localized_text(i)),
        }),
        "UADataType" => NodeKind::DataType(DataTypeAttributes {
            is_abstract: attr_bool(e, "IsAbstract", false)?,
            definition: None,
        }),
        "UAView" => NodeKind::View(ViewAttributes {
            contains_no_loops: attr_bool(e, "ContainsNoLoops", false)?,
            event_notifier: attr_parse(e, "EventNotifier", 0u8)?,
        }),
        _ => return Ok(None),
    };
    let node_id = ctx.node_id(
        e.attr("NodeId")
            .ok_or_else(|| xml_err(format!("{} without NodeId", e.name)))?,
    )?;
    let browse_name = ctx.qualified_name(
        e.attr("BrowseName")
            .ok_or_else(|| xml_err(format!("node {node_id} without BrowseName")))?,
    )?;
    let display_name = match e.child("DisplayName") {
        Some(d) => ctx.localized_text(d),
        None => LocalizedText::text(browse_name.name.clone()),
    };
    let description = e
        .child("Description")
        .map(|d| ctx.localized_text(d))
        .unwrap_or_default();
    let mut refs = Vec::new();
    if let Some(list) = e.child("References") {
        for r in list.children_named("Reference") {
            let rt = ctx.node_id(
                r.attr("ReferenceType")
                    .ok_or_else(|| xml_err("Reference without ReferenceType"))?,
            )?;
            let fwd = attr_bool(r, "IsForward", true)?;
            refs.push((rt, fwd, ctx.node_id(r.text())?));
        }
    }
    let mut node = Node::new(node_id, browse_name, display_name, kind);
    node.description = description;
    node.write_mask = attr_parse(e, "WriteMask", 0u32)?;
    node.user_write_mask = attr_parse(e, "UserWriteMask", node.write_mask)?;
    let security = security(ctx, e)?;
    Ok(Some(ParsedNode {
        node,
        security,
        refs,
        value: e.child("Value"),
        definition: e.child("Definition"),
    }))
}

/// Build the DataTypeDefinition of a data type from its `<Definition>` element.
fn build_definition(
    space: &AddressSpace,
    ctx: &XmlCtx<'_>,
    dt: &NodeId,
    def: &dom::Element,
) -> Result<Option<ExtensionObject>, AddressSpaceError> {
    let is_option_set = attr_bool(def, "IsOptionSet", false)?;
    if is_option_set || space.is_subtype_of(dt, &ids::ENUMERATION) {
        let mut fields = Vec::new();
        for f in def.children_named("Field") {
            let name = f.attr("Name").unwrap_or_default().to_owned();
            fields.push(EnumField {
                value: attr_parse(f, "Value", 0i64)?,
                display_name: match f.child("DisplayName") {
                    Some(d) => ctx.localized_text(d),
                    None => LocalizedText::text(name.clone()),
                },
                description: f
                    .child("Description")
                    .map(|d| ctx.localized_text(d))
                    .unwrap_or_default(),
                name: name.into(),
            });
        }
        return Ok(Some(ExtensionObject::from_value(EnumDefinition {
            fields: Some(fields),
        })));
    }
    if !space.is_subtype_of(dt, &ids::STRUCTURE) {
        return Ok(None);
    }
    let base = space.supertype(dt).cloned().unwrap_or(ids::STRUCTURE);
    let mut fields: Vec<StructureField> = space
        .find_node(&base)
        .and_then(|n| n.as_data_type())
        .and_then(|d| d.definition.as_ref())
        .and_then(|d| d.inner_as::<StructureDefinition>())
        .and_then(|d| d.fields.clone())
        .unwrap_or_default();
    let mut optional = fields.iter().any(|f| f.is_optional);
    for f in def.children_named("Field") {
        let is_optional = attr_bool(f, "IsOptional", false)?;
        optional |= is_optional;
        fields.push(StructureField {
            name: f.attr("Name").unwrap_or_default().into(),
            description: f
                .child("Description")
                .map(|d| ctx.localized_text(d))
                .unwrap_or_default(),
            data_type: match f.attr("DataType") {
                Some(d) => ctx.node_id(d)?,
                None => NodeId::numeric(0, 24),
            },
            value_rank: attr_parse(f, "ValueRank", -1i32)?,
            array_dimensions: array_dimensions(f)?,
            max_string_length: attr_parse(f, "MaxStringLength", 0u32)?,
            is_optional,
        });
    }
    let structure_type = if attr_bool(def, "IsUnion", false)? {
        StructureType::Union
    } else if optional {
        StructureType::StructureWithOptionalFields
    } else {
        StructureType::Structure
    };
    Ok(Some(ExtensionObject::from_value(StructureDefinition {
        default_encoding_id: space.binary_encoding_of(dt).cloned().unwrap_or_default(),
        base_data_type: base,
        structure_type,
        fields: Some(fields),
    })))
}

/// [`load_nodeset_xml`] with explicit limits.
pub fn load_nodeset_xml_with_options(
    space: &mut AddressSpace,
    xml: &str,
    options: &XmlLoadOptions,
) -> Result<NodesetLoadSummary, AddressSpaceError> {
    if xml.len() > options.max_file_size {
        return Err(AddressSpaceError::LimitExceeded(format!(
            "nodeset document larger than {} bytes",
            options.max_file_size
        )));
    }
    let root = dom::parse(
        xml,
        &dom::DomLimits {
            max_depth: options.max_depth,
            max_elements: options.max_elements,
            max_attributes: options.max_attributes,
        },
    )?;
    if root.name != "UANodeSet" {
        return Err(xml_err("root element is not UANodeSet"));
    }

    // namespaces
    let mut ns_map = vec![0u16];
    if let Some(uris) = root.child("NamespaceUris") {
        let uris: Vec<&dom::Element> = uris.children_named("Uri").collect();
        if uris.len() > options.max_namespaces {
            return Err(AddressSpaceError::LimitExceeded("too many namespace URIs".into()));
        }
        for u in uris {
            let uri = u.text();
            if uri.is_empty() {
                return Err(xml_err("empty namespace URI"));
            }
            ns_map.push(space.register_namespace(uri));
        }
    }
    let mut aliases = HashMap::new();
    if let Some(list) = root.child("Aliases") {
        for a in list.children_named("Alias") {
            let name = a.attr("Alias").ok_or_else(|| xml_err("Alias without name"))?;
            aliases.insert(name.to_owned(), a.text().to_owned());
        }
    }

    // pass 1: parse and validate every node without touching the address space
    let mut parsed = Vec::new();
    let mut model_defaults: Vec<(u16, Vec<RolePermissionType>)> = Vec::new();
    {
        let ctx = XmlCtx {
            space,
            ns_map: &ns_map,
            aliases: &aliases,
        };
        if let Some(models) = root.child("Models") {
            for m in models.children_named("Model") {
                let (Some(uri), Some(rp)) = (m.attr("ModelUri"), role_permissions(&ctx, m)?) else {
                    continue;
                };
                if let Some(ns) = space.namespace_index(uri) {
                    model_defaults.push((ns, rp));
                }
            }
        }
        let mut seen = HashSet::new();
        for e in &root.children {
            if let Some(p) = parse_node(&ctx, e)? {
                if parsed.len() >= options.max_nodes {
                    return Err(AddressSpaceError::LimitExceeded(
                        "too many nodes in nodeset".into(),
                    ));
                }
                if space.contains(&p.node.node_id) || !seen.insert(p.node.node_id.clone()) {
                    return Err(AddressSpaceError::NodeIdExists(p.node.node_id));
                }
                parsed.push(p);
            }
        }
    }

    // pass 2: insert nodes, then references
    let mut pending = Vec::with_capacity(parsed.len());
    for (ns, rp) in model_defaults {
        space.default_role_permissions.insert(ns, rp);
    }
    for p in parsed {
        let id = p.node.node_id.clone();
        if !p.security.is_empty() {
            space.security.insert(id.clone(), p.security);
        }
        space.nodes.insert(id.clone(), p.node);
        pending.push((id, p.refs, p.value, p.definition));
    }
    for (id, refs, _, _) in &pending {
        for (rt, fwd, target) in refs {
            space.add_reference(id, rt, target, *fwd)?;
        }
    }
    let mut summary = NodesetLoadSummary {
        nodes_added: pending.len(),
        namespace_indices: ns_map.iter().skip(1).copied().collect(),
        warnings: Vec::new(),
    };

    // pass 3: data type definitions, base types first
    let mut defs: Vec<(usize, NodeId, &dom::Element)> = pending
        .iter()
        .filter_map(|(id, _, _, d)| d.map(|d| (id.clone(), d)))
        .map(|(id, d)| {
            let mut depth = 0;
            let mut cur = &id;
            while let Some(p) = space.supertype(cur) {
                depth += 1;
                cur = p;
                if depth > 64 {
                    break;
                }
            }
            (depth, id, d)
        })
        .collect();
    defs.sort_by_key(|(depth, _, _)| *depth);
    for (_, id, d) in defs {
        let def = {
            let ctx = XmlCtx {
                space,
                ns_map: &ns_map,
                aliases: &aliases,
            };
            build_definition(space, &ctx, &id, d)
        };
        match def {
            Ok(def) => {
                if let Some(NodeKind::DataType(dt)) = space.node_mut(&id).map(|n| &mut n.kind) {
                    dt.definition = def;
                }
            }
            Err(e) if !options.strict_values => summary.warnings.push(format!("definition of {id}: {e}")),
            Err(e) => return Err(e),
        }
    }

    // pass 4: values
    for (id, _, value, _) in &pending {
        let Some(value) = value else { continue };
        let v = {
            let ctx = XmlCtx {
                space,
                ns_map: &ns_map,
                aliases: &aliases,
            };
            ctx.value(value)
        };
        match v {
            Ok(v) => match space.node_mut(id).map(|n| &mut n.kind) {
                Some(NodeKind::Variable(var)) => var.value = VariableValue::Static(DataValue::new(v)),
                Some(NodeKind::VariableType(t)) => t.value = DataValue::new(v),
                _ => {}
            },
            Err(e) if !options.strict_values => {
                tracing::warn!(node = %id, error = %e, "nodeset value ignored");
                summary.warnings.push(format!("value of {id}: {e}"));
            }
            Err(e) => return Err(e),
        }
    }
    space.update_namespace_array();
    Ok(summary)
}
