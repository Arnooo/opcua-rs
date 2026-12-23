//! Alias names (OPC 10000-17; node-opcua-alias-name): alternative names of nodes, organised in
//! categories and searched with the `FindAlias` method.
//!
//! The standard address space holds the category `Aliases` and, below it, `TagVariables` and
//! `Topics`. An alias is an `AliasNameType` object whose `AliasFor` references lead to the nodes
//! it names.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use opcua_rs_types::{
    AliasNameDataType, ArrayValues, DataValue, DateTime, ExpandedNodeId, ExtensionObject, MethodId,
    NodeClass, NodeId, ObjectTypeId, QualifiedName, ReferenceTypeId, StatusCode, VariableId, Variant,
};
use parking_lot::RwLock;

use crate::address_space::AddressSpace;
use crate::error::AddressSpaceError;
use crate::events::{LikePattern, MatchBudget};
use crate::ids;
use crate::instantiate::InstantiateOptions;
use crate::node::{AccessContext, MethodContext, Node};

const ALIAS_NAME_TYPE: NodeId = ObjectTypeId::AliasNameType.node_id();
const CATEGORY_TYPE: NodeId = ObjectTypeId::AliasNameCategoryType.node_id();
const ALIAS_FOR: NodeId = ReferenceTypeId::AliasFor.node_id();

/// Aliases returned by one search; more give `BadResponseTooLarge`.
const MAX_RESULTS: usize = 10_000;
/// Nodes returned by one search, over all its aliases.
const MAX_TARGETS: usize = 100_000;
/// Work allowed for the matching of one search (about one unit per character compared).
const MATCH_BUDGET: usize = 20_000_000;

/// Seconds since 2000-01-01 (`VersionTime`).
fn version_time() -> u32 {
    const EPOCH_2000: i64 = 946_684_800;
    let seconds = DateTime::now().to_unix_millis() / 1000 - EPOCH_2000;
    u32::try_from(seconds.max(0)).unwrap_or(u32::MAX)
}

impl AddressSpace {
    fn has_type(&self, node: &Node, ty: &NodeId) -> bool {
        node.type_definition().is_some_and(|t| self.is_subtype_of(t, ty))
    }

    fn alias_category(&self, id: &NodeId) -> Result<&Node, AddressSpaceError> {
        let node = self
            .find_node(id)
            .ok_or_else(|| AddressSpaceError::NodeNotFound(id.clone()))?;
        if self.has_type(node, &CATEGORY_TYPE) {
            Ok(node)
        } else {
            Err(AddressSpaceError::InvalidArgument(format!(
                "{id} is not an alias category"
            )))
        }
    }

    fn aliases_changed(&mut self) {
        let id = VariableId::Aliases_LastChange.node_id();
        if self.contains(&id) {
            self.set_value(&id, DataValue::new_now(version_time()));
        }
    }

    /// Creates a category (`AliasNameCategoryType`, with its `FindAlias` method) in `parent`:
    /// `ObjectId::Aliases` or another category.
    pub fn add_alias_category(
        &mut self,
        parent: &NodeId,
        name: impl Into<QualifiedName>,
    ) -> Result<NodeId, AddressSpaceError> {
        self.alias_category(parent)?;
        let id = self.instantiate_object(
            &CATEGORY_TYPE,
            InstantiateOptions {
                browse_name: name.into(),
                organized_by: Some(parent.clone()),
                ..Default::default()
            },
        )?;
        self.aliases_changed();
        Ok(id)
    }

    /// Declares `name` as an alias of `targets` in a category (`ObjectId::TagVariables`,
    /// `ObjectId::Topics`, or one made with [`add_alias_category`](Self::add_alias_category)).
    /// An alias of the category with the same name gets the additional targets. Returns the
    /// alias node.
    pub fn add_alias(
        &mut self,
        category: &NodeId,
        name: impl Into<QualifiedName>,
        targets: &[NodeId],
    ) -> Result<NodeId, AddressSpaceError> {
        let name = name.into();
        if name.name.is_empty() {
            return Err(AddressSpaceError::InvalidArgument("empty alias name".into()));
        }
        if let Some(missing) = targets.iter().find(|t| !self.contains(t)) {
            return Err(AddressSpaceError::NodeNotFound(missing.clone()));
        }
        let existing = self
            .alias_category(category)?
            .forward_targets(ids::ORGANIZES)
            .filter_map(|t| self.find_node(t))
            .find(|n| n.browse_name == name && self.has_type(n, &ALIAS_NAME_TYPE))
            .map(|n| n.node_id.clone());
        let alias = match existing {
            Some(id) => id,
            None => self.instantiate_object(
                &ALIAS_NAME_TYPE,
                InstantiateOptions {
                    browse_name: name,
                    organized_by: Some(category.clone()),
                    ..Default::default()
                },
            )?,
        };
        for t in targets {
            let known = self
                .find_node(&alias)
                .is_some_and(|n| n.forward_targets(ALIAS_FOR).any(|x| x == t));
            if !known {
                self.add_reference(&alias, &ALIAS_FOR, t, true)?;
            }
        }
        self.aliases_changed();
        Ok(alias)
    }

    /// Removes an alias (the nodes it names are kept).
    pub fn remove_alias(&mut self, alias: &NodeId) -> Result<(), AddressSpaceError> {
        let node = self
            .find_node(alias)
            .ok_or_else(|| AddressSpaceError::NodeNotFound(alias.clone()))?;
        if !self.has_type(node, &ALIAS_NAME_TYPE) {
            return Err(AddressSpaceError::InvalidArgument(format!(
                "{alias} is not an alias"
            )));
        }
        self.delete_node(alias)?;
        self.aliases_changed();
        Ok(())
    }

    /// The aliases of a category and of its sub-categories whose name matches `pattern` (syntax of
    /// the `Like` operator: `%`, `_`, `[a-z]`, `\` to escape). `reference_type` restricts the
    /// targets to a subtype of `AliasFor` (null: every `AliasFor`). Aliases and targets that
    /// `access` may not browse are left out.
    ///
    /// Errors: `BadNodeIdUnknown` / `BadInvalidArgument` (category, pattern or reference type),
    /// `BadResponseTooLarge` beyond 10 000 aliases: use a more precise pattern.
    pub fn find_alias(
        &self,
        category: &NodeId,
        pattern: &str,
        reference_type: &NodeId,
        access: &AccessContext,
    ) -> Result<Vec<AliasNameDataType>, StatusCode> {
        let pattern = LikePattern::parse(pattern).ok_or(StatusCode::BAD_INVALID_ARGUMENT)?;
        let reference_type = if reference_type.is_null() {
            ALIAS_FOR
        } else {
            match self.find_node(reference_type) {
                Some(n) if n.node_class() == NodeClass::ReferenceType => reference_type.clone(),
                _ => return Err(StatusCode::BAD_INVALID_ARGUMENT),
            }
        };
        self.alias_category(category)?;
        let too_large = StatusCode::BAD_RESPONSE_TOO_LARGE;
        let budget = MatchBudget::new(MATCH_BUDGET);
        let mut seen: HashSet<&NodeId> = HashSet::new();
        let mut categories = VecDeque::from([category]);
        let mut out: Vec<AliasNameDataType> = Vec::new();
        let mut targets = 0usize;
        while let Some(node) = categories.pop_front().and_then(|c| self.find_node(c)) {
            for id in node.forward_targets(ids::ORGANIZES) {
                if !budget.charge(1) {
                    return Err(too_large);
                }
                let Some(n) = self
                    .find_node(id)
                    .filter(|n| self.is_browsable(&n.node_id, access))
                else {
                    continue;
                };
                if !seen.insert(id) {
                    continue;
                }
                if self.has_type(n, &CATEGORY_TYPE) {
                    categories.push_back(id);
                    continue;
                }
                if !self.has_type(n, &ALIAS_NAME_TYPE)
                    || !pattern
                        .matches(n.browse_name.name.as_str(), &budget)
                        .ok_or(too_large)?
                {
                    continue;
                }
                let nodes: Vec<ExpandedNodeId> = n
                    .references
                    .iter()
                    .filter(|r| {
                        r.is_forward
                            && self.is_subtype_of(&r.reference_type, &ALIAS_FOR)
                            && self.is_subtype_of(&r.reference_type, &reference_type)
                            && self.is_browsable(&r.target, access)
                    })
                    .map(|r| ExpandedNodeId::new(r.target.clone()))
                    .collect();
                if nodes.is_empty() {
                    continue;
                }
                targets += nodes.len();
                if out.len() >= MAX_RESULTS || targets > MAX_TARGETS {
                    return Err(too_large);
                }
                out.push(AliasNameDataType {
                    alias_name: n.browse_name.clone(),
                    referenced_nodes: Some(nodes),
                });
            }
        }
        Ok(out)
    }

    /// Binds the `FindAlias` method of the alias categories. The server does it at startup.
    pub fn bind_alias_methods(space: &Arc<RwLock<AddressSpace>>) -> Result<(), AddressSpaceError> {
        let weak = Arc::downgrade(space);
        let handler = Arc::new(move |ctx: &MethodContext, args: Vec<Variant>| {
            let space = weak.upgrade().ok_or(StatusCode::BAD_SHUTDOWN)?;
            let (Some(Variant::String(pattern)), Some(filter)) = (args.first(), args.get(1)) else {
                return Err(StatusCode::BAD_INVALID_ARGUMENT);
            };
            let null = NodeId::NULL;
            let filter = match filter {
                Variant::NodeId(n) => n.as_ref(),
                Variant::Empty => &null,
                _ => return Err(StatusCode::BAD_INVALID_ARGUMENT),
            };
            let access = AccessContext {
                user_is_admin: ctx.user_is_admin,
                user_name: ctx.user_name.clone(),
                roles: ctx.roles.clone(),
                channel: ctx.channel,
            };
            let found = space
                .read()
                .find_alias(&ctx.object_id, pattern.as_str(), filter, &access)?;
            let list = found.into_iter().map(ExtensionObject::from_value).collect();
            Ok(vec![Variant::array(ArrayValues::ExtensionObject(list))])
        });
        let id = MethodId::AliasNameCategoryType_FindAlias.node_id();
        let mut space = space.write();
        // an address space without the standard nodeset has no alias
        if space.contains(&id) {
            space.bind_method(&id, handler)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use crate::builder::VariableOptions;
    use opcua_rs_types::ObjectId;

    fn space() -> (AddressSpace, Vec<NodeId>) {
        let mut s = AddressSpace::new_standard().unwrap();
        let ns = s.register_namespace("urn:t");
        let nodes = (0..3)
            .map(|i| {
                s.namespace(ns)
                    .add_variable(VariableOptions {
                        browse_name: format!("V{i}"),
                        organized_by: Some(ObjectId::ObjectsFolder.into()),
                        ..Default::default()
                    })
                    .unwrap()
            })
            .collect();
        (s, nodes)
    }

    fn names(s: &AddressSpace, category: ObjectId, pattern: &str) -> Vec<String> {
        s.find_alias(
            &category.into(),
            pattern,
            &NodeId::NULL,
            &AccessContext::anonymous(),
        )
        .unwrap()
        .into_iter()
        .map(|a| a.alias_name.name.as_str().to_owned())
        .collect()
    }

    #[test]
    fn declare_find_remove() {
        let (mut s, v) = space();
        let tags: NodeId = ObjectId::TagVariables.into();
        let a = s
            .add_alias(&tags, QualifiedName::new(1, "TT-101"), &v[..1])
            .unwrap();
        // the same name again: one more target, not another alias
        assert_eq!(
            s.add_alias(&tags, QualifiedName::new(1, "TT-101"), &v[..2])
                .unwrap(),
            a
        );
        let line = s
            .add_alias_category(&tags, QualifiedName::new(1, "Line1"))
            .unwrap();
        s.add_alias(&line, QualifiedName::new(1, "TT-102"), &v[2..])
            .unwrap();
        assert_eq!(names(&s, ObjectId::Aliases, "TT-%"), ["TT-101", "TT-102"]);
        assert_eq!(names(&s, ObjectId::TagVariables, "TT-10[2-9]"), ["TT-102"]);
        assert!(names(&s, ObjectId::Topics, "%").is_empty());
        let found = s
            .find_alias(
                &tags,
                "TT-101",
                &ReferenceTypeId::AliasFor.into(),
                &AccessContext::anonymous(),
            )
            .unwrap();
        assert_eq!(found[0].referenced_nodes.as_ref().unwrap().len(), 2);
        let last = s.current_value(&VariableId::Aliases_LastChange.into()).unwrap();
        assert!(matches!(last.value, Some(Variant::UInt32(t)) if t > 800_000_000));
        s.remove_alias(&a).unwrap();
        assert_eq!(names(&s, ObjectId::Aliases, "%"), ["TT-102"]);
        assert!(s.contains(&v[0]));
    }

    #[test]
    fn errors() {
        let (mut s, v) = space();
        let ctx = AccessContext::anonymous();
        let tags: NodeId = ObjectId::TagVariables.into();
        assert!(s.add_alias(&ObjectId::Server.into(), "x", &v).is_err());
        assert!(s.add_alias(&tags, "x", &[NodeId::numeric(9, 9)]).is_err());
        assert!(s.add_alias(&tags, "", &v).is_err());
        assert!(s.remove_alias(&v[0]).is_err());
        s.add_alias(&tags, "x", &v).unwrap();
        assert_eq!(
            s.find_alias(&tags, "a[", &NodeId::NULL, &ctx),
            Err(StatusCode::BAD_INVALID_ARGUMENT)
        );
        assert_eq!(
            s.find_alias(&tags, "x", &v[0], &ctx),
            Err(StatusCode::BAD_INVALID_ARGUMENT)
        );
        // a reference type that is not an AliasFor names nothing
        let organizes = ReferenceTypeId::Organizes.into();
        assert_eq!(s.find_alias(&tags, "x", &organizes, &ctx), Ok(vec![]));
    }
}
