//! Alias names (OPC 10000-17, node-opcua-alias-name): find nodes by the names declared in the
//! `Aliases` categories of a server.
//!
//! ```no_run
//! use opcua_rs_client::{NodeId, ObjectId, Session};
//!
//! # async fn demo(session: Session) -> opcua_rs_client::ClientResult<()> {
//! for alias in session.find_alias(ObjectId::TagVariables, "TT-%").await? {
//!     println!("{} -> {:?}", alias.alias_name, alias.referenced_nodes);
//! }
//! let nodes: Vec<NodeId> = session.resolve_alias("TT-101").await?;
//! # Ok(()) }
//! ```

use opcua_rs_types::{
    AliasNameDataType, CallMethodRequest, DataValue, ExpandedNodeId, MethodId, NodeId, ObjectId, StatusCode,
    Variant,
};

use crate::error::{ClientError, ClientResult};
use crate::pseudo_session::{PseudoSession, structures};
use crate::session::Session;

/// Aliases accepted in one answer.
const MAX_ALIASES: usize = 100_000;

/// Escapes a text for a `Like` pattern that matches it exactly.
pub fn escape_pattern(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\' | '[' | ']') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Calls `FindAlias` on a category: the aliases of the category and its sub-categories matching
/// `pattern` (`%`: any text, `_`: one character, `[a-z]`; see [`escape_pattern`]).
/// `reference_type` restricts the result to a subtype of `AliasFor` (null: no restriction).
pub async fn find_alias<S: PseudoSession>(
    session: &S,
    category: &NodeId,
    pattern: &str,
    reference_type: &NodeId,
) -> ClientResult<Vec<AliasNameDataType>> {
    let method_id = match category.as_ns0_numeric().map(ObjectId) {
        Some(ObjectId::Aliases) => MethodId::Aliases_FindAlias.into(),
        Some(ObjectId::TagVariables) => MethodId::TagVariables_FindAlias.into(),
        Some(ObjectId::Topics) => MethodId::Topics_FindAlias.into(),
        _ => session.find_method(category, "0:FindAlias").await?,
    };
    let request = CallMethodRequest {
        object_id: category.clone(),
        method_id,
        input_arguments: Some(vec![pattern.into(), reference_type.clone().into()]),
    };
    let r = session
        .call_raw(&[request])
        .await?
        .into_iter()
        .next()
        .ok_or(StatusCode::BAD_UNEXPECTED_ERROR)?;
    if r.status_code.is_bad() {
        return Err(ClientError::Status(r.status_code));
    }
    match r.output_arguments.unwrap_or_default().into_iter().next() {
        None | Some(Variant::Empty) => Ok(Vec::new()),
        Some(v) => structures(&DataValue::new(v), MAX_ALIASES),
    }
}

/// The nodes named `name` by any alias of the server, without duplicates. Searches the `Aliases`
/// category or, for the servers that do not support it, `TagVariables` and `Topics`.
/// `BadNoMatch` when the name is unknown.
pub async fn resolve_alias<S: PseudoSession>(session: &S, name: &str) -> ClientResult<Vec<ExpandedNodeId>> {
    let pattern = escape_pattern(name);
    let mut error = None;
    let mut found = Vec::new();
    for category in [ObjectId::Aliases, ObjectId::TagVariables, ObjectId::Topics] {
        match find_alias(session, &category.into(), &pattern, &NodeId::NULL).await {
            Ok(aliases) => {
                found.extend(aliases);
                if category == ObjectId::Aliases {
                    break;
                }
            }
            Err(ClientError::Status(s)) if is_unsupported(s) => {
                error.get_or_insert(s);
            }
            Err(e) => return Err(e),
        }
    }
    let mut out: Vec<ExpandedNodeId> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    // the answer is checked: a server may match the pattern in its own way
    for a in found.into_iter().filter(|a| a.alias_name.name.as_str() == name) {
        for n in a.referenced_nodes.unwrap_or_default() {
            if seen.insert(n.clone()) {
                out.push(n);
            }
        }
    }
    if out.is_empty() {
        return Err(ClientError::Status(error.unwrap_or(StatusCode::BAD_NO_MATCH)));
    }
    Ok(out)
}

/// The category, or its method, does not exist on this server.
fn is_unsupported(s: StatusCode) -> bool {
    [
        StatusCode::BAD_NODE_ID_UNKNOWN,
        StatusCode::BAD_METHOD_INVALID,
        StatusCode::BAD_NOT_IMPLEMENTED,
        StatusCode::BAD_NOT_SUPPORTED,
        StatusCode::BAD_NOT_EXECUTABLE,
        StatusCode::BAD_INTERNAL_ERROR,
    ]
    .contains(&s.code())
}

impl Session {
    /// The aliases of `category` (`ObjectId::Aliases` for all of them) matching `pattern`, see
    /// [`alias::find_alias`](find_alias).
    pub async fn find_alias(
        &self,
        category: impl Into<NodeId>,
        pattern: &str,
    ) -> ClientResult<Vec<AliasNameDataType>> {
        find_alias(self, &category.into(), pattern, &NodeId::NULL).await
    }

    /// The nodes of this server named `name` by an alias (see
    /// [`alias::resolve_alias`](resolve_alias), which also gives those of other servers);
    /// `BadNoMatch` when there is none.
    pub async fn resolve_alias(&self, name: &str) -> ClientResult<Vec<NodeId>> {
        let nodes: Vec<NodeId> = resolve_alias(self, name)
            .await?
            .into_iter()
            .filter(|n| n.server_index == 0 && n.namespace_uri.as_str().is_empty())
            .map(|n| n.node_id)
            .collect();
        if nodes.is_empty() {
            return Err(ClientError::Status(StatusCode::BAD_NO_MATCH));
        }
        Ok(nodes)
    }
}
