//! NodeManagement service set: AddNodes, AddReferences, DeleteNodes, DeleteReferences
//! (node-opcua `OPCUAServer._on_AddNodes` ...). The operations are implemented and checked
//! by the address space; the services are disabled unless
//! [`ServerBuilder::node_management`](crate::ServerBuilder::node_management) is set.
//!
//! Each request that changed something is published once on
//! [`ServerHandle::model_changes`](crate::ServerHandle::model_changes): the hook for
//! `GeneralModelChangeEventType` / `SemanticChangeEventType` events.

use std::sync::Arc;

use opcua_rs_address_space::AddressSpace;
use opcua_rs_types::{
    AddNodesRequest, AddNodesResponse, AddReferencesRequest, AddReferencesResponse, DeleteNodesRequest,
    DeleteNodesResponse, DeleteReferencesRequest, DeleteReferencesResponse, ModelChangeStructureDataType,
    ModelChangeStructureVerbMask, NodeId, ResponseHeader, ServiceResponse, StatusCode,
};

use super::{check_count, fault};
use crate::server::ServerInner;
use crate::session::Session;

/// Items processed per write lock acquisition: other sessions are not locked out by a large
/// request.
const LOCK_BATCH: usize = 32;

fn check(inner: &ServerInner, len: usize) -> Result<(), StatusCode> {
    if !inner.config.node_management {
        return Err(StatusCode::BAD_SERVICE_UNSUPPORTED);
    }
    check_count(len, inner.config.limits.max_nodes_per_node_management)
}

fn verb(v: ModelChangeStructureVerbMask) -> u8 {
    u8::try_from(v.as_i32()).unwrap_or(0)
}

fn change(
    space: &AddressSpace,
    node: &NodeId,
    v: ModelChangeStructureVerbMask,
) -> ModelChangeStructureDataType {
    ModelChangeStructureDataType {
        affected: node.clone(),
        affected_type: space
            .find_node(node)
            .and_then(|n| n.type_definition().cloned())
            .unwrap_or(NodeId::NULL),
        verb: verb(v),
    }
}

/// Runs `op` on batches of items under the write lock and collects the results and changes.
fn run<I, R>(
    inner: &ServerInner,
    items: &[I],
    mut op: impl FnMut(&mut AddressSpace, &I, &mut Vec<ModelChangeStructureDataType>) -> R,
) -> Vec<R> {
    let mut results = Vec::with_capacity(items.len());
    let mut changes = Vec::new();
    for batch in items.chunks(LOCK_BATCH) {
        let mut space = inner.address_space.write();
        results.extend(batch.iter().map(|i| op(&mut space, i, &mut changes)));
        let deleted = verb(ModelChangeStructureVerbMask::NodeDeleted);
        if changes.last().is_some_and(|c| c.verb == deleted) {
            // before anybody can add a node with the same NodeId
            inner.history.forget_deleted(&space);
        }
    }
    if !changes.is_empty() {
        // no receiver is not an error
        let _ = inner.model_changes.send(Arc::new(changes));
    }
    results
}

fn single(mut v: Vec<StatusCode>) -> StatusCode {
    v.pop().unwrap_or(StatusCode::BAD_INTERNAL_ERROR)
}

/// AddNodes.
pub(crate) fn add_nodes(inner: &ServerInner, session: &Session, r: &AddNodesRequest) -> ServiceResponse {
    let h = &r.request_header;
    let items = r.nodes_to_add.as_deref().unwrap_or(&[]);
    if let Err(s) = check(inner, items.len()) {
        return fault(h, s);
    }
    let ctx = session.access();
    let results = run(inner, items, |space, item, changes| {
        let result = space
            .add_nodes(std::slice::from_ref(item), &ctx)
            .pop()
            .unwrap_or_default();
        if result.status_code.is_good() {
            changes.push(change(
                space,
                &result.added_node_id,
                ModelChangeStructureVerbMask::NodeAdded,
            ));
        }
        result
    });
    AddNodesResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}

/// AddReferences.
pub(crate) fn add_references(
    inner: &ServerInner,
    session: &Session,
    r: &AddReferencesRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    let items = r.references_to_add.as_deref().unwrap_or(&[]);
    if let Err(s) = check(inner, items.len()) {
        return fault(h, s);
    }
    let ctx = session.access();
    let results = run(inner, items, |space, item, changes| {
        let status = single(space.add_references(std::slice::from_ref(item), &ctx));
        if status.is_good() {
            let v = ModelChangeStructureVerbMask::ReferenceAdded;
            changes.push(change(space, &item.source_node_id, v));
        }
        status
    });
    AddReferencesResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}

/// DeleteNodes.
pub(crate) fn delete_nodes(
    inner: &ServerInner,
    session: &Session,
    r: &DeleteNodesRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    let items = r.nodes_to_delete.as_deref().unwrap_or(&[]);
    if let Err(s) = check(inner, items.len()) {
        return fault(h, s);
    }
    let ctx = session.access();
    let results = run(inner, items, |space, item, changes| {
        // the type definition is not known anymore afterwards
        let removed = change(space, &item.node_id, ModelChangeStructureVerbMask::NodeDeleted);
        let status = single(space.delete_nodes(std::slice::from_ref(item), &ctx));
        if status.is_good() {
            changes.push(removed);
        }
        status
    });
    DeleteNodesResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}

/// DeleteReferences.
pub(crate) fn delete_references(
    inner: &ServerInner,
    session: &Session,
    r: &DeleteReferencesRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    let items = r.references_to_delete.as_deref().unwrap_or(&[]);
    if let Err(s) = check(inner, items.len()) {
        return fault(h, s);
    }
    let ctx = session.access();
    let results = run(inner, items, |space, item, changes| {
        let status = single(space.delete_references(std::slice::from_ref(item), &ctx));
        if status.is_good() {
            let v = ModelChangeStructureVerbMask::ReferenceDeleted;
            changes.push(change(space, &item.source_node_id, v));
        }
        status
    });
    DeleteReferencesResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}
