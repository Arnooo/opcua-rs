//! View service set: Browse, BrowseNext, TranslateBrowsePathsToNodeIds, RegisterNodes,
//! UnregisterNodes.

use std::collections::VecDeque;

use opcua_rs_crypto::random_bytes;
use opcua_rs_types::{
    BinaryEncode, BrowseNextRequest, BrowseNextResponse, BrowsePathResult, BrowsePathTarget, BrowseRequest,
    BrowseResponse, BrowseResult, ByteString, ReferenceDescription, RegisterNodesRequest,
    RegisterNodesResponse, ResponseHeader, ServiceResponse, StatusCode, TranslateBrowsePathsToNodeIdsRequest,
    TranslateBrowsePathsToNodeIdsResponse, UnregisterNodesRequest, UnregisterNodesResponse,
};

use super::{ResponseMemory, check_count, fault};
use crate::server::ServerInner;
use crate::session::{ContinuationPoint, Session};

/// Nodes browsed, or paths followed, per lock acquisition: writers do not wait for the whole request.
const LOCK_BATCH: usize = 16;
/// References examined by one TranslateBrowsePathsToNodeIds request (about 0.5 s); the paths left are
/// answered `BadTooManyMatches`.
const MAX_TRANSLATE_WORK: usize = 5_000_000;

fn max_references(inner: &ServerInner, requested: u32) -> usize {
    let server = inner.config.limits.max_references_per_node.max(1);
    let n = if requested == 0 {
        server
    } else {
        requested.min(server)
    };
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// Approximate size in memory.
fn size_of(r: &ReferenceDescription) -> usize {
    std::mem::size_of::<ReferenceDescription>().saturating_add(r.byte_len())
}

/// Splits the references into a first page and a continuation point.
fn page(session: &Session, inner: &ServerInner, refs: Vec<ReferenceDescription>, max: usize) -> BrowseResult {
    if refs.len() <= max {
        return BrowseResult {
            status_code: StatusCode::GOOD,
            continuation_point: ByteString::null(),
            references: Some(refs),
        };
    }
    let none = BrowseResult {
        status_code: StatusCode::BAD_NO_CONTINUATION_POINTS,
        continuation_point: ByteString::null(),
        references: None,
    };
    let mut cps = session.continuation_points.lock();
    if cps.len() >= inner.config.limits.max_browse_continuation_points.max(1) {
        return none;
    }
    let Ok(memory) = inner
        .env
        .session_memory
        .try_reserve(refs.iter().skip(max).map(size_of).sum())
    else {
        return none;
    };
    let mut remaining: VecDeque<ReferenceDescription> = refs.into();
    let first: Vec<_> = remaining.drain(..max).collect();
    let id = random_bytes(16);
    cps.push_back(ContinuationPoint {
        id: id.clone(),
        remaining,
        max,
        memory,
    });
    BrowseResult {
        status_code: StatusCode::GOOD,
        continuation_point: ByteString::from(id),
        references: Some(first),
    }
}

/// Browse.
pub(crate) fn browse(
    inner: &ServerInner,
    session: &Session,
    r: &BrowseRequest,
    memory: &mut ResponseMemory,
) -> ServiceResponse {
    let h = &r.request_header;
    let nodes = r.nodes_to_browse.as_deref().unwrap_or(&[]);
    if let Err(s) = check_count(nodes.len(), inner.config.limits.max_nodes_per_browse) {
        return fault(h, s);
    }
    let ctx = session.access();
    let max = max_references(inner, r.requested_max_references_per_node);
    if let Err(s) = inner.address_space.read().check_view(&r.view) {
        return fault(h, s);
    }
    let mut results: Vec<BrowseResult> = Vec::with_capacity(nodes.len());
    for batch in nodes.chunks(LOCK_BATCH) {
        let browsed: Vec<_> = {
            let space = inner.address_space.read();
            batch.iter().map(|d| space.browse(d, &ctx)).collect()
        };
        for res in browsed {
            let result = match res {
                Ok(refs) => page(session, inner, refs, max),
                Err(status_code) => BrowseResult {
                    status_code,
                    continuation_point: ByteString::null(),
                    references: None,
                },
            };
            let size: usize = result.references.iter().flatten().map(size_of).sum();
            let charged = memory.take(size.saturating_add(64));
            results.push(result);
            if let Err(s) = charged {
                // the client will not know these continuation points
                session
                    .continuation_points
                    .lock()
                    .retain(|c| !results.iter().any(|r| r.continuation_point.as_bytes() == c.id));
                return fault(h, s);
            }
        }
    }
    BrowseResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}

/// BrowseNext.
pub(crate) fn browse_next(inner: &ServerInner, session: &Session, r: &BrowseNextRequest) -> ServiceResponse {
    let h = &r.request_header;
    let points = r.continuation_points.as_deref().unwrap_or(&[]);
    if let Err(s) = check_count(points.len(), inner.config.limits.max_nodes_per_browse) {
        return fault(h, s);
    }
    let mut cps = session.continuation_points.lock();
    let results = points
        .iter()
        .map(|cp| {
            let id = cp.as_bytes();
            let Some(pos) = cps.iter().position(|c| c.id == id) else {
                return BrowseResult {
                    status_code: StatusCode::BAD_CONTINUATION_POINT_INVALID,
                    continuation_point: ByteString::null(),
                    references: None,
                };
            };
            if r.release_continuation_points {
                cps.remove(pos);
                return BrowseResult {
                    status_code: StatusCode::GOOD,
                    continuation_point: ByteString::null(),
                    references: None,
                };
            }
            let Some(c) = cps.get_mut(pos) else {
                return BrowseResult {
                    status_code: StatusCode::BAD_CONTINUATION_POINT_INVALID,
                    continuation_point: ByteString::null(),
                    references: None,
                };
            };
            let n = c.max.min(c.remaining.len());
            let refs: Vec<_> = c.remaining.drain(..n).collect();
            c.memory.shrink(refs.iter().map(size_of).sum());
            let continuation_point = if c.remaining.is_empty() {
                cps.remove(pos);
                ByteString::null()
            } else {
                ByteString::from(id.to_vec())
            };
            BrowseResult {
                status_code: StatusCode::GOOD,
                continuation_point,
                references: Some(refs),
            }
        })
        .collect();
    BrowseNextResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}

/// TranslateBrowsePathsToNodeIds.
pub(crate) fn translate(
    inner: &ServerInner,
    session: &Session,
    r: &TranslateBrowsePathsToNodeIdsRequest,
    memory: &mut ResponseMemory,
) -> ServiceResponse {
    let h = &r.request_header;
    let paths = r.browse_paths.as_deref().unwrap_or(&[]);
    if let Err(s) = check_count(
        paths.len(),
        inner.config.limits.max_nodes_per_translate_browse_paths,
    ) {
        return fault(h, s);
    }
    let ctx = session.access();
    let mut results: Vec<BrowsePathResult> = Vec::with_capacity(paths.len());
    let mut work = MAX_TRANSLATE_WORK;
    for batch in paths.chunks(LOCK_BATCH) {
        let space = inner.address_space.read();
        for p in batch {
            let result = space.translate_browse_path_within(p, &ctx, &mut work);
            let targets = result.targets.as_ref().map_or(0, Vec::len);
            let size = targets.saturating_mul(std::mem::size_of::<BrowsePathTarget>());
            if let Err(s) = memory.take(size.saturating_add(result.byte_len())) {
                return fault(h, s);
            }
            results.push(result);
        }
    }
    TranslateBrowsePathsToNodeIdsResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}

/// RegisterNodes: the node ids are returned unchanged.
pub(crate) fn register_nodes(inner: &ServerInner, r: &RegisterNodesRequest) -> ServiceResponse {
    let h = &r.request_header;
    let nodes = r.nodes_to_register.as_deref().unwrap_or(&[]);
    if let Err(s) = check_count(nodes.len(), inner.config.limits.max_nodes_per_register_nodes) {
        return fault(h, s);
    }
    RegisterNodesResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        registered_node_ids: Some(nodes.to_vec()),
    }
    .into()
}

/// UnregisterNodes.
pub(crate) fn unregister_nodes(inner: &ServerInner, r: &UnregisterNodesRequest) -> ServiceResponse {
    let h = &r.request_header;
    let nodes = r.nodes_to_unregister.as_deref().unwrap_or(&[]);
    if let Err(s) = check_count(nodes.len(), inner.config.limits.max_nodes_per_register_nodes) {
        return fault(h, s);
    }
    UnregisterNodesResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
    }
    .into()
}
