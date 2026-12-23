//! View service set: Browse, BrowseNext, TranslateBrowsePathsToNodeIds, RegisterNodes,
//! UnregisterNodes.

use std::collections::VecDeque;

use opcua_rs_crypto::random_bytes;
use opcua_rs_types::{
    BrowseNextRequest, BrowseNextResponse, BrowseRequest, BrowseResponse, BrowseResult, ByteString,
    ReferenceDescription, RegisterNodesRequest, RegisterNodesResponse, ResponseHeader, ServiceResponse,
    StatusCode, TranslateBrowsePathsToNodeIdsRequest, TranslateBrowsePathsToNodeIdsResponse,
    UnregisterNodesRequest, UnregisterNodesResponse,
};

use super::{check_count, fault};
use crate::server::ServerInner;
use crate::session::{ContinuationPoint, Session};

fn max_references(inner: &ServerInner, requested: u32) -> usize {
    let server = inner.config.limits.max_references_per_node.max(1);
    let n = if requested == 0 {
        server
    } else {
        requested.min(server)
    };
    usize::try_from(n).unwrap_or(usize::MAX)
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
    let mut cps = session.continuation_points.lock();
    if cps.len() >= inner.config.limits.max_browse_continuation_points.max(1) {
        return BrowseResult {
            status_code: StatusCode::BAD_NO_CONTINUATION_POINTS,
            continuation_point: ByteString::null(),
            references: None,
        };
    }
    let mut remaining: VecDeque<ReferenceDescription> = refs.into();
    let first: Vec<_> = remaining.drain(..max).collect();
    let id = random_bytes(16);
    cps.push_back(ContinuationPoint {
        id: id.clone(),
        remaining,
        max,
    });
    BrowseResult {
        status_code: StatusCode::GOOD,
        continuation_point: ByteString::from(id),
        references: Some(first),
    }
}

/// Browse.
pub(crate) fn browse(inner: &ServerInner, session: &Session, r: &BrowseRequest) -> ServiceResponse {
    let h = &r.request_header;
    let nodes = r.nodes_to_browse.as_deref().unwrap_or(&[]);
    if let Err(s) = check_count(nodes.len(), inner.config.limits.max_nodes_per_browse) {
        return fault(h, s);
    }
    let ctx = session.access();
    let max = max_references(inner, r.requested_max_references_per_node);
    let browsed: Vec<Result<Vec<ReferenceDescription>, StatusCode>> = {
        let space = inner.address_space.read();
        if let Err(s) = space.check_view(&r.view) {
            return fault(h, s);
        }
        nodes.iter().map(|d| space.browse(d, &ctx)).collect()
    };
    let results = browsed
        .into_iter()
        .map(|res| match res {
            Ok(refs) => page(session, inner, refs, max),
            Err(status_code) => BrowseResult {
                status_code,
                continuation_point: ByteString::null(),
                references: None,
            },
        })
        .collect();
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
) -> ServiceResponse {
    let h = &r.request_header;
    let paths = r.browse_paths.as_deref().unwrap_or(&[]);
    if let Err(s) = check_count(
        paths.len(),
        inner.config.limits.max_nodes_per_translate_browse_paths,
    ) {
        return fault(h, s);
    }
    let results = {
        let ctx = session.access();
        let space = inner.address_space.read();
        paths
            .iter()
            .map(|p| space.translate_browse_path_for(p, &ctx))
            .collect()
    };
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
