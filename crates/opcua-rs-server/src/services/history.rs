//! HistoryRead and HistoryUpdate: executed on the blocking thread pool (storages do I/O,
//! aggregates use CPU time), a bounded number at a time.

use std::sync::Arc;

use opcua_rs_types::{
    HistoryReadRequest, HistoryReadResponse, HistoryUpdateRequest, HistoryUpdateResponse, RequestHeader,
    ResponseHeader, ServiceResponse, StatusCode,
};

use super::fault;
use crate::server::ServerInner;
use crate::session::Session;

async fn blocking<T: Send + 'static>(
    inner: &Arc<ServerInner>,
    header: &RequestHeader,
    f: impl FnOnce(&ServerInner) -> Result<T, StatusCode> + Send + 'static,
) -> Result<T, ServiceResponse> {
    let Ok(_permit) = inner.history.permits.acquire().await else {
        return Err(fault(header, StatusCode::BAD_SHUTDOWN));
    };
    let i = inner.clone();
    match tokio::task::spawn_blocking(move || f(&i)).await {
        Ok(r) => r.map_err(|s| fault(header, s)),
        Err(_) => {
            tracing::warn!("history storage panicked");
            Err(fault(header, StatusCode::BAD_INTERNAL_ERROR))
        }
    }
}

/// HistoryRead.
pub(crate) async fn read(
    inner: &Arc<ServerInner>,
    session: &Arc<Session>,
    r: HistoryReadRequest,
) -> ServiceResponse {
    let h = r.request_header.clone();
    let session = session.clone();
    let results = blocking(inner, &h, move |i| {
        i.history
            .handle_read(&i.address_space, &session.access(), &session.history, &r)
    })
    .await;
    match results {
        Ok(results) => HistoryReadResponse {
            response_header: ResponseHeader::new(&h, StatusCode::GOOD),
            results: Some(results),
            diagnostic_infos: None,
        }
        .into(),
        Err(fault) => fault,
    }
}

/// HistoryUpdate.
pub(crate) async fn update(
    inner: &Arc<ServerInner>,
    session: &Arc<Session>,
    r: HistoryUpdateRequest,
) -> ServiceResponse {
    let h = r.request_header;
    let details = r.history_update_details.unwrap_or_default();
    let session = session.clone();
    let results = blocking(inner, &h, move |i| {
        i.history
            .handle_update(&i.address_space, &session.access(), &details)
    })
    .await;
    match results {
        Ok(results) => HistoryUpdateResponse {
            response_header: ResponseHeader::new(&h, StatusCode::GOOD),
            results: Some(results),
            diagnostic_infos: None,
        }
        .into(),
        Err(fault) => fault,
    }
}
