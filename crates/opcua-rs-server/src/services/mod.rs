//! Service dispatch (node-opcua `OPCUAServer._on_XxxRequest`).

mod attribute;
mod discovery;
mod history;
mod method;
mod node_management;
mod session;
mod subscription;
mod view;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use opcua_rs_types::{
    BinaryEncode, MemoryReservation, RequestHeader, ResponseHeader, ServiceFault, ServiceRequest,
    ServiceResponse, StatusCode,
};

use crate::audit::Audit;
use crate::diagnostics::Service;
use crate::server::{Connection, ServerInner};
use crate::session::Session;

pub(crate) use attribute::read_one;

pub(crate) fn fault(header: &RequestHeader, status: StatusCode) -> ServiceResponse {
    ServiceResponse::fault(header, status)
}

/// Checks the number of operations of a request.
pub(crate) fn check_count(len: usize, max: usize) -> Result<(), StatusCode> {
    if len == 0 {
        Err(StatusCode::BAD_NOTHING_TO_DO)
    } else if max > 0 && len > max {
        Err(StatusCode::BAD_TOO_MANY_OPERATIONS)
    } else {
        Ok(())
    }
}

/// Responses below this size are not accounted for: the server still answers when the budget is
/// exhausted.
const SMALL_RESPONSE: usize = 64 * 1024;

/// Memory of the response being built. The services whose response may be much larger than the
/// request charge it while they build it.
#[derive(Debug)]
pub(crate) struct ResponseMemory {
    reservation: MemoryReservation,
    size: usize,
    max: usize,
}

impl ResponseMemory {
    fn new(inner: &ServerInner) -> Self {
        Self {
            reservation: inner
                .memory
                .as_ref()
                .and_then(|m| m.try_reserve(0).ok())
                .unwrap_or_default(),
            size: 0,
            max: inner.config.limits.max_response_size,
        }
    }

    /// Adds `bytes` to the response. `BadResponseTooLarge`, or `BadOutOfMemory` when the budget of
    /// the server is exhausted: the request must be refused.
    pub fn take(&mut self, bytes: usize) -> Result<(), StatusCode> {
        self.size = self.size.saturating_add(bytes);
        if self.max > 0 && self.size > self.max {
            return Err(StatusCode::BAD_RESPONSE_TOO_LARGE);
        }
        if self.size <= SMALL_RESPONSE {
            return Ok(());
        }
        let missing = self.size.saturating_sub(self.reservation.bytes());
        self.reservation
            .grow(missing)
            .map_err(|_| StatusCode::BAD_OUT_OF_MEMORY)
    }

    /// `bytes` more for a value of type `T`.
    pub fn take_value<T: BinaryEncode>(&mut self, value: &T) -> Result<(), StatusCode> {
        self.take(std::mem::size_of::<T>().saturating_add(value.byte_len()))
    }
}

/// Handles one request and sends the response (Publish responses are sent later by the
/// subscription engine).
pub(crate) async fn handle(
    inner: Arc<ServerInner>,
    conn: Arc<Connection>,
    request_id: u32,
    request: ServiceRequest,
) {
    inner.metrics.requests.fetch_add(1, Ordering::Relaxed);
    let name = request.type_name();
    let audit = Audit::begin(&inner, &conn, &request);
    let mut memory = ResponseMemory::new(&inner);
    let response = dispatch(&inner, &conn, request_id, request, &mut memory).await;
    if let Some(mut response) = response {
        if memory.size == 0
            && let Err(status) = memory.take(response.byte_len_with_type_id())
        {
            response = ServiceResponse::ServiceFault(Box::new(ServiceFault {
                response_header: ResponseHeader::for_handle(response.request_handle(), status),
            }));
        }
        if let Some(audit) = audit {
            audit.finish(&inner, &response);
        }
        let status = response.service_result();
        if status.is_bad() {
            inner.metrics.rejected_requests.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(service = name, %status, "request rejected");
        }
        let sent = conn
            .sender
            .send_reserved(request_id, response, memory.reservation)
            .await;
        if sent.is_err() {
            tracing::debug!(service = name, "response not sent: channel closed");
        }
    }
}

async fn dispatch(
    inner: &Arc<ServerInner>,
    conn: &Arc<Connection>,
    request_id: u32,
    request: ServiceRequest,
    memory: &mut ResponseMemory,
) -> Option<ServiceResponse> {
    match request {
        ServiceRequest::GetEndpoints(r) => return Some(discovery::get_endpoints(inner, &r)),
        ServiceRequest::FindServers(r) => return Some(discovery::find_servers(inner, conn, &r)),
        ServiceRequest::FindServersOnNetwork(r) => {
            return Some(discovery::find_servers_on_network(inner, conn, &r));
        }
        ServiceRequest::RegisterServer(r) => return Some(discovery::register_server(inner, conn, *r).await),
        ServiceRequest::RegisterServer2(r) => {
            return Some(discovery::register_server2(inner, conn, *r).await);
        }
        ServiceRequest::CreateSession(r) if !discovery::accepts_sessions(inner) => {
            return Some(fault(&r.request_header, StatusCode::BAD_SERVICE_UNSUPPORTED));
        }
        ServiceRequest::CreateSession(r) => return Some(session::create_session(inner, conn, *r).await),
        ServiceRequest::ActivateSession(r) => return Some(session::activate_session(inner, conn, *r).await),
        ServiceRequest::CloseSession(r) => return Some(session::close_session(inner, conn, &r).await),
        _ => {}
    }
    let header = request.request_header().clone();
    let session = match inner
        .sessions
        .find_for_request(&header.authentication_token, conn.info.channel_id)
    {
        Ok(s) => s,
        Err(status) => {
            if status == StatusCode::BAD_SECURE_CHANNEL_ID_INVALID {
                inner
                    .metrics
                    .security_rejected_requests
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Some(fault(&header, status));
        }
    };
    session.touch();
    let service = Service::of(&request);
    let response = service_request(inner, conn, &session, request_id, request, memory).await;
    // Publish answers later: counted here, without error
    let status = response
        .as_ref()
        .map_or(StatusCode::GOOD, ServiceResponse::service_result);
    session.counters.record(service, status);
    response
}

/// Requests of an activated session.
async fn service_request(
    inner: &Arc<ServerInner>,
    conn: &Arc<Connection>,
    session: &Arc<Session>,
    request_id: u32,
    request: ServiceRequest,
    memory: &mut ResponseMemory,
) -> Option<ServiceResponse> {
    let response = match request {
        ServiceRequest::Cancel(r) => session::cancel(session, &r),
        ServiceRequest::Read(r) => attribute::read(inner, session, &r, memory),
        ServiceRequest::Write(r) => attribute::write(inner, session, &r),
        ServiceRequest::Browse(r) => view::browse(inner, session, &r, memory),
        ServiceRequest::BrowseNext(r) => view::browse_next(inner, session, &r),
        ServiceRequest::TranslateBrowsePathsToNodeIds(r) => view::translate(inner, session, &r, memory),
        ServiceRequest::RegisterNodes(r) => view::register_nodes(inner, &r),
        ServiceRequest::UnregisterNodes(r) => view::unregister_nodes(inner, &r),
        ServiceRequest::Call(r) => method::call(inner, session, *r, memory).await,
        ServiceRequest::HistoryRead(r) => history::read(inner, session, *r).await,
        ServiceRequest::HistoryUpdate(r) => history::update(inner, session, *r).await,
        ServiceRequest::CreateSubscription(r) => subscription::create_subscription(inner, session, &r),
        ServiceRequest::ModifySubscription(r) => subscription::modify_subscription(inner, session, &r),
        ServiceRequest::SetPublishingMode(r) => subscription::set_publishing_mode(session, &r),
        ServiceRequest::DeleteSubscriptions(r) => {
            subscription::delete_subscriptions(inner, session, &r).await
        }
        ServiceRequest::TransferSubscriptions(r) => {
            subscription::transfer_subscriptions(inner, session, &r).await
        }
        ServiceRequest::Publish(r) => {
            return subscription::publish(inner, session, conn, request_id, *r).await;
        }
        ServiceRequest::Republish(r) => subscription::republish(session, &r),
        ServiceRequest::CreateMonitoredItems(r) => subscription::create_monitored_items(inner, session, &r),
        ServiceRequest::ModifyMonitoredItems(r) => subscription::modify_monitored_items(inner, session, &r),
        ServiceRequest::DeleteMonitoredItems(r) => subscription::delete_monitored_items(inner, session, &r),
        ServiceRequest::SetMonitoringMode(r) => subscription::set_monitoring_mode(inner, session, &r),
        ServiceRequest::SetTriggering(r) => subscription::set_triggering(inner, session, &r),
        ServiceRequest::AddNodes(r) => node_management::add_nodes(inner, session, &r),
        ServiceRequest::AddReferences(r) => node_management::add_references(inner, session, &r),
        ServiceRequest::DeleteNodes(r) => node_management::delete_nodes(inner, session, &r),
        ServiceRequest::DeleteReferences(r) => node_management::delete_references(inner, session, &r),
        other => fault(other.request_header(), StatusCode::BAD_SERVICE_UNSUPPORTED),
    };
    Some(response)
}
