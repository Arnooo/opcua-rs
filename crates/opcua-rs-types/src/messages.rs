//! Hand-written convenience constructors for common generated messages.

use crate::{
    AttributeId, DateTime, DiagnosticInfo, ExtensionObject, NodeId, QualifiedName, ReadValueId,
    RequestHeader, ResponseHeader, ServiceFault, ServiceResponse, StatusCode, UaString,
};

impl RequestHeader {
    /// A request header with the given authentication token and request handle, stamped
    /// with the current time.
    pub fn new(authentication_token: NodeId, request_handle: u32, timeout_hint_ms: u32) -> Self {
        Self {
            authentication_token,
            timestamp: DateTime::now(),
            request_handle,
            return_diagnostics: 0,
            audit_entry_id: UaString::null(),
            timeout_hint: timeout_hint_ms,
            additional_header: ExtensionObject::null(),
        }
    }
}

impl ResponseHeader {
    /// A response header answering `request`, stamped with the current time.
    pub fn new(request: &RequestHeader, service_result: StatusCode) -> Self {
        Self::for_handle(request.request_handle, service_result)
    }

    /// A response header for a request handle, stamped with the current time.
    pub fn for_handle(request_handle: u32, service_result: StatusCode) -> Self {
        Self {
            timestamp: DateTime::now(),
            request_handle,
            service_result,
            service_diagnostics: DiagnosticInfo::null(),
            string_table: None,
            additional_header: ExtensionObject::null(),
        }
    }
}

impl ServiceFault {
    /// A service fault answering `request` with a (bad) status.
    pub fn new(request: &RequestHeader, service_result: StatusCode) -> Self {
        Self {
            response_header: ResponseHeader::new(request, service_result),
        }
    }
}

impl ServiceResponse {
    /// A `ServiceFault` response.
    pub fn fault(request: &RequestHeader, service_result: StatusCode) -> Self {
        ServiceFault::new(request, service_result).into()
    }
}

impl ReadValueId {
    /// Read `attribute` of `node_id` (no index range, default encoding).
    pub fn new(node_id: impl Into<NodeId>, attribute: AttributeId) -> Self {
        Self {
            node_id: node_id.into(),
            attribute_id: attribute.as_u32(),
            index_range: UaString::null(),
            data_encoding: QualifiedName::null(),
        }
    }

    /// Read the `Value` attribute of `node_id`.
    pub fn value_of(node_id: impl Into<NodeId>) -> Self {
        Self::new(node_id, AttributeId::Value)
    }
}
