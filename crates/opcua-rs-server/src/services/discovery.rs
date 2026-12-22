//! Discovery service set: GetEndpoints, FindServers.

use opcua_rs_types::{
    FindServersRequest, FindServersResponse, GetEndpointsRequest, GetEndpointsResponse, ResponseHeader,
    ServiceResponse, StatusCode,
};

use crate::server::ServerInner;

/// GetEndpoints: all endpoints, filtered by transport profile when `profileUris` is set.
pub(crate) fn get_endpoints(inner: &ServerInner, r: &GetEndpointsRequest) -> ServiceResponse {
    let profiles: Vec<&str> = r.profile_uris.iter().flatten().map(|p| p.as_str()).collect();
    let endpoints = inner
        .endpoints()
        .into_iter()
        .filter(|e| profiles.is_empty() || profiles.contains(&e.transport_profile_uri.as_str()))
        .collect();
    GetEndpointsResponse {
        response_header: ResponseHeader::new(&r.request_header, StatusCode::GOOD),
        endpoints: Some(endpoints),
    }
    .into()
}

/// FindServers: this server, unless `serverUris` excludes it.
pub(crate) fn find_servers(inner: &ServerInner, r: &FindServersRequest) -> ServiceResponse {
    let app = inner.application.read().clone();
    let wanted: Vec<&str> = r.server_uris.iter().flatten().map(|p| p.as_str()).collect();
    let servers = if wanted.is_empty() || wanted.contains(&app.application_uri.as_str()) {
        vec![app]
    } else {
        Vec::new()
    };
    FindServersResponse {
        response_header: ResponseHeader::new(&r.request_header, StatusCode::GOOD),
        servers: Some(servers),
    }
    .into()
}
