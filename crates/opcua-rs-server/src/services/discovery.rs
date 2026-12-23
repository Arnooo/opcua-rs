//! Discovery service set: GetEndpoints, FindServers, and the services of discovery servers.

use std::sync::Arc;

use opcua_rs_types::{
    ExtensionObject, FindServersOnNetworkRequest, FindServersOnNetworkResponse, FindServersRequest,
    FindServersResponse, GetEndpointsRequest, GetEndpointsResponse, RegisterServer2Request,
    RegisterServer2Response, RegisterServerRequest, RegisterServerResponse, RegisteredServer, ResponseHeader,
    ServiceResponse, StatusCode,
};

use super::fault;
use crate::server::{Connection, ServerInner};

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

/// FindServers: this server, unless `serverUris` excludes it; or the answer of the
/// [`DiscoveryService`](crate::DiscoveryService).
pub(crate) fn find_servers(
    inner: &ServerInner,
    conn: &Connection,
    r: &FindServersRequest,
) -> ServiceResponse {
    let app = inner.application.read().clone();
    let servers = match &inner.config.discovery_service {
        Some(d) => match d.find_servers(app, r, &conn.info) {
            Ok(servers) => servers,
            Err(status) => return fault(&r.request_header, status),
        },
        None => {
            let mut wanted = r.server_uris.iter().flatten().peekable();
            if wanted.peek().is_none() || wanted.any(|u| *u == app.application_uri) {
                vec![app]
            } else {
                Vec::new()
            }
        }
    };
    FindServersResponse {
        response_header: ResponseHeader::new(&r.request_header, StatusCode::GOOD),
        servers: Some(servers),
    }
    .into()
}

/// `false` on a discovery server without sessions.
pub(crate) fn accepts_sessions(inner: &ServerInner) -> bool {
    inner
        .config
        .discovery_service
        .as_ref()
        .is_none_or(|d| d.accepts_sessions())
}

/// FindServersOnNetwork: discovery servers only (Part 4 §5.5.3).
pub(crate) fn find_servers_on_network(
    inner: &ServerInner,
    conn: &Connection,
    r: &FindServersOnNetworkRequest,
) -> ServiceResponse {
    let result = match &inner.config.discovery_service {
        Some(d) => d.find_servers_on_network(r, &conn.info),
        None => Err(StatusCode::BAD_SERVICE_UNSUPPORTED),
    };
    match result {
        Ok((last_counter_reset_time, servers)) => FindServersOnNetworkResponse {
            response_header: ResponseHeader::new(&r.request_header, StatusCode::GOOD),
            last_counter_reset_time,
            servers: Some(servers),
        }
        .into(),
        Err(status) => fault(&r.request_header, status),
    }
}

async fn register(
    inner: &ServerInner,
    conn: &Arc<Connection>,
    server: RegisteredServer,
    configuration: Option<Vec<ExtensionObject>>,
) -> Result<Vec<StatusCode>, StatusCode> {
    let service = inner
        .config
        .discovery_service
        .clone()
        .ok_or(StatusCode::BAD_SERVICE_UNSUPPORTED)?;
    let conn = conn.clone();
    tokio::task::spawn_blocking(move || service.register_server(server, configuration, &conn.info))
        .await
        .unwrap_or(Err(StatusCode::BAD_INTERNAL_ERROR))
}

/// RegisterServer: discovery servers only.
pub(crate) async fn register_server(
    inner: &ServerInner,
    conn: &Arc<Connection>,
    r: RegisterServerRequest,
) -> ServiceResponse {
    match register(inner, conn, r.server, None).await {
        Ok(_) => RegisterServerResponse {
            response_header: ResponseHeader::new(&r.request_header, StatusCode::GOOD),
        }
        .into(),
        Err(status) => fault(&r.request_header, status),
    }
}

/// RegisterServer2: discovery servers only.
pub(crate) async fn register_server2(
    inner: &ServerInner,
    conn: &Arc<Connection>,
    r: RegisterServer2Request,
) -> ServiceResponse {
    let configuration = r.discovery_configuration.unwrap_or_default();
    match register(inner, conn, r.server, Some(configuration)).await {
        Ok(results) => RegisterServer2Response {
            response_header: ResponseHeader::new(&r.request_header, StatusCode::GOOD),
            configuration_results: Some(results),
            diagnostic_infos: None,
        }
        .into(),
        Err(status) => fault(&r.request_header, status),
    }
}
