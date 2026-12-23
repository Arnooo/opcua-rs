//! Discovery servers: FindServersOnNetwork, and connection to a server known by its
//! application URI (node-opcua `findServersOnNetwork`, `OPCUAClient` with a discovery URL).

use std::sync::Arc;

use opcua_rs_transport::parse_endpoint_url;
use opcua_rs_types::{DateTime, FindServersOnNetworkRequest, ServerOnNetwork, ServiceResponse, StatusCode};

use crate::client::Client;
use crate::error::{ClientError, ClientResult};
use crate::session::Session;

/// Discovery URLs tried for one server.
const MAX_DISCOVERY_URLS: usize = 10;
/// Requests of [`Client::find_servers_on_network`]: bounds what a server can make it do.
const MAX_PAGES: usize = 1_000;

/// Answer of [`Client::find_servers_on_network`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ServersOnNetwork {
    /// The records, in the order of their ids.
    pub servers: Vec<ServerOnNetwork>,
    /// When the discovery server restarted its numbering: the RecordIds obtained before that
    /// time are meaningless (node-opcua gives the current time).
    pub last_counter_reset_time: DateTime,
}

/// The credentials were refused: trying them on another URL of the same server is useless.
fn is_identity_error(e: &ClientError) -> bool {
    matches!(e, ClientError::Status(s) if [
        StatusCode::BAD_USER_ACCESS_DENIED,
        StatusCode::BAD_IDENTITY_TOKEN_INVALID,
        StatusCode::BAD_IDENTITY_TOKEN_REJECTED,
        StatusCode::BAD_USER_SIGNATURE_INVALID,
    ]
    .contains(&s.code()))
}

impl Client {
    /// FindServersOnNetwork over an unsecured channel: the servers known by the discovery
    /// server at `discovery_url`, those of its network included when it uses mDNS. Only the
    /// servers with all the `capabilities` (`"DA"`, `"HD"`...), at most `limit` of them, after
    /// the record `starting_record_id` (0: from the beginning).
    ///
    /// The answer is not authenticated, and mDNS even less: verify the server certificate when
    /// connecting.
    pub async fn find_servers_on_network(
        &self,
        discovery_url: &str,
        starting_record_id: u32,
        capabilities: &[&str],
        limit: usize,
    ) -> ClientResult<ServersOnNetwork> {
        let mut out = ServersOnNetwork::default();
        let mut last = starting_record_id;
        for page in 0..MAX_PAGES {
            let room = limit.saturating_sub(out.servers.len());
            if room == 0 {
                break;
            }
            let request = FindServersOnNetworkRequest {
                starting_record_id: last,
                max_records_to_return: u32::try_from(room).unwrap_or(u32::MAX),
                server_capability_filter: Some(capabilities.iter().map(|c| (*c).into()).collect()),
                ..Default::default()
            };
            let response = self
                .inner
                .discovery_request(discovery_url, request.into())
                .await?;
            let ServiceResponse::FindServersOnNetwork(r) = response else {
                return Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE));
            };
            if page == 0 {
                out.last_counter_reset_time = r.last_counter_reset_time;
            }
            // a server may return fewer records than asked: go on until none is left
            let mut servers = r.servers.unwrap_or_default();
            servers.retain(|s| s.record_id > last);
            servers.sort_by_key(|s| s.record_id);
            let Some(newest) = servers.last().map(|s| s.record_id) else {
                break;
            };
            last = newest;
            out.servers.extend(servers.into_iter().take(room));
        }
        Ok(out)
    }

    /// Connects to the server `server_uri` registered with the discovery server at
    /// `discovery_url`: FindServers, then [`connect`](Self::connect) with each of its
    /// DiscoveryUrls until one works.
    ///
    /// The answer of the discovery server is not authenticated: the session, and its
    /// reconnections, only accept endpoints and a certificate of the application `server_uri`.
    /// Without security (policy None, anonymous) nothing proves the identity of the server.
    pub async fn connect_with_discovery(
        &self,
        discovery_url: &str,
        server_uri: &str,
    ) -> ClientResult<Session> {
        if server_uri.is_empty() {
            return Err(ClientError::Config("the URI of the server is empty".into()));
        }
        let found = self.find_servers(discovery_url, &[server_uri]).await?;
        let urls: Vec<String> = found
            .into_iter()
            .filter(|s| s.application_uri.as_str() == server_uri)
            .flat_map(|s| s.discovery_urls.unwrap_or_default())
            .map(|u| u.as_str().to_owned())
            .filter(|u| parse_endpoint_url(u).is_ok())
            .take(MAX_DISCOVERY_URLS)
            .collect();
        let client = Client {
            inner: Arc::new(self.inner.for_server(server_uri)),
        };
        let mut result = Err(ClientError::Status(StatusCode::BAD_NOT_FOUND));
        for url in urls {
            result = client.connect(&url).await;
            match &result {
                Ok(_) => break,
                Err(e) if is_identity_error(e) => break,
                Err(error) => tracing::debug!(%url, %error, "discovery URL not usable"),
            }
        }
        result
    }
}
