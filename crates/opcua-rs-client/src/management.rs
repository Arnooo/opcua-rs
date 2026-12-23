//! NodeManagement services, RegisterNodes / UnregisterNodes and FindServers (node-opcua
//! `session.registerNodes`, `client.findServers`...).

use opcua_rs_types::{
    AddNodesItem, AddNodesRequest, AddNodesResult, AddReferencesItem, AddReferencesRequest,
    ApplicationDescription, DeleteNodesItem, DeleteNodesRequest, DeleteReferencesItem,
    DeleteReferencesRequest, FindServersRequest, NodeId, RegisterNodesRequest, ServiceResponse, StatusCode,
    UnregisterNodesRequest,
};

use crate::client::Client;
use crate::error::{ClientError, ClientResult};
use crate::session::{Session, expect_len};

const UNKNOWN: ClientError = ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE);

impl Session {
    /// AddNodes service: one result (status and new NodeId) per item, in order. Servers
    /// usually reserve it to administrators (`BadUserAccessDenied`) or do not support it
    /// (`Err(Status(BadServiceUnsupported))`).
    pub async fn add_nodes(&self, nodes: &[AddNodesItem]) -> ClientResult<Vec<AddNodesResult>> {
        if nodes.is_empty() {
            return Ok(Vec::new());
        }
        let request = AddNodesRequest {
            nodes_to_add: Some(nodes.to_vec()),
            ..Default::default()
        };
        match self.send_request(request.into()).await? {
            ServiceResponse::AddNodes(r) => expect_len(r.results.unwrap_or_default(), nodes.len()),
            _ => Err(UNKNOWN),
        }
    }

    /// AddReferences service: one status per item, in order.
    pub async fn add_references(&self, references: &[AddReferencesItem]) -> ClientResult<Vec<StatusCode>> {
        if references.is_empty() {
            return Ok(Vec::new());
        }
        let request = AddReferencesRequest {
            references_to_add: Some(references.to_vec()),
            ..Default::default()
        };
        match self.send_request(request.into()).await? {
            ServiceResponse::AddReferences(r) => expect_len(r.results.unwrap_or_default(), references.len()),
            _ => Err(UNKNOWN),
        }
    }

    /// DeleteNodes service: one status per item, in order.
    pub async fn delete_nodes(&self, nodes: &[DeleteNodesItem]) -> ClientResult<Vec<StatusCode>> {
        if nodes.is_empty() {
            return Ok(Vec::new());
        }
        let request = DeleteNodesRequest {
            nodes_to_delete: Some(nodes.to_vec()),
            ..Default::default()
        };
        match self.send_request(request.into()).await? {
            ServiceResponse::DeleteNodes(r) => expect_len(r.results.unwrap_or_default(), nodes.len()),
            _ => Err(UNKNOWN),
        }
    }

    /// DeleteReferences service: one status per item, in order.
    pub async fn delete_references(
        &self,
        references: &[DeleteReferencesItem],
    ) -> ClientResult<Vec<StatusCode>> {
        if references.is_empty() {
            return Ok(Vec::new());
        }
        let request = DeleteReferencesRequest {
            references_to_delete: Some(references.to_vec()),
            ..Default::default()
        };
        match self.send_request(request.into()).await? {
            ServiceResponse::DeleteReferences(r) => {
                expect_len(r.results.unwrap_or_default(), references.len())
            }
            _ => Err(UNKNOWN),
        }
    }

    /// RegisterNodes: ids to use instead of `nodes` for repeated accesses, in order. They are
    /// valid in this session only: register again after a
    /// [`Reconnected { session_recreated: true }`](crate::SessionEvent::Reconnected) event.
    pub async fn register_nodes(&self, nodes: &[NodeId]) -> ClientResult<Vec<NodeId>> {
        if nodes.is_empty() {
            return Ok(Vec::new());
        }
        let request = RegisterNodesRequest {
            nodes_to_register: Some(nodes.to_vec()),
            ..Default::default()
        };
        match self.send_request(request.into()).await? {
            ServiceResponse::RegisterNodes(r) => {
                expect_len(r.registered_node_ids.unwrap_or_default(), nodes.len())
            }
            _ => Err(UNKNOWN),
        }
    }

    /// UnregisterNodes: releases ids returned by [`register_nodes`](Self::register_nodes).
    pub async fn unregister_nodes(&self, nodes: &[NodeId]) -> ClientResult<()> {
        if nodes.is_empty() {
            return Ok(());
        }
        let request = UnregisterNodesRequest {
            nodes_to_unregister: Some(nodes.to_vec()),
            ..Default::default()
        };
        match self.send_request(request.into()).await? {
            ServiceResponse::UnregisterNodes(_) => Ok(()),
            _ => Err(UNKNOWN),
        }
    }
}

impl Client {
    /// FindServers over an unsecured channel (node-opcua `client.findServers()`): the servers
    /// known at `url` (a server or a discovery server), limited to `server_uris` when not
    /// empty. The answer is not authenticated: verify the server certificate when connecting.
    pub async fn find_servers(
        &self,
        url: &str,
        server_uris: &[&str],
    ) -> ClientResult<Vec<ApplicationDescription>> {
        let request = FindServersRequest {
            endpoint_url: url.into(),
            server_uris: (!server_uris.is_empty()).then(|| server_uris.iter().map(|u| (*u).into()).collect()),
            ..Default::default()
        };
        match self.inner.discovery_request(url, request.into()).await? {
            ServiceResponse::FindServers(r) => Ok(r.servers.unwrap_or_default()),
            _ => Err(UNKNOWN),
        }
    }
}
