//! Discovery beyond this server: the hook of discovery servers (`opcua-rs-discovery`) and the
//! registration of a server with one ([`ServerBuilder::register_with`]).

use std::sync::Arc;

use opcua_rs_secure_channel::ChannelInfo;
use opcua_rs_types::{
    ApplicationDescription, ApplicationType, DateTime, ExtensionObject, FindServersOnNetworkRequest,
    FindServersRequest, RegisteredServer, ServerOnNetwork, StatusCode,
};

use crate::registration::{Registration, RegistrationStatus};
use crate::server::{ServerBuilder, ServerHandle};

/// Answers the discovery services in place of the server: what makes a server a discovery
/// server (OPC 10000-4 §5.5, OPC 10000-12 §4). Installed with
/// [`ServerBuilder::discovery_service`]; `opcua-rs-discovery` has the implementation of a Local
/// Discovery Server.
///
/// These services are called **without session**, FindServers and FindServersOnNetwork by
/// anybody. The implementation checks the caller with the [`ChannelInfo`]: security mode,
/// certificate (already verified against the trust list), address.
pub trait DiscoveryService: Send + Sync + std::fmt::Debug {
    /// FindServers. `own` describes this server. Must not block.
    fn find_servers(
        &self,
        own: ApplicationDescription,
        request: &FindServersRequest,
        peer: &ChannelInfo,
    ) -> Result<Vec<ApplicationDescription>, StatusCode>;

    /// FindServersOnNetwork: LastCounterResetTime and the records. Must not block.
    fn find_servers_on_network(
        &self,
        request: &FindServersOnNetworkRequest,
        peer: &ChannelInfo,
    ) -> Result<(DateTime, Vec<ServerOnNetwork>), StatusCode>;

    /// RegisterServer (`configuration`: `None`) and RegisterServer2. Returns one status per
    /// element of `configuration`. Called on the blocking thread pool.
    fn register_server(
        &self,
        server: RegisteredServer,
        configuration: Option<Vec<ExtensionObject>>,
        peer: &ChannelInfo,
    ) -> Result<Vec<StatusCode>, StatusCode>;

    /// `false` (the default): CreateSession is refused with `BadServiceUnsupported`, discovery
    /// servers have no session.
    fn accepts_sessions(&self) -> bool {
        false
    }
}

impl ServerBuilder {
    /// Hands the discovery services over to `service`, and sets the application type to
    /// DiscoveryServer.
    pub fn discovery_service(mut self, service: Arc<dyn DiscoveryService>) -> Self {
        self.config.application_type = ApplicationType::DiscoveryServer;
        self.config.discovery_service = Some(service);
        self
    }

    /// ApplicationType of the application description (default `Server`).
    pub fn application_type(mut self, application_type: ApplicationType) -> Self {
        self.config.application_type = application_type;
        self
    }

    /// Registers the server with a discovery server while it runs (node-opcua
    /// `registerServerMethod: LDS`, `discoveryServerEndpointUrl`): at start, then periodically,
    /// and a last time as offline at shutdown. In the background: an absent or refusing
    /// discovery server never delays or stops the server.
    ///
    /// Needs a PKI folder: the registration goes through a secure channel, and the certificate
    /// of the discovery server must be trusted like the one of a client.
    ///
    /// ```
    /// # use opcua_rs_server::*;
    /// let builder = Server::builder()
    ///     .pki_dir("./pki")
    ///     .register_with(Registration::new("opc.tcp://localhost:4840"));
    /// ```
    pub fn register_with(mut self, registration: Registration) -> Self {
        self.config.registration = Some(registration);
        self
    }
}

impl ServerHandle {
    /// State of the registration with the discovery server, `None` without
    /// [`ServerBuilder::register_with`].
    pub fn registration(&self) -> Option<RegistrationStatus> {
        self.inner.config.registration.as_ref()?;
        Some(self.inner.registration.borrow().clone())
    }

    /// Notified of the changes of [`registration`](Self::registration).
    pub fn watch_registration(&self) -> tokio::sync::watch::Receiver<RegistrationStatus> {
        self.inner.registration.subscribe()
    }
}
