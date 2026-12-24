//! [`Server`], [`ServerBuilder`] and [`ServerHandle`] (node-opcua `OPCUAServer`).

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use opcua_rs_address_space::{AddressSpace, IdentityCriteria};
use opcua_rs_crypto::{Certificate, CertificateManager, OwnCertificateParams, PkiOptions, PrivateKey};
use opcua_rs_secure_channel::{ChannelInfo, MessageSecurityMode, ResponseSender, SecurityPolicy, accept};
use opcua_rs_types::{
    ApplicationDescription, DecodingOptions, EndpointDescription, LocalizedText, MemoryBudget,
    ModelChangeStructureDataType, NodeId, ServerState, StatusCode,
};
use parking_lot::{Mutex, RwLock};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::Instrument;

use crate::access;
use crate::auth::{Authenticator, LoginThrottle, X509Authenticator};
use crate::config::{BuildInfo, ServerConfig, ServerLimits};
use crate::endpoints;
use crate::error::ServerError;
use crate::identities::OwnIdentities;
use crate::live_security::LiveSecurity;
use crate::metrics::{Metrics, ServerMetrics};
use crate::registration::{self, RegistrationStatus};
use crate::server_object::{self, StatusShared};
use crate::services;
use crate::session::{Session, SessionManager};
use crate::subscription::SubscriptionEnv;
use crate::system_events;

/// Messages kept for the slowest receiver of [`ServerHandle::model_changes`].
const MODEL_CHANGE_QUEUE: usize = 64;

/// Shared server state.
pub(crate) struct ServerInner {
    pub config: ServerConfig,
    pub address_space: Arc<RwLock<AddressSpace>>,
    pub history: Arc<crate::history::HistoryManager>,
    /// The own certificates at startup; those in use are in `live`.
    pub initial_identities: OwnIdentities,
    pub live: RwLock<Arc<LiveSecurity>>,
    pub pki: Option<Arc<CertificateManager>>,
    pub endpoints: RwLock<Vec<EndpointDescription>>,
    pub application: RwLock<ApplicationDescription>,
    pub sessions: SessionManager,
    pub metrics: Arc<Metrics>,
    pub throttle: LoginThrottle,
    /// Concurrent user token decryptions / password verifications (CPU and memory bound).
    pub auth_permits: Semaphore,
    /// Signatures of CreateSession running at once.
    pub sign_permits: Semaphore,
    pub env: Arc<SubscriptionEnv>,
    pub next_subscription_id: AtomicU32,
    pub next_session_id: AtomicU32,
    pub channels: Mutex<HashMap<u32, ResponseSender>>,
    pub shutdown: CancellationToken,
    pub status: Arc<StatusShared>,
    pub decoding: DecodingOptions,
    /// Memory of the requests of every channel (A-02), `None` without limit.
    pub memory: Option<Arc<MemoryBudget>>,
    /// Revision of the role configuration the sessions were evaluated with.
    pub role_revision: AtomicU64,
    /// Changes of the address space made by the NodeManagement services.
    pub model_changes: broadcast::Sender<Arc<Vec<ModelChangeStructureDataType>>>,
    /// State of the registration with a discovery server.
    pub registration: watch::Sender<RegistrationStatus>,
    /// `host:port` part of the advertised URL and the resource path.
    pub advertised_host: String,
    pub resource_path: String,
}

impl std::fmt::Debug for ServerInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerInner")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl ServerInner {
    /// The endpoint matching the security of a channel.
    pub fn endpoint_for(
        &self,
        policy: SecurityPolicy,
        mode: MessageSecurityMode,
    ) -> Option<EndpointDescription> {
        let wire = opcua_rs_secure_channel::security_mode_to_wire(mode);
        self.endpoints
            .read()
            .iter()
            .find(|e| e.security_policy_uri.as_str() == policy.uri() && e.security_mode == wire)
            .cloned()
    }

    pub fn endpoints(&self) -> Vec<EndpointDescription> {
        self.endpoints.read().clone()
    }

    /// Tells a channel whether a session is bound to it, after a session was activated on
    /// it, closed or moved to another channel (A-01). The channel table lock serializes the
    /// updates: the last one always sees the current sessions.
    pub fn update_channel_binding(&self, channel_id: u32) {
        let channels = self.channels.lock();
        if let Some(sender) = channels.get(&channel_id) {
            sender.set_session_bound(self.sessions.is_bound(channel_id));
        }
    }

    /// End of a session already removed from the session table.
    pub async fn session_closed(&self, session: &Session, status: StatusCode) {
        session.continuation_points.lock().clear();
        session.history.clear();
        let (channel_id, scope) = {
            let mut st = session.state.lock();
            st.activated = false;
            st.user_token_key = None;
            (st.channel_id, st.scope.clone())
        };
        scope.end();
        crate::diagnostics::remove_session(self, session);
        self.update_channel_binding(channel_id);
        // last: waits for the client
        session.subscriptions.close(&self.env, status).await;
    }
}

/// Builder of a [`Server`] (node-opcua `new OPCUAServer({ ... })`).
#[derive(Debug, Default)]
pub struct ServerBuilder {
    pub(crate) config: ServerConfig,
}

impl ServerBuilder {
    /// A builder with the default configuration (no endpoint, anonymous refused).
    pub fn new() -> Self {
        Self::default()
    }

    /// From a complete configuration.
    pub fn from_config(config: ServerConfig) -> Self {
        Self { config }
    }

    /// ApplicationName.
    pub fn application_name(mut self, name: impl Into<String>) -> Self {
        self.config.application_name = name.into();
        self
    }

    /// ApplicationUri (also the SAN URI of the generated certificate and namespace 1).
    pub fn application_uri(mut self, uri: impl Into<String>) -> Self {
        self.config.application_uri = uri.into();
        self
    }

    /// ProductUri.
    pub fn product_uri(mut self, uri: impl Into<String>) -> Self {
        self.config.product_uri = uri.into();
        self
    }

    /// BuildInfo (manufacturer, product name, version...).
    pub fn build_info(mut self, info: BuildInfo) -> Self {
        self.config.build_info = info;
        self
    }

    /// `opc.tcp://host:port/path`: the address to bind and the resource path.
    pub fn endpoint_url(mut self, url: impl Into<String>) -> Self {
        self.config.endpoint_url = url.into();
        self
    }

    /// Host name advertised in GetEndpoints (default: the bind host or the machine name).
    pub fn advertised_host(mut self, host: impl Into<String>) -> Self {
        self.config.advertised_host = Some(host.into());
        self
    }

    /// Adds an endpoint (security policy and mode). Repeatable.
    pub fn security(mut self, policy: SecurityPolicy, mode: MessageSecurityMode) -> Self {
        if !self.config.security.contains(&(policy, mode)) {
            self.config.security.push((policy, mode));
        }
        self
    }

    /// PKI folder (node-opcua `serverCertificateManager`). The own certificate is created on
    /// first start.
    pub fn pki_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.config.pki_dir = Some(dir.into());
        self
    }

    /// PKI options (`auto_accept_unknown` only for development).
    pub fn pki_options(mut self, options: PkiOptions) -> Self {
        self.config.pki_options = options;
        self
    }

    /// Uses this certificate and key instead of the PKI own certificate.
    pub fn certificate(mut self, certificate: Certificate, key: PrivateKey) -> Self {
        self.config.certificate = Some((Arc::new(certificate), Arc::new(key)));
        self
    }

    /// Adds an own certificate and key of another key type (ECC P-256 / P-384 for the
    /// `ECC_nistP256` / `ECC_nistP384` endpoints). Not needed with a PKI folder, which creates
    /// them.
    pub fn additional_certificate(mut self, certificate: Certificate, key: PrivateKey) -> Self {
        self.config
            .additional_certificates
            .push((Arc::new(certificate), Arc::new(key)));
        self
    }

    /// Grants `role` to the sessions matching `criteria` (user name, thumbprint of the user
    /// certificate, client application URI...), in addition to the default mapping. Repeatable.
    ///
    /// ```
    /// # use opcua_rs_server::*;
    /// let builder = Server::builder()
    ///     .role_mapping(WellKnownRole::Operator, IdentityCriteria::UserName("joe".into()))
    ///     .role_mapping(WellKnownRole::ConfigureAdmin, IdentityCriteria::UserName("ann".into()));
    /// ```
    pub fn role_mapping(mut self, role: impl Into<NodeId>, criteria: IdentityCriteria) -> Self {
        self.config.role_mappings.push((role.into(), criteria));
        self
    }

    /// Binds the RoleSet methods (AddRole, RemoveRole, AddIdentity...), for SecurityAdmin
    /// (default `false`).
    pub fn role_management(mut self, enable: bool) -> Self {
        self.config.role_management = enable;
        self
    }

    /// Enforces the RolePermissions and AccessRestrictions of the standard nodeset on
    /// namespace 0 (default `false`).
    pub fn enforce_standard_role_permissions(mut self, enforce: bool) -> Self {
        self.config.enforce_standard_role_permissions = enforce;
        self
    }

    /// Enables AddNodes, AddReferences, DeleteNodes and DeleteReferences (default `false`),
    /// for the ConfigureAdmin and SecurityAdmin roles.
    pub fn node_management(mut self, enable: bool) -> Self {
        self.config.node_management = enable;
        self
    }

    /// Diagnostics: initial `EnabledFlag` (default `true`), and whether every session may
    /// read the session and subscription diagnostics (default `false`: administrators only).
    pub fn diagnostics(mut self, enabled: bool, public: bool) -> Self {
        self.config.diagnostics_enabled = enabled;
        self.config.public_session_diagnostics = public;
        self
    }

    /// Creates one diagnostics object per session under `SessionsDiagnosticsSummary`, as
    /// node-opcua does (default `false`). The same data is in the diagnostics arrays; the objects
    /// make each session slower to open and larger in memory.
    pub fn session_diagnostics_objects(mut self, enable: bool) -> Self {
        self.config.session_diagnostics_objects = enable;
        self
    }

    /// Closes the secure channels without activated session after this delay (default 30 s,
    /// `None` = never) and the silent ones after `idle` (default `None`).
    pub fn channel_timeouts(mut self, session_bind: Option<Duration>, idle: Option<Duration>) -> Self {
        self.config.session_bind_timeout = session_bind;
        self.config.channel_idle_timeout = idle;
        self
    }

    /// Extra DNS names for the generated own certificate.
    pub fn certificate_dns_names(mut self, names: Vec<String>) -> Self {
        self.config.certificate_dns_names = names;
        self
    }

    /// Allows anonymous sessions (default `false`).
    pub fn allow_anonymous(mut self, allow: bool) -> Self {
        self.config.allow_anonymous = allow;
        self
    }

    /// Accepts clear-text passwords on channels that are not encrypted (default `false`;
    /// on the None endpoint passwords are normally encrypted with a secure token policy).
    pub fn allow_plaintext_password(mut self, allow: bool) -> Self {
        self.config.allow_plaintext_password = allow;
        self
    }

    /// User name / password authentication ([`UserStore`](crate::UserStore) or a custom
    /// [`Authenticator`]).
    pub fn users(mut self, authenticator: impl Authenticator) -> Self {
        self.config.authenticator = Some(Arc::new(authenticator));
        self
    }

    /// X.509 user authentication ([`X509UserStore`](crate::X509UserStore) or custom).
    pub fn x509_users(mut self, authenticator: impl X509Authenticator) -> Self {
        self.config.x509_authenticator = Some(Arc::new(authenticator));
        self
    }

    /// Limits.
    pub fn limits(mut self, limits: ServerLimits) -> Self {
        self.config.limits = limits;
        self
    }

    /// Delay between `ServerState = Shutdown` and closing the connections.
    pub fn shutdown_delay(mut self, delay: Duration) -> Self {
        self.config.shutdown_delay = delay;
        self
    }

    /// Bounds of the secure channel token lifetime.
    pub fn token_lifetime(mut self, min: Duration, max: Duration) -> Self {
        self.config.min_token_lifetime = min;
        self.config.max_token_lifetime = max;
        self
    }

    /// Raises audit events (AuditCreateSessionEventType, AuditActivateSessionEventType,
    /// AuditSessionEventType, AuditWriteUpdateEventType, AuditUpdateMethodEventType), received by
    /// SecurityAdmin over an encrypted channel only (default `false`).
    pub fn audit_events(mut self, enabled: bool) -> Self {
        self.config.audit_events = enabled;
        self
    }

    /// Lets a client with the SecurityAdmin role, over SignAndEncrypt, manage the trust list and the
    /// certificate of the server (`Server.ServerConfiguration`, OPC 10000-12 §7; default: off).
    /// Needs a PKI folder holding the own certificates. See [`push`](crate::push).
    pub fn push_certificate_management(mut self, options: crate::push::PushCertificateOptions) -> Self {
        self.config.push_certificate_management = Some(options);
        self
    }

    /// Validates the configuration, loads or creates the certificate, builds the standard
    /// address space and installs the Server object.
    pub fn build(self) -> Result<Server, ServerError> {
        Server::new(self.config)
    }
}

fn machine_host_name() -> String {
    for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(s) = std::fs::read_to_string(path) {
            let s = s.trim();
            if !s.is_empty() && s.len() < 256 {
                return s.to_owned();
            }
        }
    }
    std::env::var("COMPUTERNAME")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".into())
}

/// Splits `opc.tcp://host:port/path` into (host, port, path).
fn split_url(url: &str) -> Result<(String, u16, String), ServerError> {
    let address = opcua_rs_transport::parse_endpoint_url(url)
        .map_err(|e| ServerError::Config(format!("invalid endpoint URL {url}: {e}")))?;
    let rest = url.get("opc.tcp://".len()..).unwrap_or("");
    let path = rest.find('/').and_then(|i| rest.get(i..)).unwrap_or("");
    Ok((address.host, address.port, path.to_owned()))
}

/// Parameters of the generated own certificates.
fn certificate_params(config: &ServerConfig, advertised: &str) -> OwnCertificateParams {
    let mut params = OwnCertificateParams::new(&config.application_uri, &config.application_name);
    let mut dns = vec![advertised.to_owned()];
    if advertised != "localhost" {
        dns.push("localhost".into());
    }
    dns.extend(config.certificate_dns_names.iter().cloned());
    let (ips, names): (Vec<String>, Vec<String>) = dns
        .into_iter()
        .partition(|h| h.parse::<std::net::IpAddr>().is_ok());
    params.dns_names = names;
    params.ip_addresses = ips.iter().filter_map(|h| h.parse().ok()).collect();
    if let Ok(ip) = "127.0.0.1".parse() {
        params.ip_addresses.push(ip);
    }
    params
}

/// An OPC UA server, configured and with its address space, not yet listening.
#[derive(Debug)]
pub struct Server {
    inner: Arc<ServerInner>,
    bind: (String, u16),
}

impl Server {
    /// A [`ServerBuilder`].
    pub fn builder() -> ServerBuilder {
        ServerBuilder::new()
    }

    fn new(config: ServerConfig) -> Result<Server, ServerError> {
        if config.security.is_empty() {
            return Err(ServerError::Config(
                "no endpoint: call security(policy, mode)".into(),
            ));
        }
        if config.application_uri.is_empty() {
            return Err(ServerError::Config("application URI is empty".into()));
        }
        for (p, m) in &config.security {
            if p.is_none() != (*m == MessageSecurityMode::None) {
                return Err(ServerError::Config(format!(
                    "invalid endpoint {} / {m:?}",
                    p.name()
                )));
            }
        }
        if let Some(r) = &config.registration {
            r.validate(&config)?;
        }
        let (bind_host, port, path) = split_url(&config.endpoint_url)?;
        let advertised = match &config.advertised_host {
            Some(h) => h.clone(),
            None if bind_host == "0.0.0.0" || bind_host == "::" || bind_host == "[::]" => machine_host_name(),
            None => bind_host.clone(),
        };
        let pki = match &config.pki_dir {
            Some(dir) => Some(Arc::new(CertificateManager::new(
                dir,
                config.pki_options.clone(),
            )?)),
            None => None,
        };
        if pki.is_none() && config.security.iter().any(|(p, _)| !p.is_none()) {
            return Err(ServerError::Config(
                "secure endpoints need a PKI folder (pki_dir) to verify client certificates".into(),
            ));
        }
        let identities =
            OwnIdentities::load(&config, pki.as_deref(), &certificate_params(&config, &advertised))?;
        let metrics = Arc::new(Metrics::new(config.diagnostics_enabled));
        let mut space = AddressSpace::new_standard()?;
        let status = server_object::install(&mut space, &config, &metrics)?;
        let history = Arc::new(crate::history::HistoryManager::default());
        history.publish_capabilities(&mut space);
        let address_space = Arc::new(RwLock::new(space));
        AddressSpace::bind_condition_methods(&address_space)?;
        AddressSpace::bind_alias_methods(&address_space)?;
        let url = format!("opc.tcp://{advertised}:{port}{path}");
        let endpoints = endpoints::endpoint_descriptions(&config, &url, &identities);
        let application = endpoints::application_description(&config, &url);
        let decoding = DecodingOptions {
            max_message_size: usize::try_from(config.limits.max_request_size).unwrap_or(usize::MAX),
            ..Default::default()
        };
        let memory = (config.limits.max_total_request_memory > 0)
            .then(|| MemoryBudget::new(config.limits.max_total_request_memory));
        access::configure(&address_space, &config)?;
        let live = LiveSecurity::new(
            &config,
            identities.clone(),
            pki.as_ref(),
            &decoding,
            memory.as_ref(),
        );
        let env = Arc::new(SubscriptionEnv {
            address_space: address_space.clone(),
            limits: config.limits.clone(),
            metrics: metrics.clone(),
            aggregate_memory: MemoryBudget::new(config.limits.max_aggregate_memory),
            session_memory: MemoryBudget::new(config.limits.max_session_memory),
        });
        let inner = Arc::new(ServerInner {
            address_space,
            history,
            initial_identities: identities,
            live: RwLock::new(Arc::new(live)),
            pki,
            endpoints: RwLock::new(endpoints),
            application: RwLock::new(application),
            sessions: SessionManager::default(),
            metrics,
            throttle: LoginThrottle::default(),
            sign_permits: Semaphore::new(std::thread::available_parallelism().map_or(1, usize::from)),
            auth_permits: Semaphore::new(
                std::thread::available_parallelism()
                    .map_or(2, std::num::NonZeroUsize::get)
                    .clamp(2, 16),
            ),
            env,
            next_subscription_id: AtomicU32::new(1),
            next_session_id: AtomicU32::new(1),
            channels: Mutex::new(HashMap::new()),
            shutdown: CancellationToken::new(),
            status,
            decoding,
            memory,
            role_revision: AtomicU64::new(0),
            model_changes: broadcast::channel(MODEL_CHANGE_QUEUE).0,
            registration: watch::channel(RegistrationStatus::default()).0,
            advertised_host: format!("{advertised}:{port}"),
            resource_path: path,
            config,
        });
        crate::diagnostics::install(&inner)?;
        crate::push::install(&inner)?;
        Ok(Server {
            inner,
            bind: (bind_host, port),
        })
    }

    /// The address space (populate it before or after `start`; keep write sections short).
    pub fn address_space(&self) -> &Arc<RwLock<AddressSpace>> {
        &self.inner.address_space
    }

    /// Historical access (see [`history`](crate::history)).
    pub fn history(&self) -> &Arc<crate::history::HistoryManager> {
        &self.inner.history
    }

    /// The configuration.
    pub fn config(&self) -> &ServerConfig {
        &self.inner.config
    }

    /// The server certificate (when secure endpoints are configured).
    pub fn certificate(&self) -> Option<&Certificate> {
        self.inner.initial_identities.primary().map(|i| &*i.certificate)
    }

    /// The certificate manager (trust / reject client certificates).
    pub fn certificate_manager(&self) -> Option<&Arc<CertificateManager>> {
        self.inner.pki.as_ref()
    }

    /// The endpoints advertised by GetEndpoints.
    pub fn endpoints(&self) -> Vec<EndpointDescription> {
        self.inner.endpoints()
    }

    /// Binds the endpoint address and starts accepting connections.
    pub async fn start(self) -> Result<ServerHandle, ServerError> {
        let (host, port) = &self.bind;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let listener = TcpListener::bind((host, *port)).await?;
        let local_addr = listener.local_addr()?;
        let inner = self.inner;
        if *port == 0 {
            // ephemeral port: advertise the real one
            let host = inner
                .advertised_host
                .rsplit_once(':')
                .map_or("localhost", |(h, _)| h)
                .to_owned();
            let url = format!("opc.tcp://{host}:{}{}", local_addr.port(), inner.resource_path);
            *inner.endpoints.write() =
                endpoints::endpoint_descriptions(&inner.config, &url, &inner.live().identities);
            *inner.application.write() = endpoints::application_description(&inner.config, &url);
        }
        let tracker = TaskTracker::new();
        let acceptor = tokio::spawn(accept_loop(inner.clone(), listener, tracker.clone()));
        let housekeeping = tokio::spawn(housekeeping(inner.clone()));
        tracker.spawn(system_events::alarm_timer(inner.clone()));
        tracker.spawn(registration::run(inner.clone()));
        tracker.spawn(system_events::model_change_events(
            inner.clone(),
            inner.model_changes.subscribe(),
        ));
        tracing::info!(%local_addr, endpoints = inner.config.security.len(), "OPC UA server listening");
        Ok(ServerHandle {
            inner,
            local_addr,
            tasks: Mutex::new(Some((acceptor, housekeeping, tracker))),
        })
    }

    /// Starts the server and runs it until `signal` completes, then shuts it down
    /// (e.g. `server.run_until(tokio::signal::ctrl_c())`).
    pub async fn run_until<F: Future>(self, signal: F) -> Result<(), ServerError> {
        let handle = self.start().await?;
        signal.await;
        handle.shutdown().await;
        Ok(())
    }
}

type Tasks = (JoinHandle<()>, JoinHandle<()>, TaskTracker);

/// A running server.
#[derive(Debug)]
pub struct ServerHandle {
    pub(crate) inner: Arc<ServerInner>,
    local_addr: SocketAddr,
    tasks: Mutex<Option<Tasks>>,
}

impl ServerHandle {
    /// The bound address (useful with port 0).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The address space.
    pub fn address_space(&self) -> &Arc<RwLock<AddressSpace>> {
        &self.inner.address_space
    }

    /// Historical access (see [`history`](crate::history)).
    pub fn history(&self) -> &Arc<crate::history::HistoryManager> {
        &self.inner.history
    }

    /// Advertised endpoints.
    pub fn endpoints(&self) -> Vec<EndpointDescription> {
        self.inner.endpoints()
    }

    /// The URL of the first advertised endpoint.
    pub fn endpoint_url(&self) -> String {
        self.inner
            .endpoints
            .read()
            .first()
            .map(|e| e.endpoint_url.as_str().to_owned())
            .unwrap_or_default()
    }

    /// The certificate manager.
    pub fn certificate_manager(&self) -> Option<&Arc<CertificateManager>> {
        self.inner.pki.as_ref()
    }

    /// Structure changes made by clients through the NodeManagement services, one message per
    /// request that changed something (model change events are generated from them). A slow
    /// receiver loses the oldest messages (`RecvError::Lagged`).
    pub fn model_changes(&self) -> broadcast::Receiver<Arc<Vec<ModelChangeStructureDataType>>> {
        self.inner.model_changes.subscribe()
    }

    /// Memory held by the requests being received and processed, and its limit
    /// ([`ServerLimits::max_total_request_memory`]; `None` = no limit).
    pub fn request_memory(&self) -> Option<(usize, usize)> {
        self.inner.memory.as_ref().map(|m| (m.used(), m.limit()))
    }

    /// Memory kept for the sessions (queued values, messages for Republish, continuation points),
    /// and its limit ([`ServerLimits::max_session_memory`]).
    pub fn session_memory(&self) -> (usize, usize) {
        let m = &self.inner.env.session_memory;
        (m.used(), m.limit())
    }

    /// The server certificate at startup. See [`current_certificate`](Self::current_certificate)
    /// when push certificate management is enabled.
    pub fn certificate(&self) -> Option<&Certificate> {
        self.inner.initial_identities.primary().map(|i| &*i.certificate)
    }

    /// The server certificate in use now: a client may have replaced it
    /// ([`ServerBuilder::push_certificate_management`]).
    pub fn current_certificate(&self) -> Option<Arc<Certificate>> {
        self.inner
            .live()
            .identities
            .primary()
            .map(|i| i.certificate.clone())
    }

    /// Current counters.
    pub fn metrics(&self) -> ServerMetrics {
        self.inner.metrics.snapshot()
    }

    /// Graceful shutdown: `ServerState = Shutdown` (visible to subscribed clients during
    /// `shutdown_delay`), stop accepting, close the sessions (pending Publish requests get
    /// `BadShutdown`), close the channels (`ERR BadShutdown`) and wait for the tasks.
    pub async fn shutdown(&self) {
        let Some((acceptor, housekeeping, tracker)) = self.tasks.lock().take() else {
            return;
        };
        let inner = &self.inner;
        let delay = inner.config.shutdown_delay;
        inner.status.set_state(ServerState::Shutdown);
        inner.status.seconds_till_shutdown.store(
            u32::try_from(delay.as_secs()).unwrap_or(u32::MAX),
            Ordering::Relaxed,
        );
        *inner.status.shutdown_reason.lock() = LocalizedText::new("en", "Server shutdown");
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        inner.shutdown.cancel();
        let _ = acceptor.await;
        housekeeping.abort();
        let sessions = inner.sessions.drain();
        inner
            .metrics
            .sessions
            .fetch_sub(sessions.len(), Ordering::Relaxed);
        let closing = sessions
            .iter()
            .map(|session| inner.session_closed(session, StatusCode::BAD_SHUTDOWN));
        futures::future::join_all(closing).await;
        let channels: Vec<ResponseSender> = inner.channels.lock().drain().map(|(_, s)| s).collect();
        let closing = channels.iter().map(|c| c.close(StatusCode::BAD_SHUTDOWN));
        futures::future::join_all(closing).await;
        let history = inner.history.clone();
        let _ = tokio::task::spawn_blocking(move || history.flush()).await;
        tracker.close();
        if tokio::time::timeout(Duration::from_secs(5), tracker.wait())
            .await
            .is_err()
        {
            tracing::warn!("connection tasks still running after shutdown");
        }
        // created by the requests that were being processed
        for session in inner.sessions.drain() {
            inner.metrics.sessions.fetch_sub(1, Ordering::Relaxed);
            inner.session_closed(&session, StatusCode::BAD_SHUTDOWN).await;
        }
        tracing::info!("OPC UA server stopped");
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        // stop the background tasks if the handle is dropped without shutdown()
        if let Some((acceptor, housekeeping, _)) = self.tasks.lock().take() {
            self.inner.shutdown.cancel();
            acceptor.abort();
            housekeeping.abort();
            for session in self.inner.sessions.drain() {
                self.inner.metrics.sessions.fetch_sub(1, Ordering::Relaxed);
                session.subscriptions.stop_all(&self.inner.env);
            }
        }
    }
}

/// Refused connections told why at the same time: each one keeps its socket until the peer reads.
const MAX_REFUSALS: usize = 32;

async fn accept_loop(inner: Arc<ServerInner>, listener: TcpListener, tracker: TaskTracker) {
    let permits = Arc::new(Semaphore::new(inner.config.limits.max_connections.max(1)));
    let refusals = Arc::new(Semaphore::new(MAX_REFUSALS));
    loop {
        let accepted = tokio::select! {
            _ = inner.shutdown.cancelled() => break,
            r = listener.accept() => r,
        };
        match accepted {
            Ok((stream, remote)) => {
                let _ = stream.set_nodelay(true);
                inner
                    .metrics
                    .cumulated_connections
                    .fetch_add(1, Ordering::Relaxed);
                match permits.clone().try_acquire_owned() {
                    Ok(permit) => {
                        let span = tracing::info_span!("connection", %remote);
                        tracker.spawn(
                            connection(inner.clone(), tracker.clone(), stream, remote, permit)
                                .instrument(span),
                        );
                    }
                    Err(_) => {
                        inner.metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(%remote, "connection refused: too many connections");
                        let Ok(permit) = refusals.clone().try_acquire_owned() else {
                            continue; // closed without explanation
                        };
                        tracker.spawn(async move {
                            let mut stream = stream;
                            opcua_rs_transport::send_error_and_close(
                                &mut stream,
                                StatusCode::BAD_TOO_MANY_SESSIONS,
                                "too many connections",
                            )
                            .await;
                            drop(permit);
                        });
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// A secure channel and its sender.
#[derive(Debug)]
pub(crate) struct Connection {
    pub info: ChannelInfo,
    pub sender: ResponseSender,
    /// The own certificates when the channel was opened.
    pub security: Arc<LiveSecurity>,
}

async fn connection(
    inner: Arc<ServerInner>,
    tracker: TaskTracker,
    stream: TcpStream,
    remote: SocketAddr,
    _permit: OwnedSemaphorePermit,
) {
    let security = inner.live();
    let channel = tokio::select! {
        _ = inner.shutdown.cancelled() => return,
        r = accept(stream, security.channel.clone()) => match r {
            Ok(c) => c,
            Err(e) => {
                inner.metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(%remote, error = %e, "secure channel not established");
                return;
            }
        },
    };
    let info = channel.info().clone();
    let channel_id = info.channel_id;
    let span = tracing::info_span!("channel", id = channel_id, policy = info.policy.name());
    async move {
        tracing::debug!(mode = ?info.mode, "secure channel open");
        let (mut requests, sender) = channel.split();
        inner.channels.lock().insert(channel_id, sender.clone());
        inner.metrics.connections.fetch_add(1, Ordering::Relaxed);
        if !Arc::ptr_eq(&security, &inner.live()) {
            // the certificates or the trust list changed during the handshake
            sender.close(StatusCode::GOOD).await;
        }
        let conn = Arc::new(Connection {
            info,
            sender,
            security,
        });
        let in_flight = Arc::new(Semaphore::new(
            inner.config.limits.max_requests_in_flight_per_channel.max(1),
        ));
        loop {
            let item = tokio::select! {
                _ = inner.shutdown.cancelled() => break,
                item = requests.recv() => item,
            };
            match item {
                None => break,
                Some(Err(e)) => {
                    tracing::debug!(error = %e, "secure channel error");
                    break;
                }
                Some(Ok(request)) => {
                    let permit = tokio::select! {
                        _ = inner.shutdown.cancelled() => break,
                        p = in_flight.clone().acquire_owned() => p,
                    };
                    let Ok(permit) = permit else {
                        break;
                    };
                    let inner = inner.clone();
                    let conn = conn.clone();
                    tracker.spawn(
                        async move {
                            services::handle(inner, conn, request.request_id, request.request).await;
                            // held until the response was handed to the writer (A-02)
                            drop(request.reservation);
                            drop(permit);
                        }
                        .in_current_span(),
                    );
                }
            }
        }
        inner.channels.lock().remove(&channel_id);
        inner.metrics.connections.fetch_sub(1, Ordering::Relaxed);
        tracing::debug!("secure channel closed");
    }
    .instrument(span)
    .await;
}

/// Session timeouts and expired publish requests (every 500 ms).
async fn housekeeping(inner: Arc<ServerInner>) {
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = inner.shutdown.cancelled() => return,
            _ = tick.tick() => {}
        }
        let now = std::time::Instant::now();
        for session in inner.sessions.take_expired(now) {
            tracing::info!(session = %session.session_id, name = %session.name, "session timed out");
            inner.metrics.sessions.fetch_sub(1, Ordering::Relaxed);
            inner.metrics.session_timeouts.fetch_add(1, Ordering::Relaxed);
            inner.metrics.session_aborts.fetch_add(1, Ordering::Relaxed);
            // not here: a client that does not read would delay the other sessions
            let inner = inner.clone();
            tokio::spawn(async move {
                inner
                    .session_closed(&session, StatusCode::BAD_SESSION_CLOSED)
                    .await;
            });
        }
        access::refresh_roles(&inner);
        crate::diagnostics::sync_enabled(&inner);
        let now = tokio::time::Instant::now();
        for session in inner.sessions.all() {
            for p in session.subscriptions.queue.expire(now) {
                tokio::spawn(p.fail(StatusCode::BAD_TIMEOUT));
            }
        }
    }
}
