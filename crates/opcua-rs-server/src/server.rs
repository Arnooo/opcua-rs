//! [`Server`], [`ServerBuilder`] and [`ServerHandle`] (node-opcua `OPCUAServer`).

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use opcua_rs_address_space::AddressSpace;
use opcua_rs_crypto::{Certificate, CertificateManager, OwnCertificateParams, PkiOptions, PrivateKey};
use opcua_rs_secure_channel::{
    ChannelInfo, MessageSecurityMode, ResponseSender, SecurityPolicy, ServerChannelConfig, TransportLimits,
    accept,
};
use opcua_rs_types::{
    ApplicationDescription, DecodingOptions, EndpointDescription, LocalizedText, ServerState, StatusCode,
};
use parking_lot::{Mutex, RwLock};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::Instrument;

use crate::auth::{Authenticator, LoginThrottle, X509Authenticator};
use crate::config::{BuildInfo, ServerConfig, ServerLimits};
use crate::endpoints;
use crate::error::ServerError;
use crate::metrics::{Metrics, ServerMetrics};
use crate::server_object::{self, StatusShared};
use crate::services;
use crate::session::SessionManager;
use crate::subscription::SubscriptionEnv;

/// Shared server state.
pub(crate) struct ServerInner {
    pub config: ServerConfig,
    pub address_space: Arc<RwLock<AddressSpace>>,
    pub certificate: Option<Arc<Certificate>>,
    pub private_key: Option<Arc<PrivateKey>>,
    pub pki: Option<Arc<CertificateManager>>,
    pub endpoints: RwLock<Vec<EndpointDescription>>,
    pub application: RwLock<ApplicationDescription>,
    pub sessions: SessionManager,
    pub metrics: Arc<Metrics>,
    pub throttle: LoginThrottle,
    /// Concurrent user token decryptions / password verifications (CPU and memory bound).
    pub auth_permits: Semaphore,
    pub env: Arc<SubscriptionEnv>,
    pub next_subscription_id: AtomicU32,
    pub next_session_id: AtomicU32,
    pub channels: Mutex<HashMap<u32, ResponseSender>>,
    pub shutdown: CancellationToken,
    pub status: Arc<StatusShared>,
    pub decoding: DecodingOptions,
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
}

/// Builder of a [`Server`] (node-opcua `new OPCUAServer({ ... })`).
#[derive(Debug, Default)]
pub struct ServerBuilder {
    config: ServerConfig,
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
    /// administrators only (default `false`).
    pub fn audit_events(mut self, enabled: bool) -> Self {
        self.config.audit_events = enabled;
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
        let (bind_host, port, path) = split_url(&config.endpoint_url)?;
        let advertised = match &config.advertised_host {
            Some(h) => h.clone(),
            None if bind_host == "0.0.0.0" || bind_host == "::" || bind_host == "[::]" => machine_host_name(),
            None => bind_host.clone(),
        };
        let needs_cert = config.security.iter().any(|(p, _)| !p.is_none());
        let pki = match &config.pki_dir {
            Some(dir) => Some(Arc::new(CertificateManager::new(
                dir,
                config.pki_options.clone(),
            )?)),
            None => None,
        };
        let (certificate, private_key) = match (&config.certificate, &pki) {
            (Some((c, k)), _) => (Some(c.clone()), Some(k.clone())),
            (None, Some(pki)) => {
                let mut params = OwnCertificateParams::new(&config.application_uri, &config.application_name);
                let mut dns = vec![advertised.clone()];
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
                let (c, k) = pki.ensure_own_certificate(&params)?;
                (Some(Arc::new(c)), Some(Arc::new(k)))
            }
            (None, None) => (None, None),
        };
        if needs_cert && (certificate.is_none() || pki.is_none()) {
            return Err(ServerError::Config(
                "secure endpoints need a PKI folder (pki_dir) to verify client certificates".into(),
            ));
        }
        if let (Some(c), Some(k)) = (&certificate, &private_key)
            && !k.matches_certificate(c)
        {
            return Err(ServerError::Config(
                "private key does not match the certificate".into(),
            ));
        }
        let metrics = Arc::new(Metrics::default());
        let mut space = AddressSpace::new_standard()?;
        let status = server_object::install(&mut space, &config, &metrics)?;
        let address_space = Arc::new(RwLock::new(space));
        AddressSpace::bind_condition_methods(&address_space)?;
        let url = format!("opc.tcp://{advertised}:{port}{path}");
        let endpoints = endpoints::endpoint_descriptions(&config, &url, certificate.as_deref());
        let application = endpoints::application_description(&config, &url);
        let decoding = DecodingOptions {
            max_message_size: usize::try_from(config.limits.max_request_size).unwrap_or(usize::MAX),
            ..Default::default()
        };
        let env = Arc::new(SubscriptionEnv {
            address_space: address_space.clone(),
            limits: config.limits.clone(),
            metrics: metrics.clone(),
        });
        let inner = Arc::new(ServerInner {
            address_space,
            certificate,
            private_key,
            pki,
            endpoints: RwLock::new(endpoints),
            application: RwLock::new(application),
            sessions: SessionManager::default(),
            metrics,
            throttle: LoginThrottle::default(),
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
            advertised_host: format!("{advertised}:{port}"),
            resource_path: path,
            config,
        });
        Ok(Server {
            inner,
            bind: (bind_host, port),
        })
    }

    /// The address space (populate it before or after `start`; keep write sections short).
    pub fn address_space(&self) -> &Arc<RwLock<AddressSpace>> {
        &self.inner.address_space
    }

    /// The configuration.
    pub fn config(&self) -> &ServerConfig {
        &self.inner.config
    }

    /// The server certificate (when secure endpoints are configured).
    pub fn certificate(&self) -> Option<&Certificate> {
        self.inner.certificate.as_deref()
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
                endpoints::endpoint_descriptions(&inner.config, &url, inner.certificate.as_deref());
            *inner.application.write() = endpoints::application_description(&inner.config, &url);
        }
        let l = &inner.config.limits;
        let channel_config = Arc::new(ServerChannelConfig {
            limits: TransportLimits {
                max_message_size: l.max_request_size,
                ..TransportLimits::default()
            },
            decoding: inner.decoding.clone(),
            certificate: inner.certificate.clone(),
            private_key: inner.private_key.clone(),
            certificate_manager: inner.pki.clone(),
            allowed: inner.config.security.clone(),
            min_token_lifetime: inner.config.min_token_lifetime,
            max_token_lifetime: inner.config.max_token_lifetime,
            max_pending_requests: l.max_pending_requests_per_channel.max(1),
            hello_timeout: inner.config.hello_timeout,
            // TODO(server): call `ResponseSender::mark_session_bound()` on ActivateSession and
            // enable the A-01 idle-channel timeout (the secure-channel default is 30 s)
            session_bind_timeout: None,
            ..Default::default()
        });
        let tracker = TaskTracker::new();
        let acceptor = tokio::spawn(accept_loop(
            inner.clone(),
            listener,
            channel_config,
            tracker.clone(),
        ));
        let housekeeping = tokio::spawn(housekeeping(inner.clone()));
        tracker.spawn(alarm_timer(inner.clone()));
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
    inner: Arc<ServerInner>,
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

    /// The server certificate.
    pub fn certificate(&self) -> Option<&Certificate> {
        self.inner.certificate.as_deref()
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
        for session in inner.sessions.drain() {
            inner.metrics.sessions.fetch_sub(1, Ordering::Relaxed);
            session
                .subscriptions
                .close(&inner.env, StatusCode::BAD_SHUTDOWN)
                .await;
        }
        let channels: Vec<ResponseSender> = inner.channels.lock().drain().map(|(_, s)| s).collect();
        for c in channels {
            c.close(StatusCode::BAD_SHUTDOWN).await;
        }
        tracker.close();
        if tokio::time::timeout(Duration::from_secs(5), tracker.wait())
            .await
            .is_err()
        {
            tracing::warn!("connection tasks still running after shutdown");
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
        }
    }
}

async fn accept_loop(
    inner: Arc<ServerInner>,
    listener: TcpListener,
    config: Arc<ServerChannelConfig>,
    tracker: TaskTracker,
) {
    let permits = Arc::new(Semaphore::new(inner.config.limits.max_connections.max(1)));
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
                            connection(inner.clone(), stream, remote, config.clone(), permit)
                                .instrument(span),
                        );
                    }
                    Err(_) => {
                        inner.metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(%remote, "connection refused: too many connections");
                        tracker.spawn(async move {
                            let mut stream = stream;
                            opcua_rs_transport::send_error_and_close(
                                &mut stream,
                                StatusCode::BAD_TOO_MANY_SESSIONS,
                                "too many connections",
                            )
                            .await;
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
}

async fn connection(
    inner: Arc<ServerInner>,
    stream: TcpStream,
    remote: SocketAddr,
    config: Arc<ServerChannelConfig>,
    _permit: OwnedSemaphorePermit,
) {
    let channel = tokio::select! {
        _ = inner.shutdown.cancelled() => return,
        r = accept(stream, config) => match r {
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
        let conn = Arc::new(Connection { info, sender });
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
                    let Ok(permit) = in_flight.clone().acquire_owned().await else {
                        break;
                    };
                    let inner = inner.clone();
                    let conn = conn.clone();
                    tokio::spawn(
                        async move {
                            services::handle(inner, conn, request.request_id, request.request).await;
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
/// Shelving timers and sampling of the alarm inputs bound to getters.
async fn alarm_timer(inner: Arc<ServerInner>) {
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = inner.shutdown.cancelled() => return,
            _ = tick.tick() => AddressSpace::poll_alarms(&inner.address_space),
        }
    }
}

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
            session
                .subscriptions
                .close(&inner.env, StatusCode::BAD_SESSION_CLOSED)
                .await;
        }
        let now = tokio::time::Instant::now();
        for session in inner.sessions.all() {
            for p in session.subscriptions.queue.expire(now) {
                p.fail(StatusCode::BAD_TIMEOUT).await;
            }
        }
    }
}
