//! The Local Discovery Server: an `opcua-rs-server` whose discovery services are answered by the
//! [`Registry`].

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use opcua_rs_crypto::CertificateManager;
use opcua_rs_secure_channel::ChannelInfo;
use opcua_rs_server::{
    DiscoveryService, MessageSecurityMode, PkiOptions, SecurityPolicy, Server, ServerBuilder, ServerError,
    ServerHandle, ServerLimits,
};
use opcua_rs_types::{
    ApplicationDescription, DateTime, ExtensionObject, FindServersOnNetworkRequest, FindServersRequest,
    RegisteredServer, ServerOnNetwork, StatusCode,
};
use parking_lot::Mutex;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

#[cfg(feature = "mdns")]
use crate::mdns::{Mdns, MdnsOptions, ServiceAnnouncement};
use crate::network::{NetworkRecords, Origin};
use crate::rate::{RateLimit, RateLimiter};
use crate::registry::{Change, Registry, RegistryLimits};

/// Largest period of the checks of the expired registrations and of the semaphore files.
const MAX_CHECK_PERIOD: Duration = Duration::from_secs(5);
/// ServerUris and LocaleIds of a FindServers examined.
const MAX_FILTER_ITEMS: usize = 1_000;
const MAX_LOCALES: usize = 32;

/// Failure to build or start a discovery server.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DiscoveryError {
    /// Of the underlying server: configuration, certificate, address in use.
    #[error(transparent)]
    Server(#[from] ServerError),
    /// The multicast socket cannot be used.
    #[error("mDNS: {0}")]
    Mdns(std::io::Error),
    /// Invalid option.
    #[error("{0}")]
    Config(String),
}

#[derive(Debug, Clone)]
struct Options {
    limits: RegistryLimits,
    lifetime: Duration,
    queries: RateLimit,
    registrations: RateLimit,
    semaphore_dirs: Vec<PathBuf>,
}

#[derive(Debug)]
struct State {
    registry: Registry,
    network: NetworkRecords,
}

/// Implementation of the discovery services.
#[derive(Debug)]
struct Lds {
    options: Options,
    state: Mutex<State>,
    queries: RateLimiter,
    registrations: RateLimiter,
    #[cfg(feature = "mdns")]
    mdns: std::sync::OnceLock<Mdns>,
}

impl Lds {
    fn new(options: Options) -> Self {
        Self {
            state: Mutex::new(State {
                registry: Registry::new(options.limits.clone(), options.lifetime),
                network: NetworkRecords::new(),
            }),
            queries: RateLimiter::new(options.queries),
            registrations: RateLimiter::new(options.registrations),
            options,
            #[cfg(feature = "mdns")]
            mdns: std::sync::OnceLock::new(),
        }
    }

    fn check_rate(limiter: &RateLimiter, peer: &ChannelInfo) -> Result<(), StatusCode> {
        if limiter.allow(peer.remote_addr.map(|a| a.ip()), Instant::now()) {
            Ok(())
        } else {
            Err(StatusCode::BAD_SERVER_TOO_BUSY)
        }
    }

    /// The file named by a registration, when semaphore files are enabled. The path comes from
    /// the network: only existing files below the configured folders are accepted, and the
    /// answer is the same for every other path.
    fn semaphore(&self, path: &str) -> Result<Option<PathBuf>, StatusCode> {
        if path.is_empty() || self.options.semaphore_dirs.is_empty() {
            return Ok(None);
        }
        let missing = StatusCode::BAD_SEMAPHORE_FILE_MISSING;
        let path = Path::new(path);
        // refused before touching the file system: a name below a configured folder only
        let inside = |dir: &PathBuf| {
            path.strip_prefix(dir).is_ok_and(|rest| {
                rest.components()
                    .all(|c| matches!(c, std::path::Component::Normal(_)))
            })
        };
        if !path.is_absolute() || !self.options.semaphore_dirs.iter().any(inside) {
            return Err(missing);
        }
        let real = path.canonicalize().map_err(|_| missing)?;
        let allowed = self
            .options
            .semaphore_dirs
            .iter()
            .filter_map(|d| d.canonicalize().ok())
            .any(|d| real.starts_with(d));
        if allowed && real.is_file() {
            Ok(Some(real))
        } else {
            Err(missing)
        }
    }

    fn try_register(
        &self,
        server: RegisteredServer,
        configuration: Option<&[ExtensionObject]>,
        peer: &ChannelInfo,
    ) -> Result<Vec<StatusCode>, StatusCode> {
        // Part 4 §5.5.5: the caller must be authenticated by the secure channel...
        let certificate = match &peer.remote_certificate {
            Some(c) if peer.mode != MessageSecurityMode::None => c,
            _ => return Err(StatusCode::BAD_SECURITY_MODE_INSUFFICIENT),
        };
        // ... and can only speak for itself
        let uri = server.server_uri.as_str().to_owned();
        if uri.is_empty() || certificate.application_uri() != Some(uri.as_str()) {
            return Err(StatusCode::BAD_SERVER_URI_INVALID);
        }
        let semaphore = if server.is_online {
            self.semaphore(server.semaphore_file_path.as_str())?
        } else {
            None
        };
        let mut state = self.state.lock();
        let (results, change) = state
            .registry
            .register(server, configuration, semaphore, Instant::now())?;
        match change {
            Change::Added => tracing::info!(server = ?uri, "server registered"),
            Change::Renewed => tracing::debug!(server = ?uri, "registration renewed"),
            Change::Removed => tracing::info!(server = ?uri, "server unregistered"),
            Change::Nothing => {}
        }
        self.publish(&mut state, &uri);
        Ok(results)
    }

    /// Updates what the network sees of a server after a change of its registration.
    fn publish(&self, state: &mut State, uri: &str) {
        let servers = state.registry.network_servers(uri);
        #[cfg(feature = "mdns")]
        if let Some(mdns) = self.mdns.get() {
            mdns.set(
                uri,
                servers
                    .iter()
                    .filter_map(ServiceAnnouncement::from_server)
                    .collect(),
            );
        }
        state.network.set(Origin::Registration(uri.to_owned()), servers);
    }

    /// Removes the servers that did not renew their registration or whose semaphore file is
    /// gone. Blocking (file system).
    fn expire(&self) {
        let semaphores = {
            let mut state = self.state.lock();
            for uri in state.registry.expire(Instant::now()) {
                tracing::info!(server = ?uri, "registration expired");
                self.publish(&mut state, &uri);
            }
            state.registry.semaphores()
        };
        for (uri, path) in semaphores {
            if !path.is_file() {
                let mut state = self.state.lock();
                if state.registry.remove_semaphore(&uri, &path) {
                    tracing::info!(server = ?uri, "semaphore file removed: server unregistered");
                    self.publish(&mut state, &uri);
                }
            }
        }
    }

    #[cfg(feature = "mdns")]
    fn update_multicast(&self) {
        let Some(mdns) = self.mdns.get() else { return };
        let found = mdns.servers();
        let mut state = self.state.lock();
        for o in state.network.multicast_origins() {
            if !matches!(&o, Origin::Multicast(n) if found.iter().any(|f| f.key == *n)) {
                state.network.remove(&o);
            }
        }
        for f in found {
            state.network.set(Origin::Multicast(f.key), vec![f.server]);
        }
    }
}

impl DiscoveryService for Lds {
    fn find_servers(
        &self,
        own: ApplicationDescription,
        request: &FindServersRequest,
        peer: &ChannelInfo,
    ) -> Result<Vec<ApplicationDescription>, StatusCode> {
        Self::check_rate(&self.queries, peer)?;
        let uris = request.server_uris.as_deref().unwrap_or_default();
        let locales = request.locale_ids.as_deref().unwrap_or_default();
        if uris.len() > MAX_FILTER_ITEMS || locales.len() > MAX_LOCALES {
            return Err(StatusCode::BAD_TOO_MANY_OPERATIONS);
        }
        Ok(self.state.lock().registry.find(own, uris, locales))
    }

    fn find_servers_on_network(
        &self,
        request: &FindServersOnNetworkRequest,
        peer: &ChannelInfo,
    ) -> Result<(DateTime, Vec<ServerOnNetwork>), StatusCode> {
        Self::check_rate(&self.queries, peer)?;
        if request.server_capability_filter.as_ref().map_or(0, Vec::len) > MAX_LOCALES {
            return Err(StatusCode::BAD_TOO_MANY_OPERATIONS);
        }
        let max = self.options.limits.max_records_returned;
        Ok(self.state.lock().network.find(request, max))
    }

    fn register_server(
        &self,
        server: RegisteredServer,
        configuration: Option<Vec<ExtensionObject>>,
        peer: &ChannelInfo,
    ) -> Result<Vec<StatusCode>, StatusCode> {
        Self::check_rate(&self.registrations, peer)?;
        let uri: String = server.server_uri.as_str().chars().take(256).collect();
        self.try_register(server, configuration.as_deref(), peer)
            .inspect_err(|status| {
                // Part 4 §5.5.5: failed registrations are audited
                tracing::warn!(
                    server = ?uri,
                    remote = ?peer.remote_addr,
                    certificate = peer.remote_certificate.as_ref().map(|c| c.thumbprint_hex()),
                    %status,
                    "registration refused"
                );
            })
    }
}

pub(crate) fn machine_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.len() < 256)
        .unwrap_or_else(|| "localhost".into())
}

/// Builder of a [`DiscoveryServer`].
#[derive(Debug)]
pub struct DiscoveryServerBuilder {
    server: ServerBuilder,
    security: Option<Vec<(SecurityPolicy, MessageSecurityMode)>>,
    options: Options,
    #[cfg(feature = "mdns")]
    mdns: Option<MdnsOptions>,
}

impl Default for DiscoveryServerBuilder {
    fn default() -> Self {
        let uri = format!("urn:{}:opcua-rs-lds", machine_name());
        Self {
            server: Server::builder()
                .application_name("opcua-rs Local Discovery Server")
                .application_uri(uri)
                .product_uri("urn:opcua-rs:lds")
                .endpoint_url("opc.tcp://localhost:4840/UADiscovery")
                // the requests of a discovery server are small
                .limits(ServerLimits {
                    max_request_size: 256 * 1024,
                    max_total_request_memory: 32 * 1024 * 1024,
                    max_requests_in_flight_per_channel: 4,
                    max_pending_requests_per_channel: 4,
                    ..ServerLimits::default()
                }),
            security: None,
            options: Options {
                limits: RegistryLimits::default(),
                lifetime: Duration::from_secs(600),
                queries: RateLimit {
                    burst: 200,
                    per_second: 20.0,
                },
                registrations: RateLimit {
                    burst: 100,
                    per_second: 5.0,
                },
                semaphore_dirs: Vec::new(),
            },
            #[cfg(feature = "mdns")]
            mdns: None,
        }
    }
}

impl DiscoveryServerBuilder {
    /// ApplicationUri, also in the generated certificate (default
    /// `urn:<machine>:opcua-rs-lds`).
    pub fn application_uri(self, uri: impl Into<String>) -> Self {
        self.configure_server(|s| s.application_uri(uri))
    }

    /// Address to listen on (default `opc.tcp://localhost:4840/UADiscovery`, reachable from this
    /// machine only).
    pub fn endpoint_url(self, url: impl Into<String>) -> Self {
        self.configure_server(|s| s.endpoint_url(url))
    }

    /// Host name in the advertised URLs.
    pub fn advertised_host(self, host: impl Into<String>) -> Self {
        self.configure_server(|s| s.advertised_host(host))
    }

    /// PKI folder. Servers can register once their certificate is in `trusted/certs`; the
    /// changes of the trust list are noticed within 5 seconds.
    pub fn pki_dir(self, dir: impl Into<PathBuf>) -> Self {
        self.configure_server(|s| s.pki_dir(dir))
    }

    /// PKI options. With `auto_accept_unknown` any application can register: development only.
    pub fn pki_options(self, options: PkiOptions) -> Self {
        self.configure_server(|s| s.pki_options(options))
    }

    /// Replaces the default endpoints (None for the queries; Basic256Sha256 Sign and
    /// SignAndEncrypt, Aes128_Sha256_RsaOaep and Aes256_Sha256_RsaPss SignAndEncrypt for the
    /// registrations). Repeatable.
    pub fn security(mut self, policy: SecurityPolicy, mode: MessageSecurityMode) -> Self {
        self.security.get_or_insert_default().push((policy, mode));
        self
    }

    /// Any other option of the underlying server (certificates, limits, build info...).
    pub fn configure_server(mut self, f: impl FnOnce(ServerBuilder) -> ServerBuilder) -> Self {
        self.server = f(self.server);
        self
    }

    /// Time after which a registration that is not renewed is forgotten (default 10 min, the
    /// longest interval Part 4 allows between two registrations).
    pub fn registration_lifetime(mut self, lifetime: Duration) -> Self {
        self.options.lifetime = lifetime;
        self
    }

    /// Bounds of the registrations.
    pub fn registry_limits(mut self, limits: RegistryLimits) -> Self {
        self.options.limits = limits;
        self
    }

    /// Requests accepted from one address (an IPv6 /64 counts as one): `queries` for FindServers
    /// and FindServersOnNetwork (default 200 then 20/s), `registrations` (default 100 then
    /// 5/s). Beyond, `BadServerTooBusy`.
    pub fn rate_limits(mut self, queries: RateLimit, registrations: RateLimit) -> Self {
        self.options.queries = queries;
        self.options.registrations = registrations;
        self
    }

    /// Accepts the semaphore files located below `dir` (repeatable; default none). A server
    /// registered with one stays registered as long as the file exists, without renewal.
    ///
    /// Without any folder the SemaphoreFilePath of the registrations is ignored, and they
    /// expire like the others. The path is chosen by the registering server: it is never
    /// looked up outside of the given folders.
    pub fn semaphore_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.options.semaphore_dirs.push(dir.into());
        self
    }

    /// Announces this discovery server and the registered servers with mDNS on a network
    /// interface, and adds the servers found there to FindServersOnNetwork (LDS-ME). Off by
    /// default.
    #[cfg(feature = "mdns")]
    pub fn mdns(mut self, options: MdnsOptions) -> Self {
        self.mdns = Some(options);
        self
    }

    /// Creates the discovery server (and its certificate at the first start).
    pub fn build(self) -> Result<DiscoveryServer, DiscoveryError> {
        let config = |m: &str| Err(DiscoveryError::Config(m.into()));
        if self.options.lifetime.is_zero() {
            return config("the registration lifetime cannot be zero");
        }
        if self.options.semaphore_dirs.iter().any(|d| !d.is_absolute()) {
            return config("the semaphore folders must be absolute paths");
        }
        use MessageSecurityMode as M;
        use SecurityPolicy as P;
        let security = self.security.unwrap_or_else(|| {
            vec![
                (P::None, M::None),
                (P::Basic256Sha256, M::SignAndEncrypt),
                (P::Basic256Sha256, M::Sign),
                (P::Aes128Sha256RsaOaep, M::SignAndEncrypt),
                (P::Aes256Sha256RsaPss, M::SignAndEncrypt),
            ]
        });
        let lds = Arc::new(Lds::new(self.options));
        let mut server = self.server.discovery_service(lds.clone());
        for (policy, mode) in security {
            server = server.security(policy, mode);
        }
        Ok(DiscoveryServer {
            server: server.build()?,
            lds,
            #[cfg(feature = "mdns")]
            mdns: self.mdns,
        })
    }
}

/// A Local Discovery Server (node-opcua `OPCUADiscoveryServer`), not yet listening.
#[derive(Debug)]
pub struct DiscoveryServer {
    server: Server,
    lds: Arc<Lds>,
    #[cfg(feature = "mdns")]
    mdns: Option<MdnsOptions>,
}

impl DiscoveryServer {
    /// A [`DiscoveryServerBuilder`].
    pub fn builder() -> DiscoveryServerBuilder {
        DiscoveryServerBuilder::default()
    }

    /// The underlying server.
    pub fn server(&self) -> &Server {
        &self.server
    }

    /// Listens, and starts the multicast discovery when it was asked for.
    pub async fn start(self) -> Result<DiscoveryServerHandle, DiscoveryError> {
        let stop = CancellationToken::new();
        // before listening: the changes made from now on are seen
        let trust = self.server.certificate_manager().cloned().map(TrustWatch::new);
        let server = self.server.start().await?;
        #[allow(unused_mut)]
        let mut tasks = vec![tokio::spawn(checks(self.lds.clone(), trust, stop.clone()))];
        #[cfg(feature = "mdns")]
        if let Some(options) = self.mdns {
            let mdns = match Mdns::start(options) {
                Ok(m) => m,
                Err(e) => {
                    stop.cancel();
                    server.shutdown().await;
                    return Err(DiscoveryError::Mdns(e));
                }
            };
            let url = server.endpoint_url();
            let own = ServiceAnnouncement::new(&machine_name(), &url, ["LDS"]);
            mdns.set("", own.into_iter().collect());
            let mut changes = mdns.changes();
            // the only value ever set
            let _ = self.lds.mdns.set(mdns);
            let (lds, stop) = (self.lds.clone(), stop.clone());
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.cancelled() => return,
                        r = changes.changed() => if r.is_err() { return },
                    }
                    lds.update_multicast();
                }
            }));
        }
        Ok(DiscoveryServerHandle {
            server,
            lds: self.lds,
            stop,
            tasks: Mutex::new(tasks),
        })
    }
}

/// Loads the trust list again when an administrator adds or removes certificates.
#[derive(Debug)]
struct TrustWatch {
    pki: Arc<CertificateManager>,
    seen: Vec<Option<SystemTime>>,
    /// Loaded once more at the next check: a file may still be being copied.
    again: bool,
}

impl TrustWatch {
    fn new(pki: Arc<CertificateManager>) -> Self {
        let mut w = Self {
            pki,
            seen: Vec::new(),
            again: false,
        };
        w.seen = w.times();
        w
    }

    fn times(&self) -> Vec<Option<SystemTime>> {
        ["trusted/certs", "trusted/crl", "issuers/certs", "issuers/crl"]
            .iter()
            .map(|d| std::fs::metadata(self.pki.root().join(d)).ok()?.modified().ok())
            .collect()
    }

    fn check(&mut self) {
        let times = self.times();
        let changed = times != self.seen;
        if changed || self.again {
            self.seen = times;
            self.again = changed;
            if let Err(error) = self.pki.reload() {
                tracing::warn!(%error, "trust list not loaded");
            }
        }
    }
}

/// Expiry of the registrations, changes of the trust list.
async fn checks(lds: Arc<Lds>, mut trust: Option<TrustWatch>, stop: CancellationToken) {
    let period = (lds.options.lifetime / 4).clamp(Duration::from_millis(50), MAX_CHECK_PERIOD);
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tick.tick() => {}
        }
        let (lds, mut watch) = (lds.clone(), trust.take());
        let done = tokio::task::spawn_blocking(move || {
            lds.expire();
            if let Some(w) = &mut watch {
                w.check();
            }
            watch
        });
        trust = done.await.unwrap_or_default();
    }
}

/// A running discovery server.
#[derive(Debug)]
pub struct DiscoveryServerHandle {
    server: ServerHandle,
    lds: Arc<Lds>,
    stop: CancellationToken,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl DiscoveryServerHandle {
    /// The underlying server: address, endpoints, certificate manager, metrics.
    pub fn server(&self) -> &ServerHandle {
        &self.server
    }

    /// The advertised URL.
    pub fn endpoint_url(&self) -> String {
        self.server.endpoint_url()
    }

    /// The registered servers (node-opcua `discoveryServer.registeredServers`).
    pub fn registered_servers(&self) -> Vec<RegisteredServer> {
        self.lds.state.lock().registry.servers()
    }

    /// Number of registered servers.
    pub fn registered_server_count(&self) -> usize {
        self.lds.state.lock().registry.len()
    }

    /// Stops listening, withdraws the mDNS announcements and waits for the tasks.
    pub async fn shutdown(&self) {
        self.stop.cancel();
        #[cfg(feature = "mdns")]
        if let Some(mdns) = self.lds.mdns.get() {
            mdns.shutdown().await;
        }
        self.server.shutdown().await;
        let tasks = std::mem::take(&mut *self.tasks.lock());
        for t in tasks {
            let _ = t.await;
        }
    }
}

impl Drop for DiscoveryServerHandle {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}
