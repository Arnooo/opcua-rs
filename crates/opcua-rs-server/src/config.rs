//! Server configuration (node-opcua `OPCUAServerOptions`) and limits.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use opcua_rs_address_space::IdentityCriteria;
use opcua_rs_crypto::{Certificate, PkiOptions, PrivateKey};
use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy};
use opcua_rs_types::{ApplicationType, DateTime, NodeId};

use crate::auth::{Authenticator, X509Authenticator};
use crate::discovery::DiscoveryService;
use crate::registration::Registration;

/// Build information published in `Server.ServerStatus.BuildInfo`.
#[derive(Debug, Clone)]
pub struct BuildInfo {
    /// ManufacturerName.
    pub manufacturer_name: String,
    /// ProductName.
    pub product_name: String,
    /// SoftwareVersion.
    pub software_version: String,
    /// BuildNumber.
    pub build_number: String,
    /// BuildDate.
    pub build_date: DateTime,
}

impl Default for BuildInfo {
    fn default() -> Self {
        Self {
            manufacturer_name: "opcua-rs".into(),
            product_name: "opcua-rs server".into(),
            software_version: env!("CARGO_PKG_VERSION").into(),
            build_number: "0".into(),
            build_date: DateTime::now(),
        }
    }
}

/// Server-wide and per-request limits.
///
/// Request-level limits answer `BadTooManyOperations`; resource limits answer
/// `BadTooManySessions`, `BadTooManySubscriptions`, `BadTooManyMonitoredItems`,
/// `BadTooManyPublishRequests`, `BadNoContinuationPoints`. The values are published in
/// `Server.ServerCapabilities`.
#[derive(Debug, Clone)]
pub struct ServerLimits {
    /// Concurrent TCP connections (secure channels); extra connections get `ERR BadTooManySessions`.
    pub max_connections: usize,
    /// Concurrent sessions.
    pub max_sessions: usize,
    /// Subscriptions in the whole server.
    pub max_subscriptions: usize,
    /// Subscriptions per session.
    pub max_subscriptions_per_session: usize,
    /// Monitored items in the whole server.
    pub max_monitored_items: usize,
    /// Monitored items per subscription.
    pub max_monitored_items_per_subscription: usize,
    /// Event monitored items per subscription (each one evaluates its filter on every event).
    pub max_event_items_per_subscription: usize,
    /// Operations per Create/Modify/Delete/SetMonitoringMode MonitoredItems call.
    pub max_monitored_items_per_call: usize,
    /// Queued Publish requests per session (the oldest is answered `BadTooManyPublishRequests`).
    pub max_pending_publish_per_session: usize,
    /// Notification messages kept per subscription for Republish.
    pub max_retransmission_queue: usize,
    /// Largest monitored item queue size (revised queue size).
    pub max_queue_size: u32,
    /// Largest number of notifications in one NotificationMessage (also the value used
    /// when the client asks for 0 = unlimited).
    pub max_notifications_per_publish: u32,
    /// Browse continuation points per session.
    pub max_browse_continuation_points: usize,
    /// References returned per node by Browse when the client asks for 0 (= no limit) or more.
    pub max_references_per_node: u32,
    /// Nodes per Read.
    pub max_nodes_per_read: usize,
    /// Nodes per Write.
    pub max_nodes_per_write: usize,
    /// Nodes per Browse / BrowseNext.
    pub max_nodes_per_browse: usize,
    /// Methods per Call.
    pub max_nodes_per_method_call: usize,
    /// Paths per TranslateBrowsePathsToNodeIds.
    pub max_nodes_per_translate_browse_paths: usize,
    /// Nodes per RegisterNodes / UnregisterNodes.
    pub max_nodes_per_register_nodes: usize,
    /// Nodes or references per AddNodes / AddReferences / DeleteNodes / DeleteReferences.
    pub max_nodes_per_node_management: usize,
    /// Memory of the requests being received, decoded and processed by the whole server, all
    /// connections included (bytes; 0 = no limit). When it is exhausted, requests are answered
    /// `BadOutOfMemory` until others complete.
    pub max_total_request_memory: usize,
    /// Largest response (approximate size in memory, bytes; 0 = no limit): beyond, the request is
    /// answered `BadResponseTooLarge`, as with the limit announced by the client. The responses
    /// being built and sent also count in `max_total_request_memory`.
    pub max_response_size: usize,
    /// Memory kept for the sessions between their requests (default 256 MiB, approximate): values
    /// queued in the monitored items, messages kept for Republish, browse continuation points.
    /// When it is exhausted, the queues are shortened as when they are full, large values are
    /// replaced by the status `BadOutOfMemory`, and messages are not kept for Republish.
    pub max_session_memory: usize,
    /// Raw values kept by a monitored item with an `AggregateFilter` for the interval in progress
    /// (default 10 000). Beyond, values are dropped and the result of the interval is uncertain.
    pub max_aggregate_values_per_item: usize,
    /// Memory of the raw values of all the monitored items with an `AggregateFilter` (default
    /// 64 MiB), with the same effect when it is exhausted.
    pub max_aggregate_memory: usize,
    /// Largest request message accepted (bytes, also the transport MaxMessageSize).
    pub max_request_size: u32,
    /// Lower bound of the revised session timeout.
    pub min_session_timeout: Duration,
    /// Upper bound of the revised session timeout (also used when the client asks for 0).
    pub max_session_timeout: Duration,
    /// Fastest publishing interval.
    pub min_publishing_interval: Duration,
    /// Slowest publishing interval.
    pub max_publishing_interval: Duration,
    /// Fastest sampling interval.
    pub min_sampling_interval: Duration,
    /// Slowest sampling interval.
    pub max_sampling_interval: Duration,
    /// Largest keep-alive count.
    pub max_keep_alive_count: u32,
    /// Largest subscription lifetime (lifetime count × publishing interval).
    pub max_subscription_lifetime: Duration,
    /// Requests of one channel processed concurrently (further requests wait).
    pub max_requests_in_flight_per_channel: usize,
    /// Decoded requests queued per channel before the channel stops reading the socket.
    pub max_pending_requests_per_channel: usize,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_connections: 200,
            max_sessions: 100,
            max_subscriptions: 1_000,
            max_subscriptions_per_session: 50,
            max_monitored_items: 100_000,
            max_monitored_items_per_subscription: 10_000,
            max_event_items_per_subscription: 1_000,
            max_monitored_items_per_call: 1_000,
            max_pending_publish_per_session: 20,
            max_retransmission_queue: 100,
            max_queue_size: 1_000,
            max_notifications_per_publish: 10_000,
            max_browse_continuation_points: 10,
            max_references_per_node: 1_000,
            max_nodes_per_read: 10_000,
            max_nodes_per_write: 10_000,
            max_nodes_per_browse: 1_000,
            max_nodes_per_method_call: 1_000,
            max_nodes_per_translate_browse_paths: 1_000,
            max_nodes_per_register_nodes: 1_000,
            max_nodes_per_node_management: 1_000,
            max_total_request_memory: 512 * 1024 * 1024,
            max_response_size: 64 * 1024 * 1024,
            max_session_memory: 256 * 1024 * 1024,
            max_aggregate_values_per_item: 10_000,
            max_aggregate_memory: 64 * 1024 * 1024,
            max_request_size: 16 * 1024 * 1024,
            min_session_timeout: Duration::from_secs(10),
            max_session_timeout: Duration::from_secs(3600),
            min_publishing_interval: Duration::from_millis(50),
            max_publishing_interval: Duration::from_secs(3600),
            min_sampling_interval: Duration::from_millis(50),
            max_sampling_interval: Duration::from_secs(3600),
            max_keep_alive_count: 12_000,
            max_subscription_lifetime: Duration::from_secs(24 * 3600),
            max_requests_in_flight_per_channel: 64,
            max_pending_requests_per_channel: 100,
        }
    }
}

/// Complete server configuration, built with [`ServerBuilder`](crate::ServerBuilder).
#[derive(Clone)]
pub struct ServerConfig {
    /// Application name (ApplicationDescription.ApplicationName, certificate CN).
    pub application_name: String,
    /// Application URI (must match the certificate SAN URI).
    pub application_uri: String,
    /// Product URI.
    pub product_uri: String,
    /// Build information.
    pub build_info: BuildInfo,
    /// `opc.tcp://host:port/path`: the host and port are bound, the path is the resource path.
    pub endpoint_url: String,
    /// Host name advertised in the endpoint URLs (default: the bind host, or the machine
    /// host name when binding `0.0.0.0` / `::`).
    pub advertised_host: Option<String>,
    /// Endpoint matrix (policy, mode).
    pub security: Vec<(SecurityPolicy, MessageSecurityMode)>,
    /// PKI folder (own certificate created on first start, trusted / rejected client certificates).
    pub pki_dir: Option<PathBuf>,
    /// PKI options (`auto_accept_unknown` is for development only).
    pub pki_options: PkiOptions,
    /// Explicit certificate and key (instead of the PKI own certificate).
    pub certificate: Option<(Arc<Certificate>, Arc<PrivateKey>)>,
    /// Own certificates and keys of other key types (ECC P-256 / P-384), used with an explicit
    /// [`certificate`](Self::certificate). With a PKI folder, the certificates of the key types
    /// needed by the endpoints that are not given here are created on first start.
    pub additional_certificates: Vec<(Arc<Certificate>, Arc<PrivateKey>)>,
    /// Extra DNS names for the generated own certificate.
    pub certificate_dns_names: Vec<String>,
    /// Allow anonymous sessions (default `false`).
    pub allow_anonymous: bool,
    /// Accept passwords sent in clear over a channel that is not encrypted (default `false`).
    pub allow_plaintext_password: bool,
    /// User name / password authentication.
    pub authenticator: Option<Arc<dyn Authenticator>>,
    /// X.509 user certificate authentication.
    pub x509_authenticator: Option<Arc<dyn X509Authenticator>>,
    /// Limits.
    pub limits: ServerLimits,
    /// Security token lifetime bounds of the secure channels.
    pub min_token_lifetime: Duration,
    /// See `min_token_lifetime`.
    pub max_token_lifetime: Duration,
    /// Hello + first OpenSecureChannel timeout.
    pub hello_timeout: Duration,
    /// A secure channel without activated session is closed after this delay (default 30 s,
    /// `None` = never): idle channels must not hold the connection slots.
    pub session_bind_timeout: Option<Duration>,
    /// A secure channel on which nothing is received for this long is closed (default `None`;
    /// a silent channel is closed anyway when its security token expires).
    pub channel_idle_timeout: Option<Duration>,
    /// Identities granted a role in addition to the default mapping (anonymous sessions:
    /// `Anonymous`, authenticated ones: `AuthenticatedUser`, administrators: `SecurityAdmin`
    /// and `ConfigureAdmin`). See [`ServerBuilder::role_mapping`](crate::ServerBuilder::role_mapping).
    pub role_mappings: Vec<(NodeId, IdentityCriteria)>,
    /// Bind the RoleSet methods (AddRole, AddIdentity...), callable by SecurityAdmin
    /// (default `false`: the methods answer `BadNotImplemented`).
    pub role_management: bool,
    /// Enforce the RolePermissions and AccessRestrictions of the standard nodeset on
    /// namespace 0 (default `false`).
    pub enforce_standard_role_permissions: bool,
    /// Enable the NodeManagement services (default `false`: `BadServiceUnsupported`). They
    /// need the ConfigureAdmin (or SecurityAdmin) role, or explicit RolePermissions.
    pub node_management: bool,
    /// Initial value of `Server.ServerDiagnostics.EnabledFlag` (default `true`).
    pub diagnostics_enabled: bool,
    /// Create one `SessionDiagnosticsObjectType` object per session, as node-opcua does (default
    /// `false`). The diagnostics arrays give the same data; these objects make a session several
    /// times slower to open and larger in memory.
    pub session_diagnostics_objects: bool,
    /// Let every session read the session and subscription diagnostics of the others, as
    /// node-opcua does (default `false`: ConfigureAdmin and SecurityAdmin only). The
    /// *security* diagnostics are always reserved to SecurityAdmin on an encrypted channel.
    pub public_session_diagnostics: bool,
    /// Time between `ServerState = Shutdown` and closing the channels on shutdown.
    pub shutdown_delay: Duration,
    /// Server locale ids.
    pub locale_ids: Vec<String>,
    /// Raise audit events for sessions, writes and method calls (default `false`).
    pub audit_events: bool,
    /// ApplicationType of the application description (default `Server`).
    pub application_type: ApplicationType,
    /// Answers the discovery services in place of the server (discovery servers).
    pub discovery_service: Option<Arc<dyn DiscoveryService>>,
    /// Registration with a discovery server (default: none).
    pub registration: Option<Registration>,
    /// Push certificate management by the clients (default `None`: not available). See
    /// [`push`](crate::push).
    pub push_certificate_management: Option<crate::push::PushCertificateOptions>,
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("application_name", &self.application_name)
            .field("application_uri", &self.application_uri)
            .field("endpoint_url", &self.endpoint_url)
            .field("security", &self.security)
            .field("pki_dir", &self.pki_dir)
            .field("allow_anonymous", &self.allow_anonymous)
            .field("users", &self.authenticator.is_some())
            .field("x509_users", &self.x509_authenticator.is_some())
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            application_name: "opcua-rs server".into(),
            application_uri: "urn:opcua-rs:server".into(),
            product_uri: "urn:opcua-rs:server".into(),
            build_info: BuildInfo::default(),
            endpoint_url: "opc.tcp://0.0.0.0:4840".into(),
            advertised_host: None,
            security: Vec::new(),
            pki_dir: None,
            pki_options: PkiOptions::default(),
            certificate: None,
            additional_certificates: Vec::new(),
            certificate_dns_names: Vec::new(),
            allow_anonymous: false,
            allow_plaintext_password: false,
            authenticator: None,
            x509_authenticator: None,
            limits: ServerLimits::default(),
            min_token_lifetime: Duration::from_secs(10),
            max_token_lifetime: Duration::from_secs(3600),
            hello_timeout: Duration::from_secs(10),
            session_bind_timeout: Some(opcua_rs_secure_channel::DEFAULT_SESSION_BIND_TIMEOUT),
            channel_idle_timeout: None,
            role_mappings: Vec::new(),
            role_management: false,
            enforce_standard_role_permissions: false,
            node_management: false,
            diagnostics_enabled: true,
            session_diagnostics_objects: false,
            public_session_diagnostics: false,
            shutdown_delay: Duration::ZERO,
            locale_ids: vec!["en".into()],
            audit_events: false,
            application_type: ApplicationType::Server,
            discovery_service: None,
            registration: None,
            push_certificate_management: None,
        }
    }
}
