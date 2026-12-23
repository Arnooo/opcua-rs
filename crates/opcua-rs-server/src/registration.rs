//! Registration of the server with a discovery server (node-opcua `RegisterServerManager`):
//! RegisterServer2, or RegisterServer when the discovery server does not know it, over a
//! secure channel.

use std::sync::Arc;
use std::time::Duration;

use opcua_rs_crypto::{CertificateUsage, VerifyContext, random_bytes};
use opcua_rs_secure_channel::{
    ChannelError, ChannelSecurity, ClientChannel, ClientChannelConfig, MessageSecurityMode, SecurityPolicy,
    security_mode_from_wire,
};
use opcua_rs_transport::{TransportLimits, parse_endpoint_url};
use opcua_rs_types::{
    DecodingOptions, ExtensionObject, GetEndpointsRequest, LocalizedText, MdnsDiscoveryConfiguration, NodeId,
    RegisterServer2Request, RegisterServerRequest, RegisteredServer, RequestHeader, ServiceRequest,
    ServiceResponse, StatusCode, UaString,
};

use crate::config::ServerConfig;
use crate::endpoints::{TRANSPORT_PROFILE_URI, security_level};
use crate::error::ServerError;
use crate::server::ServerInner;

/// Part 4 §5.5.5: servers register at least every 10 minutes.
const MAX_INTERVAL: Duration = Duration::from_secs(600);
/// Endpoints of a discovery server examined.
const MAX_ENDPOINTS: usize = 64;
/// Time given to the last registration, as offline, at shutdown.
const OFFLINE_TIMEOUT: Duration = Duration::from_secs(3);
/// Largest answer accepted from a discovery server.
const MAX_RESPONSE: u32 = 1024 * 1024;

/// How the server registers with a discovery server, see
/// [`ServerBuilder::register_with`](crate::ServerBuilder::register_with).
#[derive(Debug, Clone, PartialEq)]
pub struct Registration {
    /// URL of the discovery server, `opc.tcp://localhost:4840`.
    pub discovery_url: String,
    /// Time between two registrations (default 8 min, at most 10 min).
    pub interval: Duration,
    /// Delay after a first failure (default 1 s), doubled at each one up to `interval`.
    pub retry_delay: Duration,
    /// Timeout of the connection and of each request (default 10 s).
    pub timeout: Duration,
    /// Capability identifiers of the server, OPC 10000-12 Annex D (default `DA`).
    pub capabilities: Vec<String>,
    /// Name announced by the discovery server with mDNS (default: the application name). At
    /// most 63 bytes.
    pub mdns_server_name: Option<String>,
    /// DiscoveryUrls to register (default: the advertised URL of the server).
    pub discovery_urls: Vec<String>,
    /// File whose removal tells the discovery server that the server is gone.
    pub semaphore_file: Option<String>,
    /// Check that the certificate of the discovery server is for the host of `discovery_url`
    /// (default `true`).
    pub verify_host_name: bool,
}

impl Registration {
    /// With the default options.
    pub fn new(discovery_url: impl Into<String>) -> Self {
        Self {
            discovery_url: discovery_url.into(),
            interval: Duration::from_secs(480),
            retry_delay: Duration::from_secs(1),
            timeout: Duration::from_secs(10),
            capabilities: vec!["DA".into()],
            mdns_server_name: None,
            discovery_urls: Vec::new(),
            semaphore_file: None,
            verify_host_name: true,
        }
    }

    /// Time between two registrations.
    pub fn interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    /// Capability identifiers (`DA`, `HD`, `AC`, `HE`...).
    pub fn capabilities<S: Into<String>>(mut self, capabilities: impl IntoIterator<Item = S>) -> Self {
        self.capabilities = capabilities.into_iter().map(Into::into).collect();
        self
    }

    pub(crate) fn validate(&self, config: &ServerConfig) -> Result<(), ServerError> {
        let invalid = |m: &str| Err(ServerError::Config(format!("registration: {m}")));
        if parse_endpoint_url(&self.discovery_url).is_err() {
            return invalid("invalid discovery URL");
        }
        if config.pki_dir.is_none() {
            return invalid("a PKI folder (pki_dir) is needed to verify the discovery server");
        }
        if self.interval.is_zero() || self.retry_delay.is_zero() || self.timeout.is_zero() {
            return invalid("the interval, the retry delay and the timeout cannot be zero");
        }
        if self.mdns_server_name.as_ref().is_some_and(|n| n.len() > 63) {
            return invalid("the mDNS name is longer than 63 bytes");
        }
        Ok(())
    }

    fn interval_used(&self) -> Duration {
        self.interval.min(MAX_INTERVAL)
    }
}

/// State of the registration with the discovery server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistrationStatus {
    /// Not registered yet.
    #[default]
    Pending,
    /// Registered; the number of successful registrations is given.
    Registered(u64),
    /// The last attempt failed; the next one follows.
    Failed {
        /// Why.
        status: StatusCode,
        /// Successive failures.
        attempts: u32,
    },
    /// Unregistered, at shutdown.
    Unregistered,
}

fn failure(code: StatusCode, reason: &str) -> ChannelError {
    ChannelError::status(code, reason)
}

/// The strongest endpoint for which the server has a certificate.
type Selected = (SecurityPolicy, MessageSecurityMode, Vec<u8>);

struct Registrar<'a> {
    inner: &'a ServerInner,
    options: &'a Registration,
}

impl Registrar<'_> {
    fn channel_config(&self, security: ChannelSecurity) -> ClientChannelConfig {
        let mut c = ClientChannelConfig::new(&self.options.discovery_url, security);
        c.connect_timeout = self.options.timeout;
        c.request_timeout = self.options.timeout;
        c.verify_server_host_name = self.options.verify_host_name;
        c.limits = TransportLimits {
            max_message_size: MAX_RESPONSE,
            ..TransportLimits::default()
        };
        c.decoding = DecodingOptions {
            max_message_size: usize::try_from(MAX_RESPONSE).unwrap_or(usize::MAX),
            ..DecodingOptions::default()
        };
        c
    }

    fn header(&self) -> RequestHeader {
        let hint = u32::try_from(self.options.timeout.as_millis()).unwrap_or(u32::MAX);
        RequestHeader::new(NodeId::NULL, 1, hint)
    }

    async fn select_endpoint(&self) -> Result<Selected, ChannelError> {
        let channel = ClientChannel::connect(self.channel_config(ChannelSecurity::none())).await?;
        let request = GetEndpointsRequest {
            request_header: self.header(),
            endpoint_url: self.options.discovery_url.as_str().into(),
            ..Default::default()
        };
        let response = channel.send_checked(request.into()).await;
        channel.close().await;
        let ServiceResponse::GetEndpoints(r) = response? else {
            return Err(failure(StatusCode::BAD_UNKNOWN_RESPONSE, "GetEndpoints"));
        };
        let live = self.inner.live();
        r.endpoints
            .unwrap_or_default()
            .into_iter()
            .take(MAX_ENDPOINTS)
            .filter(|e| {
                let profile = e.transport_profile_uri.as_str();
                profile.is_empty() || profile == TRANSPORT_PROFILE_URI
            })
            .filter_map(|e| {
                let policy = SecurityPolicy::from_uri(e.security_policy_uri.as_str())?;
                let mode = security_mode_from_wire(e.security_mode)?;
                live.identities.for_policy(policy)?;
                (mode != MessageSecurityMode::None).then(|| {
                    let certificate = e.server_certificate.as_bytes().to_vec();
                    (security_level(policy, mode), (policy, mode, certificate))
                })
            })
            .max_by_key(|(level, _)| *level)
            .map(|(_, selected)| selected)
            .ok_or_else(|| {
                failure(
                    StatusCode::BAD_SECURITY_POLICY_REJECTED,
                    "the discovery server has no secure endpoint usable with the certificates of the server",
                )
            })
    }

    async fn connect(&self) -> Result<ClientChannel, ChannelError> {
        let (policy, mode, certificate) = self.select_endpoint().await?;
        // the certificate in use now: push management may have replaced the one of the start
        let live = self.inner.live();
        let own = live
            .identities
            .for_policy(policy)
            .ok_or_else(|| failure(StatusCode::BAD_CERTIFICATE_INVALID, "no certificate"))?;
        let pki = self
            .inner
            .pki
            .as_ref()
            .ok_or_else(|| failure(StatusCode::BAD_CONFIGURATION_ERROR, "no PKI"))?;
        let invalid = |_| failure(StatusCode::BAD_CERTIFICATE_INVALID, "certificate");
        let peer = opcua_rs_crypto::Certificate::chain_from_der(&certificate)
            .map_err(invalid)?
            .into_iter()
            .next()
            .ok_or_else(|| failure(StatusCode::BAD_CERTIFICATE_INVALID, "no certificate"))?;
        // here rather than in the channel only: an untrusted certificate is copied to `rejected`,
        // which writes to the disk
        let context = VerifyContext {
            security_policy: Some(policy),
            host_name: match self.options.verify_host_name {
                true => Some(parse_endpoint_url(&self.options.discovery_url)?.host),
                false => None,
            },
            usage: Some(CertificateUsage::Server),
            ..Default::default()
        };
        let (pki, checked) = (pki.clone(), peer.clone());
        tokio::task::spawn_blocking(move || {
            // an administrator may have trusted it since the last attempt
            if !pki.is_trusted(&checked) {
                pki.reload()?;
            }
            pki.verify(&checked, &context)
        })
        .await
        .map_err(|_| failure(StatusCode::BAD_INTERNAL_ERROR, "certificate verification"))??;
        let mut config = self.channel_config(ChannelSecurity::new(
            policy,
            mode,
            own.certificate.clone(),
            own.key.clone(),
        ));
        // verified above and pinned by the channel
        config.server_certificate = Some(peer);
        ClientChannel::connect(config).await
    }

    fn server(&self, online: bool) -> RegisteredServer {
        let app = self.inner.application.read().clone();
        let own_urls = || app.discovery_urls.clone().unwrap_or_default();
        let urls: Vec<UaString> = if self.options.discovery_urls.is_empty() {
            own_urls()
        } else {
            self.options
                .discovery_urls
                .iter()
                .map(|u| u.as_str().into())
                .collect()
        };
        RegisteredServer {
            server_uri: app.application_uri,
            product_uri: app.product_uri,
            server_names: Some(vec![app.application_name]),
            server_type: app.application_type,
            gateway_server_uri: app.gateway_server_uri,
            discovery_urls: Some(urls),
            semaphore_file_path: self
                .options
                .semaphore_file
                .as_deref()
                .map_or_else(UaString::null, UaString::from),
            is_online: online,
        }
    }

    fn mdns_name(&self, names: Option<&[LocalizedText]>) -> String {
        let mut name = self.options.mdns_server_name.clone().unwrap_or_else(|| {
            names
                .and_then(<[_]>::first)
                .map_or_else(String::new, |n| n.text.as_str().to_owned())
        });
        while name.len() > 63 {
            name.pop();
        }
        name
    }

    /// RegisterServer2, then RegisterServer when the discovery server does not implement it.
    async fn register(&self, online: bool) -> Result<(), ChannelError> {
        let channel = self.connect().await?;
        let result = self.send(&channel, online).await;
        channel.close().await;
        result
    }

    async fn send(&self, channel: &ClientChannel, online: bool) -> Result<(), ChannelError> {
        let server = self.server(online);
        let configuration = MdnsDiscoveryConfiguration {
            mdns_server_name: self.mdns_name(server.server_names.as_deref()).as_str().into(),
            server_capabilities: Some(
                self.options
                    .capabilities
                    .iter()
                    .map(|c| c.as_str().into())
                    .collect(),
            ),
        };
        let request: ServiceRequest = RegisterServer2Request {
            request_header: self.header(),
            server: server.clone(),
            discovery_configuration: Some(vec![ExtensionObject::from_value(configuration)]),
        }
        .into();
        match channel.send_checked(request).await {
            Ok(ServiceResponse::RegisterServer2(r)) => {
                // the server is registered even when its mDNS announcement is refused
                for status in r.configuration_results.iter().flatten().filter(|s| s.is_bad()) {
                    tracing::debug!(%status, "mDNS configuration refused by the discovery server");
                }
                Ok(())
            }
            Ok(_) => Err(failure(StatusCode::BAD_UNKNOWN_RESPONSE, "RegisterServer2")),
            // definitive answers: the caller is refused, whatever the service
            Err(e) if !unsupported(e.status_code()) || !channel.is_connected() => Err(e),
            Err(_) => {
                let request = RegisterServerRequest {
                    request_header: self.header(),
                    server,
                };
                match channel.send_checked(request.into()).await? {
                    ServiceResponse::RegisterServer(_) => Ok(()),
                    _ => Err(failure(StatusCode::BAD_UNKNOWN_RESPONSE, "RegisterServer")),
                }
            }
        }
    }
}

/// Answers of discovery servers without RegisterServer2.
fn unsupported(status: StatusCode) -> bool {
    [
        StatusCode::BAD_SERVICE_UNSUPPORTED,
        StatusCode::BAD_NOT_IMPLEMENTED,
        StatusCode::BAD_NOT_SUPPORTED,
        StatusCode::BAD_REQUEST_TYPE_INVALID,
    ]
    .contains(&status.code())
}

/// `delay` ± 20 %: servers started together do not register together.
fn jitter(delay: Duration) -> Duration {
    let r = random_bytes(1).first().copied().unwrap_or(128);
    delay.mul_f64(0.8 + 0.4 * f64::from(r) / 255.0)
}

/// Keeps the server registered until its shutdown.
pub(crate) async fn run(inner: Arc<ServerInner>) {
    let Some(options) = inner.config.registration.clone() else {
        return;
    };
    let registrar = Registrar {
        inner: &inner,
        options: &options,
    };
    // `true` when the discovery server may know the server
    let mut known = false;
    let (mut count, mut failures) = (0u64, 0u32);
    let url = &options.discovery_url;
    loop {
        let result = tokio::select! {
            _ = inner.shutdown.cancelled() => {
                // the attempt may have reached the discovery server
                known |= failures == 0;
                break;
            }
            r = registrar.register(true) => r,
        };
        let wait = match result {
            Ok(()) => {
                if !known || failures > 0 {
                    tracing::info!(%url, "registered with the discovery server");
                }
                (known, failures) = (true, 0);
                count = count.saturating_add(1);
                inner
                    .registration
                    .send_replace(RegistrationStatus::Registered(count));
                options.interval_used()
            }
            Err(error) => {
                failures = failures.saturating_add(1);
                if failures == 1 {
                    tracing::warn!(%url, %error, "registration with the discovery server failed");
                } else {
                    tracing::debug!(%url, %error, failures, "registration with the discovery server failed");
                }
                inner.registration.send_replace(RegistrationStatus::Failed {
                    status: error.status_code(),
                    attempts: failures,
                });
                let factor = 1u32 << (failures - 1).min(16);
                jitter(options.retry_delay.saturating_mul(factor)).min(options.interval_used())
            }
        };
        tokio::select! {
            _ = inner.shutdown.cancelled() => break,
            _ = tokio::time::sleep(wait) => {}
        }
    }
    if !known {
        return;
    }
    match tokio::time::timeout(OFFLINE_TIMEOUT, registrar.register(false)).await {
        Ok(Ok(())) => {
            inner.registration.send_replace(RegistrationStatus::Unregistered);
            tracing::info!(%url, "unregistered from the discovery server");
        }
        Ok(Err(error)) => tracing::debug!(%url, %error, "not unregistered from the discovery server"),
        Err(_) => tracing::debug!(%url, "not unregistered from the discovery server: timeout"),
    }
}
