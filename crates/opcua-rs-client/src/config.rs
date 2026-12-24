//! Client configuration: [`ClientBuilder`], [`IdentityToken`], [`ReconnectPolicy`].

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use opcua_rs_crypto::{Certificate, PrivateKey};
use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy};
use zeroize::Zeroizing;

/// User identity presented in ActivateSession.
#[derive(Clone)]
pub enum IdentityToken {
    /// Anonymous user (the server must offer an `Anonymous` user token policy).
    Anonymous,
    /// User name and password. The password is encrypted with the server certificate as
    /// required by the selected user token policy; it is never sent in clear unless
    /// [`ClientBuilder::allow_insecure_password`] is set.
    UserName {
        /// User name.
        user: String,
        /// Password (zeroized on drop).
        password: Zeroizing<String>,
    },
    /// X.509 user certificate; the client proves possession of the key by signing the
    /// server certificate and nonce.
    X509 {
        /// User certificate.
        cert: Arc<Certificate>,
        /// Private key of the user certificate.
        key: Arc<PrivateKey>,
    },
}

impl IdentityToken {
    /// User name / password identity.
    pub fn user_name(user: impl Into<String>, password: impl Into<String>) -> Self {
        Self::UserName {
            user: user.into(),
            password: Zeroizing::new(password.into()),
        }
    }

    /// The OPC UA token type of this identity.
    pub fn token_type(&self) -> opcua_rs_types::UserTokenType {
        match self {
            Self::Anonymous => opcua_rs_types::UserTokenType::Anonymous,
            Self::UserName { .. } => opcua_rs_types::UserTokenType::UserName,
            Self::X509 { .. } => opcua_rs_types::UserTokenType::Certificate,
        }
    }
}

impl std::fmt::Debug for IdentityToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Anonymous => f.write_str("Anonymous"),
            Self::UserName { user, .. } => f
                .debug_struct("UserName")
                .field("user", user)
                .field("password", &"<redacted>")
                .finish(),
            Self::X509 { cert, .. } => f
                .debug_struct("X509")
                .field("subject", &cert.subject())
                .finish_non_exhaustive(),
        }
    }
}

/// Security requested for the session channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityChoice {
    /// A given security policy and message security mode.
    Fixed(SecurityPolicy, MessageSecurityMode),
    /// The most secure endpoint offered by the server among the supported policies
    /// (highest `securityLevel`, then SignAndEncrypt over Sign, then the strongest policy).
    Auto,
}

/// Reconnection strategy: exponential backoff with jitter (node-opcua `connectionStrategy`).
///
/// The delay before attempt `n` (0-based) is `min(initial_delay * 2^n, max_delay)`, of
/// which a random half is kept ("equal jitter"): the actual delay is in
/// `[base / 2, base]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    /// Delay before the first attempt.
    pub initial_delay: Duration,
    /// Upper bound of the delay.
    pub max_delay: Duration,
    /// Number of attempts before giving up (`None`: retry forever, `Some(0)`: never
    /// reconnect).
    pub max_attempts: Option<u32>,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(20),
            max_attempts: None,
        }
    }
}

/// A duration in milliseconds received from the server (revised intervals and timeouts) as a
/// [`Duration`]: NaN, infinite or negative values give zero, large values are capped at `max`
/// (`Duration::from_secs_f64` would panic on them).
pub(crate) fn server_millis(ms: f64, max: Duration) -> Duration {
    if ms.is_finite() && ms > 0.0 {
        Duration::try_from_secs_f64(ms / 1000.0).map_or(max, |d| d.min(max))
    } else {
        Duration::ZERO
    }
}

impl ReconnectPolicy {
    /// A policy that never reconnects.
    pub fn disabled() -> Self {
        Self {
            max_attempts: Some(0),
            ..Self::default()
        }
    }

    /// Base delay (before jitter) of attempt `attempt` (0-based).
    pub fn base_delay(&self, attempt: u32) -> Duration {
        let factor = 1u32.checked_shl(attempt.min(31)).unwrap_or(u32::MAX);
        self.initial_delay
            .checked_mul(factor)
            .unwrap_or(self.max_delay)
            .min(self.max_delay)
    }

    /// Delay of attempt `attempt` for a jitter value in `[0, 1]`:
    /// `base / 2 + jitter * base / 2`.
    pub fn delay_with_jitter(&self, attempt: u32, jitter: f64) -> Duration {
        let base = self.base_delay(attempt);
        let half = base / 2;
        half + half.mul_f64(jitter.clamp(0.0, 1.0))
    }

    /// Delay of attempt `attempt` with a random jitter.
    pub fn delay(&self, attempt: u32) -> Duration {
        let bytes = opcua_rs_crypto::random_bytes(4);
        let mut raw = [0u8; 4];
        for (d, s) in raw.iter_mut().zip(bytes.iter()) {
            *d = *s;
        }
        let jitter = f64::from(u32::from_le_bytes(raw)) / f64::from(u32::MAX);
        self.delay_with_jitter(attempt, jitter)
    }

    /// `true` when attempt `attempt` (0-based) is allowed.
    pub fn allows(&self, attempt: u32) -> bool {
        self.max_attempts.is_none_or(|max| attempt < max)
    }
}

/// Resolved client configuration (built by [`ClientBuilder`]).
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Application name (`ApplicationDescription.applicationName`, certificate common name).
    pub application_name: String,
    /// Application URI (must match the SAN URI of the client certificate).
    pub application_uri: String,
    /// Product URI.
    pub product_uri: String,
    /// PKI folder (own certificate, trusted / rejected server certificates).
    pub pki_dir: Option<PathBuf>,
    /// Requested security.
    pub security: SecurityChoice,
    /// User identity.
    pub identity: IdentityToken,
    /// Timeout of a service request (also sent as `timeoutHint`).
    pub request_timeout: Duration,
    /// Requested session timeout.
    pub session_timeout: Duration,
    /// Timeout of the TCP connection + Hello + OpenSecureChannel.
    pub connect_timeout: Duration,
    /// Reconnection strategy.
    pub reconnect: ReconnectPolicy,
    /// Trust (and store in `trusted/`) an unknown server certificate on first use.
    pub trust_server_certificate_on_first_use: bool,
    /// Allow sending a password in clear (no token encryption over a non-encrypted channel).
    pub allow_insecure_password: bool,
    /// Check that the host name of the endpoint URL is in the server certificate.
    pub verify_server_host_name: bool,
    /// Maximum number of outstanding Publish requests (at least 1).
    pub max_publish_requests: usize,
    /// `requestedMaxReferencesPerNode` of Browse requests (0: server decides).
    pub browse_max_references_per_node: u32,
    /// Maximum number of references [`Session::browse`](crate::Session::browse) collects
    /// before releasing the continuation point.
    pub max_browse_references: usize,
    /// Capacity of each data change stream (older values are dropped when full).
    pub data_change_queue_size: usize,
    /// Session name (`CreateSession.sessionName`).
    pub session_name: String,
    /// Locales requested in ActivateSession.
    pub locale_ids: Vec<String>,
    /// Period of the session keep-alive read when no other request is sent
    /// (default: a third of the revised session timeout, at most 10 s).
    pub keep_alive_interval: Option<Duration>,
    /// Requested secure channel token lifetime.
    pub channel_lifetime: Duration,
}

/// Builder of a [`Client`](crate::Client) (node-opcua `OPCUAClient.create(options)`).
#[derive(Debug, Clone)]
pub struct ClientBuilder {
    config: ClientConfig,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientBuilder {
    /// Builder with the defaults: security None / None, anonymous identity, request
    /// timeout 30 s, session timeout 60 s, reconnection forever with backoff 0.5 s .. 20 s.
    pub fn new() -> Self {
        Self {
            config: ClientConfig {
                application_name: "opcua-rs client".into(),
                application_uri: "urn:localhost:opcua-rs:client".into(),
                product_uri: "urn:opcua-rs:client".into(),
                pki_dir: None,
                security: SecurityChoice::Fixed(SecurityPolicy::None, MessageSecurityMode::None),
                identity: IdentityToken::Anonymous,
                request_timeout: Duration::from_secs(30),
                session_timeout: Duration::from_secs(60),
                connect_timeout: Duration::from_secs(10),
                reconnect: ReconnectPolicy::default(),
                trust_server_certificate_on_first_use: false,
                allow_insecure_password: false,
                verify_server_host_name: true,
                max_publish_requests: 5,
                browse_max_references_per_node: 0,
                max_browse_references: 100_000,
                data_change_queue_size: 1024,
                session_name: "opcua-rs session".into(),
                locale_ids: Vec::new(),
                keep_alive_interval: None,
                channel_lifetime: Duration::from_secs(3600),
            },
        }
    }

    /// Application name.
    pub fn application_name(mut self, name: impl Into<String>) -> Self {
        self.config.application_name = name.into();
        self
    }

    /// Application URI (written in the generated client certificate).
    pub fn application_uri(mut self, uri: impl Into<String>) -> Self {
        self.config.application_uri = uri.into();
        self
    }

    /// Product URI.
    pub fn product_uri(mut self, uri: impl Into<String>) -> Self {
        self.config.product_uri = uri.into();
        self
    }

    /// PKI folder; the own certificate is created there when missing.
    pub fn pki_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.config.pki_dir = Some(dir.into());
        self
    }

    /// Security policy and mode of the session channel.
    pub fn security(mut self, policy: SecurityPolicy, mode: MessageSecurityMode) -> Self {
        self.config.security = SecurityChoice::Fixed(policy, mode);
        self
    }

    /// Pick the most secure endpoint offered by the server; with a client certificate
    /// ([`pki_dir`](Self::pki_dir)), never one without security.
    pub fn security_auto(mut self) -> Self {
        self.config.security = SecurityChoice::Auto;
        self
    }

    /// User identity.
    pub fn identity(mut self, identity: IdentityToken) -> Self {
        self.config.identity = identity;
        self
    }

    /// Service request timeout.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.config.request_timeout = timeout;
        self
    }

    /// Requested session timeout.
    pub fn session_timeout(mut self, timeout: Duration) -> Self {
        self.config.session_timeout = timeout;
        self
    }

    /// Connection timeout (TCP + Hello + OpenSecureChannel).
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.config.connect_timeout = timeout;
        self
    }

    /// Reconnection strategy.
    pub fn reconnect(mut self, policy: ReconnectPolicy) -> Self {
        self.config.reconnect = policy;
        self
    }

    /// Trust an unknown server certificate on first use (default `false`: an unknown
    /// certificate is copied to `rejected/` and the connection fails with
    /// `BadCertificateUntrusted`). It applies to [`Client::connect`](crate::Client::connect)
    /// only: a session never reconnects to a server with an unknown certificate.
    pub fn trust_server_certificate_on_first_use(mut self, trust: bool) -> Self {
        self.config.trust_server_certificate_on_first_use = trust;
        self
    }

    /// Allow a password to be sent in clear when neither the user token policy nor the
    /// channel encrypt it (**insecure**, default `false`).
    pub fn allow_insecure_password(mut self) -> Self {
        self.config.allow_insecure_password = true;
        self
    }

    /// Check the host name of the endpoint URL against the server certificate (default
    /// `true`).
    pub fn verify_server_host_name(mut self, verify: bool) -> Self {
        self.config.verify_server_host_name = verify;
        self
    }

    /// Maximum number of outstanding Publish requests (default 5, at least 1).
    pub fn max_publish_requests(mut self, n: usize) -> Self {
        self.config.max_publish_requests = n.max(1);
        self
    }

    /// `requestedMaxReferencesPerNode` of Browse requests (default 0: server decides).
    pub fn browse_max_references_per_node(mut self, n: u32) -> Self {
        self.config.browse_max_references_per_node = n;
        self
    }

    /// Maximum number of references collected by `Session::browse` (default 100 000).
    pub fn max_browse_references(mut self, n: usize) -> Self {
        self.config.max_browse_references = n.max(1);
        self
    }

    /// Capacity of each data change stream (default 1024); a stream also keeps 64 MiB of encoded
    /// values at most.
    pub fn data_change_queue_size(mut self, n: usize) -> Self {
        self.config.data_change_queue_size = n.max(1);
        self
    }

    /// Session name.
    pub fn session_name(mut self, name: impl Into<String>) -> Self {
        self.config.session_name = name.into();
        self
    }

    /// Locales requested in ActivateSession.
    pub fn locale_ids(mut self, locales: Vec<String>) -> Self {
        self.config.locale_ids = locales;
        self
    }

    /// Period of the session keep-alive (a read of the server state when idle).
    pub fn keep_alive_interval(mut self, interval: Duration) -> Self {
        self.config.keep_alive_interval = Some(interval);
        self
    }

    /// Requested secure channel token lifetime (default 1 h).
    pub fn channel_lifetime(mut self, lifetime: Duration) -> Self {
        self.config.channel_lifetime = lifetime;
        self
    }

    /// The configuration being built.
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Validates the configuration, opens the PKI and loads or creates the own certificate.
    pub fn build(self) -> crate::ClientResult<crate::Client> {
        crate::Client::from_config(self.config)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]
    use super::*;

    #[test]
    fn backoff_schedule() {
        let p = ReconnectPolicy {
            initial_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(10),
            max_attempts: Some(8),
        };
        let base: Vec<u128> = (0..8).map(|a| p.base_delay(a).as_millis()).collect();
        assert_eq!(base, vec![500, 1000, 2000, 4000, 8000, 10_000, 10_000, 10_000]);
        // huge attempt numbers saturate at the maximum
        assert_eq!(p.base_delay(u32::MAX), Duration::from_secs(10));
        // equal jitter: [base / 2, base]
        assert_eq!(p.delay_with_jitter(2, 0.0), Duration::from_secs(1));
        assert_eq!(p.delay_with_jitter(2, 1.0), Duration::from_secs(2));
        assert_eq!(p.delay_with_jitter(2, 0.5), Duration::from_millis(1500));
        assert_eq!(p.delay_with_jitter(2, 7.0), Duration::from_secs(2));
        for a in 0..20 {
            let d = p.delay(a);
            assert!(d >= p.base_delay(a) / 2 && d <= p.base_delay(a), "{a}: {d:?}");
        }
        assert!(p.allows(7));
        assert!(!p.allows(8));
        assert!(ReconnectPolicy::default().allows(u32::MAX));
        assert!(!ReconnectPolicy::disabled().allows(0));
    }

    /// Regression (security review): NaN / infinite / huge revised values from a malicious
    /// server used to reach `Duration::from_secs_f64` and panic.
    #[test]
    fn hostile_server_durations_do_not_panic() {
        let max = Duration::from_secs(10);
        for ms in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, 0.0, -0.0] {
            assert_eq!(server_millis(ms, max), Duration::ZERO, "{ms}");
        }
        assert_eq!(server_millis(f64::MAX, max), max);
        assert_eq!(server_millis(1e300, max), max);
        assert_eq!(server_millis(1500.0, max), Duration::from_millis(1500));
    }

    #[test]
    fn jitter_varies() {
        let p = ReconnectPolicy::default();
        let delays: std::collections::HashSet<Duration> = (0..32).map(|_| p.delay(3)).collect();
        assert!(delays.len() > 1);
    }

    #[test]
    fn password_not_in_debug() {
        let id = IdentityToken::user_name("user1", "s3cret");
        let s = format!("{id:?}");
        assert!(s.contains("user1") && !s.contains("s3cret"), "{s}");
        let b = ClientBuilder::new().identity(id);
        assert!(!format!("{b:?}").contains("s3cret"));
    }

    #[test]
    fn builder_validation() {
        // a secure policy needs a PKI
        let err = ClientBuilder::new()
            .security(
                SecurityPolicy::Basic256Sha256,
                MessageSecurityMode::SignAndEncrypt,
            )
            .build()
            .unwrap_err();
        assert!(matches!(err, crate::ClientError::Config(_)));
        assert!(matches!(
            ClientBuilder::new().application_uri("").build().unwrap_err(),
            crate::ClientError::Config(_)
        ));
        // own certificate created in the PKI
        let dir = tempfile::tempdir().unwrap();
        let client = ClientBuilder::new()
            .application_uri("urn:test:client")
            .pki_dir(dir.path())
            .security(
                SecurityPolicy::Basic256Sha256,
                MessageSecurityMode::SignAndEncrypt,
            )
            .build()
            .unwrap();
        let cert = client.certificate().unwrap();
        assert_eq!(cert.application_uri(), Some("urn:test:client"));
        assert!(dir.path().join("own/certs/certificate.der").exists());
        // reloaded the second time; a different application URI is refused
        assert!(
            ClientBuilder::new()
                .application_uri("urn:test:client")
                .pki_dir(dir.path())
                .build()
                .is_ok()
        );
        assert!(
            ClientBuilder::new()
                .application_uri("urn:test:other")
                .pki_dir(dir.path())
                .build()
                .is_err()
        );
    }
}
