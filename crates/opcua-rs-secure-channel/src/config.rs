//! Configuration and description of secure channels.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use opcua_rs_crypto::{Certificate, CertificateManager, MessageSecurityMode, PrivateKey, SecurityPolicy};
use opcua_rs_transport::{DEFAULT_HELLO_TIMEOUT, NegotiatedLimits, TransportLimits};
use opcua_rs_types::DecodingOptions;

/// Security settings of one side of a channel: policy, mode and the own application
/// instance certificate and private key (required unless the policy is None).
#[derive(Debug, Clone)]
pub struct ChannelSecurity {
    /// Security policy.
    pub policy: SecurityPolicy,
    /// Message security mode (`None` iff the policy is None).
    pub mode: MessageSecurityMode,
    /// Own certificate.
    pub certificate: Option<Arc<Certificate>>,
    /// Own private key.
    pub private_key: Option<Arc<PrivateKey>>,
}

impl ChannelSecurity {
    /// Policy None, mode None (no certificate).
    pub fn none() -> Self {
        Self {
            policy: SecurityPolicy::None,
            mode: MessageSecurityMode::None,
            certificate: None,
            private_key: None,
        }
    }

    /// A secure configuration.
    pub fn new(
        policy: SecurityPolicy,
        mode: MessageSecurityMode,
        certificate: Arc<Certificate>,
        private_key: Arc<PrivateKey>,
    ) -> Self {
        Self {
            policy,
            mode,
            certificate: Some(certificate),
            private_key: Some(private_key),
        }
    }
}

/// Description of an established channel.
#[derive(Debug, Clone)]
pub struct ChannelInfo {
    /// SecureChannelId assigned by the server.
    pub channel_id: u32,
    /// Security policy.
    pub policy: SecurityPolicy,
    /// Message security mode.
    pub mode: MessageSecurityMode,
    /// Certificate of the peer (client certificate on the server, server certificate on the
    /// client), `None` for policy None. Servers must compare its application URI with the
    /// `ClientDescription` of CreateSession.
    pub remote_certificate: Option<Certificate>,
    /// Endpoint URL from the Hello message (server) or the configuration (client).
    pub endpoint_url: String,
    /// Address of the peer.
    pub remote_addr: Option<SocketAddr>,
    /// Limits negotiated with Hello / Acknowledge.
    pub negotiated_limits: NegotiatedLimits,
}

/// Default of [`ServerChannelConfig::session_bind_timeout`] (30 s).
pub const DEFAULT_SESSION_BIND_TIMEOUT: Duration = Duration::from_secs(30);

/// Configuration of the server side of secure channels, shared by all connections.
#[derive(Debug, Clone)]
pub struct ServerChannelConfig {
    /// Local transport limits (announced in the Acknowledge).
    pub limits: TransportLimits,
    /// Limits for decoding requests.
    pub decoding: DecodingOptions,
    /// Server application instance certificate (required for secure policies). Usually the
    /// RSA one; certificates of other key types go to `additional_certificates`.
    pub certificate: Option<Arc<Certificate>>,
    /// Server private key (required for secure policies).
    pub private_key: Option<Arc<PrivateKey>>,
    /// Other own certificates and keys, one per key type: the ECC P-256 / P-384 certificates of
    /// the `ECC_nistP256` / `ECC_nistP384` policies. Each channel uses the first identity
    /// (`certificate` first) whose key fits its policy, see
    /// [`identity_for`](Self::identity_for).
    pub additional_certificates: Vec<(Arc<Certificate>, Arc<PrivateKey>)>,
    /// Trust store used to verify client certificates (required for secure policies:
    /// without it secure channels are rejected).
    pub certificate_manager: Option<Arc<CertificateManager>>,
    /// Accepted (policy, mode) pairs, from the server endpoints. Others are rejected with
    /// `BadSecurityPolicyRejected` / `BadSecurityModeRejected`. Empty = nothing accepted.
    pub allowed: Vec<(SecurityPolicy, MessageSecurityMode)>,
    /// Lower bound of the revised token lifetime.
    pub min_token_lifetime: Duration,
    /// Upper bound of the revised token lifetime (also used when the client requests 0).
    pub max_token_lifetime: Duration,
    /// Size of the queue of decoded requests not yet taken by
    /// [`RequestReceiver::recv`](crate::RequestReceiver::recv); when it is full the channel
    /// stops reading from the socket (back-pressure).
    pub max_pending_requests: usize,
    /// Deadline for the Hello and the first OpenSecureChannel request after the connection
    /// is accepted (slowloris protection). Default 10 s.
    pub hello_timeout: Duration,
    /// A channel without a bound session is closed (ERR `BadTimeout`) this long after it was
    /// opened or after its session was unbound (security review A-01: idle channels must not
    /// hold connection slots). The server binds a session with
    /// [`ResponseSender::mark_session_bound`](crate::ResponseSender::mark_session_bound) once
    /// ActivateSession succeeds. Default 30 s; `None` disables the check (servers without
    /// sessions, e.g. discovery-only).
    pub session_bind_timeout: Option<Duration>,
    /// A channel on which nothing is received (no chunk at all) for this long is closed (ERR
    /// `BadTimeout`). Default `None`: a silent channel is still closed when its security token
    /// expires without renewal (`BadSecureChannelTokenUnknown`, after at most
    /// `max_token_lifetime`); set it to be stricter.
    pub idle_timeout: Option<Duration>,
}

impl Default for ServerChannelConfig {
    fn default() -> Self {
        Self {
            limits: TransportLimits::default(),
            decoding: DecodingOptions::default(),
            certificate: None,
            private_key: None,
            additional_certificates: Vec::new(),
            certificate_manager: None,
            allowed: Vec::new(),
            min_token_lifetime: Duration::from_secs(10),
            max_token_lifetime: Duration::from_secs(3600),
            max_pending_requests: 100,
            hello_timeout: DEFAULT_HELLO_TIMEOUT,
            session_bind_timeout: Some(DEFAULT_SESSION_BIND_TIMEOUT),
            idle_timeout: None,
        }
    }
}

impl ServerChannelConfig {
    /// Own certificate and key used for channels of `policy`: the first of `certificate` /
    /// `private_key` then `additional_certificates` whose key is of the type the policy needs
    /// (RSA of an allowed size, or ECC on the policy curve). `None` for policy `None` or when
    /// no identity fits.
    pub fn identity_for(&self, policy: SecurityPolicy) -> Option<(&Arc<Certificate>, &Arc<PrivateKey>)> {
        if policy.is_none() {
            return None;
        }
        let primary = match (&self.certificate, &self.private_key) {
            (Some(c), Some(k)) => Some((c, k)),
            _ => None,
        };
        primary
            .into_iter()
            .chain(self.additional_certificates.iter().map(|(c, k)| (c, k)))
            .find(|(c, k)| policy.check_certificate(c).is_ok() && policy.check_private_key(k).is_ok())
    }

    /// Revised token lifetime for a requested lifetime in milliseconds: clamped to
    /// `min_token_lifetime..=max_token_lifetime`, `max_token_lifetime` when 0 is requested.
    pub fn revise_lifetime(&self, requested_ms: u32) -> u32 {
        let to_ms = |d: Duration| u32::try_from(d.as_millis()).unwrap_or(u32::MAX);
        let min = to_ms(self.min_token_lifetime).max(1);
        let max = to_ms(self.max_token_lifetime).max(min);
        if requested_ms == 0 {
            max
        } else {
            requested_ms.clamp(min, max)
        }
    }
}

/// Configuration of a client channel.
#[derive(Debug, Clone)]
pub struct ClientChannelConfig {
    /// `opc.tcp://host:port/path` URL of the server endpoint.
    pub endpoint_url: String,
    /// Security policy, mode, own certificate and key.
    pub security: ChannelSecurity,
    /// Server certificate (from GetEndpoints), required for secure policies. The
    /// certificate sent by the server in the OpenSecureChannel response must be identical.
    pub server_certificate: Option<Certificate>,
    /// Trust store used to verify the server certificate. When `None` the configured
    /// `server_certificate` is trusted as is (pinning).
    pub certificate_manager: Option<Arc<CertificateManager>>,
    /// Local transport limits (announced in the Hello).
    pub limits: TransportLimits,
    /// Limits for decoding responses.
    pub decoding: DecodingOptions,
    /// Requested security token lifetime (renewed at 75 %).
    pub requested_lifetime: Duration,
    /// Default timeout of a request (the `timeoutHint` of the request header is used
    /// instead when larger).
    pub request_timeout: Duration,
    /// Timeout of TCP connect, Hello / Acknowledge and OpenSecureChannel.
    pub connect_timeout: Duration,
    /// Check that the server certificate contains the host name of `endpoint_url`
    /// (default `true`; only used with a `certificate_manager`).
    pub verify_server_host_name: bool,
}

impl ClientChannelConfig {
    /// Configuration with default limits and timeouts (token lifetime 1 h, request timeout
    /// 30 s, connect timeout 10 s).
    pub fn new(endpoint_url: impl Into<String>, security: ChannelSecurity) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            security,
            server_certificate: None,
            certificate_manager: None,
            limits: TransportLimits::default(),
            decoding: DecodingOptions::default(),
            requested_lifetime: Duration::from_secs(3600),
            request_timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            verify_server_host_name: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_per_policy() {
        use opcua_rs_crypto::{EccCurve, KeyType, OwnCertificateParams, create_self_signed_certificate_for};
        let params = OwnCertificateParams::new("urn:test", "test");
        let make = |kt| {
            let (c, k) = create_self_signed_certificate_for(&params, kt).unwrap_or_else(|_| unreachable!());
            (Arc::new(c), Arc::new(k))
        };
        let (rsa_c, rsa_k) = make(KeyType::Rsa);
        let p256 = make(KeyType::Ecc(EccCurve::NistP256));
        let c = ServerChannelConfig {
            certificate: Some(rsa_c.clone()),
            private_key: Some(rsa_k),
            additional_certificates: vec![p256.clone()],
            ..Default::default()
        };
        let thumb = |p| c.identity_for(p).map(|(c, _)| c.thumbprint());
        assert_eq!(thumb(SecurityPolicy::Basic256Sha256), Some(rsa_c.thumbprint()));
        assert_eq!(thumb(SecurityPolicy::EccNistP256), Some(p256.0.thumbprint()));
        assert_eq!(thumb(SecurityPolicy::EccNistP384), None);
        assert_eq!(thumb(SecurityPolicy::None), None);
        assert_eq!(c.session_bind_timeout, Some(DEFAULT_SESSION_BIND_TIMEOUT));
        assert_eq!(c.idle_timeout, None);
    }

    #[test]
    fn lifetime_clamp() {
        let c = ServerChannelConfig::default();
        assert_eq!(c.revise_lifetime(0), 3_600_000);
        assert_eq!(c.revise_lifetime(1), 10_000);
        assert_eq!(c.revise_lifetime(60_000), 60_000);
        assert_eq!(c.revise_lifetime(u32::MAX), 3_600_000);
    }
}
