//! [`Client`]: discovery, secure channel establishment and session creation.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use opcua_rs_crypto::{
    Certificate, CertificateManager, CertificateUsage, OwnCertificateParams, PkiOptions, PrivateKey,
    VerifyContext, random_bytes, verify_ephemeral_key,
};
use opcua_rs_secure_channel::{
    ChannelSecurity, ClientChannel, ClientChannelConfig, MessageSecurityMode, SecurityPolicy,
};
use opcua_rs_transport::parse_endpoint_url;
use opcua_rs_types::additional_header::{EcdhKey, ecdh_policy_uri_header, read_ecdh_key};
use opcua_rs_types::{
    ActivateSessionRequest, ApplicationDescription, ApplicationType, ByteString, CreateSessionRequest,
    DecodingOptions, EndpointDescription, ExtensionObject, GetEndpointsRequest, LocalizedText, NodeId,
    RequestHeader, ServiceRequest, ServiceResponse, StatusCode, UaString,
};

use parking_lot::Mutex;

use crate::config::{ClientBuilder, ClientConfig};
use crate::endpoint::{endpoint_security, is_confirmed, mode_rank, select_endpoint};
use crate::error::{ClientError, ClientResult};
use crate::identity::{TokenContext, build_identity_token, client_signature, verify_server_signature};
use crate::session::Session;

/// Shared state of a [`Client`].
#[derive(Debug)]
pub(crate) struct ClientInner {
    pub(crate) config: ClientConfig,
    pub(crate) pki: Option<Arc<CertificateManager>>,
    pub(crate) own: Option<OwnIdentity>,
    /// Parameters of the own certificates, and the ECC ones created so far.
    params: OwnCertificateParams,
    ecc: Mutex<Vec<OwnIdentity>>,
    next_handle: AtomicU32,
    /// Application URI the server must have ([`Client::connect_with_discovery`], reconnections).
    server_uri: Option<String>,
    /// Security of the session being reconnected: the new channel must be as protected, and
    /// "first use" is over.
    reconnected_mode: Option<MessageSecurityMode>,
}

/// OPC UA client (node-opcua `OPCUAClient`). Cheap to clone; create sessions with
/// [`connect`](Self::connect).
///
/// ```no_run
/// # async fn demo() -> Result<(), opcua_rs_client::ClientError> {
/// use opcua_rs_client::*;
/// let client = Client::builder()
///     .application_name("MyClient")
///     .application_uri("urn:host:MyClient")
///     .pki_dir("./pki-client")
///     .security(SecurityPolicy::Basic256Sha256, MessageSecurityMode::SignAndEncrypt)
///     .identity(IdentityToken::user_name("user1", "password1"))
///     .build()?;
/// let session = client.connect("opc.tcp://localhost:4840/UA/Server").await?;
/// let status = session.server_status().await?;
/// println!("{:?}", status.state);
/// session.close().await?;
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct Client {
    pub(crate) inner: Arc<ClientInner>,
}

/// An own certificate and its private key.
pub(crate) type OwnIdentity = (Arc<Certificate>, Arc<PrivateKey>);

/// Everything needed to (re)create a session on a fresh channel.
#[derive(Debug, Clone)]
pub(crate) struct ConnectedChannel {
    pub(crate) channel: ClientChannel,
    pub(crate) endpoint: EndpointDescription,
    pub(crate) policy: SecurityPolicy,
    pub(crate) mode: MessageSecurityMode,
    pub(crate) server_certificate: Option<Certificate>,
    /// Own identity of the channel policy (the default one for policy None).
    pub(crate) own: Option<OwnIdentity>,
}

/// Session identity returned by CreateSession / ActivateSession.
#[derive(Debug, Clone)]
pub(crate) struct SessionData {
    pub(crate) session_id: NodeId,
    pub(crate) authentication_token: NodeId,
    pub(crate) server_nonce: Vec<u8>,
    /// Ephemeral public key of the server for the password of the next user token (ECC
    /// policies), signature verified.
    pub(crate) server_key: Option<Vec<u8>>,
    pub(crate) revised_timeout_ms: f64,
}

fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".into())
}

fn ms(d: std::time::Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
}

impl Client {
    /// A new [`ClientBuilder`].
    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    pub(crate) fn from_config(config: ClientConfig) -> ClientResult<Self> {
        if config.application_uri.is_empty() {
            return Err(ClientError::Config("the application URI is empty".into()));
        }
        let mut params =
            OwnCertificateParams::new(config.application_uri.clone(), config.application_name.clone());
        let host = host_name();
        params.dns_names = if host == "localhost" {
            vec![host]
        } else {
            vec![host, "localhost".into()]
        };
        let (pki, own) = match &config.pki_dir {
            Some(dir) => {
                let pki = CertificateManager::new(dir.clone(), PkiOptions::default())
                    .map_err(|e| ClientError::Config(format!("PKI {}: {e}", dir.display())))?;
                let (cert, key) = pki
                    .ensure_own_certificate(&params)
                    .map_err(|e| ClientError::Config(format!("own certificate: {e}")))?;
                if cert.application_uri() != Some(config.application_uri.as_str()) {
                    return Err(ClientError::Config(format!(
                        "the own certificate in {} has the application URI {:?}, not {:?}",
                        dir.display(),
                        cert.application_uri(),
                        config.application_uri
                    )));
                }
                (Some(Arc::new(pki)), Some((Arc::new(cert), Arc::new(key))))
            }
            None => (None, None),
        };
        if let crate::SecurityChoice::Fixed(policy, _) = config.security
            && !policy.is_none()
            && own.is_none()
        {
            return Err(ClientError::Config(
                "a secure security policy needs a PKI with a client certificate (pki_dir)".into(),
            ));
        }
        Ok(Self {
            inner: Arc::new(ClientInner {
                config,
                pki,
                own,
                params,
                ecc: Mutex::new(Vec::new()),
                next_handle: AtomicU32::new(1),
                server_uri: None,
                reconnected_mode: None,
            }),
        })
    }

    /// The configuration.
    pub fn config(&self) -> &ClientConfig {
        &self.inner.config
    }

    /// The PKI (when [`ClientBuilder::pki_dir`] was set): trust or reject server
    /// certificates with [`CertificateManager::trust`] / [`CertificateManager::reject`].
    pub fn certificate_manager(&self) -> Option<&Arc<CertificateManager>> {
        self.inner.pki.as_ref()
    }

    /// The own application instance certificate.
    pub fn certificate(&self) -> Option<&Arc<Certificate>> {
        self.inner.own.as_ref().map(|(c, _)| c)
    }

    /// GetEndpoints over an unsecured channel (node-opcua `client.getEndpoints()`).
    pub async fn get_endpoints(&self, url: &str) -> ClientResult<Vec<EndpointDescription>> {
        self.inner.get_endpoints(url).await
    }

    /// Connects to `url` and creates and activates a session (node-opcua
    /// `client.connect(url)` + `client.createSession(userIdentity)`):
    ///
    /// 1. GetEndpoints and selection of the endpoint matching the requested security and
    ///    identity;
    /// 2. verification of the server certificate with the PKI (trust list, validity, key
    ///    usage, application URI of the endpoint, host name), then OpenSecureChannel;
    /// 3. CreateSession: the server certificate must be the endpoint one, the server
    ///    signature (`clientCertificate || clientNonce`) must verify and the server nonce
    ///    must have 32 bytes;
    /// 4. ActivateSession with the client signature and the identity token protected as the
    ///    user token policy requires.
    ///
    /// The session then reconnects automatically (see [`Session::state_events`]).
    pub async fn connect(&self, url: &str) -> ClientResult<Session> {
        let connected = self.inner.open_channel(url).await?;
        let data = match self.inner.create_and_activate(&connected, url).await {
            Ok(d) => d,
            Err(e) => {
                connected.channel.close().await;
                return Err(e);
            }
        };
        Ok(Session::start(
            Arc::new(self.inner.for_reconnections(&connected)),
            url.to_string(),
            connected,
            data,
        ))
    }
}

impl ClientInner {
    /// The same client, for the server `server_uri` only.
    pub(crate) fn for_server(&self, server_uri: &str) -> Self {
        Self {
            config: self.config.clone(),
            pki: self.pki.clone(),
            own: self.own.clone(),
            params: self.params.clone(),
            ecc: Mutex::new(self.ecc.lock().clone()),
            next_handle: AtomicU32::new(1),
            server_uri: Some(server_uri.to_owned()),
            reconnected_mode: self.reconnected_mode,
        }
    }

    /// The same client, for the reconnections of a session opened on `c`: to the same application
    /// (as far as something proves its identity), with the same protection at least, and without
    /// trusting an unknown certificate.
    fn for_reconnections(&self, c: &ConnectedChannel) -> Self {
        let uri = c.endpoint.server.application_uri.as_str();
        let proven = !c.policy.is_none()
            || self.config.identity.token_type() != opcua_rs_types::UserTokenType::Anonymous;
        Self {
            config: self.config.clone(),
            pki: self.pki.clone(),
            own: self.own.clone(),
            params: self.params.clone(),
            ecc: Mutex::new(self.ecc.lock().clone()),
            next_handle: AtomicU32::new(self.next_handle.load(Ordering::Relaxed)),
            server_uri: self
                .server_uri
                .clone()
                .or_else(|| (proven && !uri.is_empty()).then(|| uri.to_owned())),
            reconnected_mode: Some(c.mode),
        }
    }

    pub(crate) fn next_handle(&self) -> u32 {
        loop {
            let h = self.next_handle.fetch_add(1, Ordering::Relaxed);
            if h != 0 {
                return h;
            }
        }
    }

    fn header(&self, token: NodeId) -> RequestHeader {
        RequestHeader::new(token, self.next_handle(), ms(self.config.request_timeout))
    }

    /// Header of CreateSession / ActivateSession: asks for the ephemeral key that protects the
    /// password of the next user token when the policy is an ECC one (OPC 10000-6 §6.8.2).
    fn session_header(&self, token: NodeId, policy: SecurityPolicy) -> RequestHeader {
        let mut h = self.header(token);
        if policy.is_ecc() {
            h.additional_header = ecdh_policy_uri_header(policy.uri());
        }
        h
    }

    fn channel_config(&self, url: &str, security: ChannelSecurity) -> ClientChannelConfig {
        let mut c = ClientChannelConfig::new(url, security);
        c.request_timeout = self.config.request_timeout;
        c.connect_timeout = self.config.connect_timeout;
        c.requested_lifetime = self.config.channel_lifetime;
        c.verify_server_host_name = self.config.verify_server_host_name;
        c
    }

    /// The own certificate for a policy: one per key type, the ECC ones being loaded or created
    /// in the PKI when first needed.
    fn identity_for(&self, policy: SecurityPolicy) -> ClientResult<Option<OwnIdentity>> {
        let Some(key_type) = policy.key_type().filter(|_| policy.is_ecc()) else {
            return Ok(self.own.clone());
        };
        let Some(pki) = &self.pki else { return Ok(None) };
        let mut known = self.ecc.lock();
        if let Some(i) = known.iter().find(|(_, k)| k.key_type() == key_type) {
            return Ok(Some(i.clone()));
        }
        let (cert, key) = pki
            .ensure_own_certificate_for(&self.params, key_type)
            .map_err(|e| ClientError::Config(format!("own {key_type} certificate: {e}")))?;
        let identity = (Arc::new(cert), Arc::new(key));
        known.push(identity.clone());
        Ok(Some(identity))
    }

    /// Sends a discovery request (no session) over an unsecured channel.
    pub(crate) async fn discovery_request(
        &self,
        url: &str,
        mut request: ServiceRequest,
    ) -> ClientResult<ServiceResponse> {
        let channel = ClientChannel::connect(self.channel_config(url, ChannelSecurity::none())).await?;
        *request.request_header_mut() = self.header(NodeId::NULL);
        let response = channel.send(request).await;
        channel.close().await;
        check_response(response?)
    }

    pub(crate) async fn get_endpoints(&self, url: &str) -> ClientResult<Vec<EndpointDescription>> {
        let request = GetEndpointsRequest {
            endpoint_url: url.into(),
            ..Default::default()
        };
        match self.discovery_request(url, request.into()).await? {
            ServiceResponse::GetEndpoints(r) => Ok(r.endpoints.unwrap_or_default()),
            _ => Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE)),
        }
    }

    /// Verifies a server certificate with the PKI, trusting it on first use when allowed.
    fn verify_server_certificate(
        &self,
        cert: &Certificate,
        policy: SecurityPolicy,
        endpoint: &EndpointDescription,
        url: &str,
    ) -> ClientResult<()> {
        let pki = self.pki.as_ref().ok_or_else(|| {
            ClientError::Config("verifying the server certificate needs a PKI (pki_dir)".into())
        })?;
        let application_uri = endpoint.server.application_uri.as_str();
        let host_name = if self.config.verify_server_host_name {
            Some(
                parse_endpoint_url(url)
                    .map_err(|e| ClientError::Config(e.to_string()))?
                    .host,
            )
        } else {
            None
        };
        let ctx = VerifyContext {
            security_policy: (!policy.is_none()).then_some(policy),
            application_uri: (!application_uri.is_empty()).then(|| application_uri.to_string()),
            host_name,
            usage: Some(CertificateUsage::Server),
            ..Default::default()
        };
        match pki.verify(cert, &ctx) {
            Ok(()) => Ok(()),
            Err(e)
                if e.status_code_name() == "BadCertificateUntrusted"
                    && self.config.trust_server_certificate_on_first_use
                    && self.reconnected_mode.is_none() =>
            {
                tracing::warn!(
                    thumbprint = %cert.thumbprint_hex(),
                    subject = %cert.subject(),
                    "trusting the server certificate on first use"
                );
                pki.trust(cert)?;
                if let Err(e) = pki.verify(cert, &ctx) {
                    // refused for another reason: it must not stay trusted
                    pki.reject(cert)?;
                    return Err(e.into());
                }
                Ok(())
            }
            Err(e) => {
                tracing::warn!(thumbprint = %cert.thumbprint_hex(), error = %e, "server certificate rejected");
                Err(e.into())
            }
        }
    }

    /// Discovery + endpoint selection + certificate verification + OpenSecureChannel.
    pub(crate) async fn open_channel(&self, url: &str) -> ClientResult<ConnectedChannel> {
        let mut endpoints = self.get_endpoints(url).await?;
        if let Some(uri) = &self.server_uri {
            endpoints.retain(|e| e.server.application_uri.as_str() == uri);
            if endpoints.is_empty() {
                return Err(ClientError::Status(StatusCode::BAD_SERVER_URI_INVALID));
            }
        }
        let endpoint = select_endpoint(
            &endpoints,
            self.config.security,
            self.config.identity.token_type(),
            self.own.is_some(),
        )?;
        let (policy, mode) = endpoint_security(&endpoint)
            .ok_or(ClientError::Status(StatusCode::BAD_SECURITY_POLICY_REJECTED))?;
        if self
            .reconnected_mode
            .is_some_and(|m| mode_rank(mode) < mode_rank(m))
        {
            tracing::warn!(
                ?mode,
                "the server now offers less protection than the session had"
            );
            return Err(ClientError::Status(StatusCode::BAD_SECURITY_MODE_INSUFFICIENT));
        }
        let cert_bytes = endpoint.server_certificate.as_bytes();
        let server_certificate = if cert_bytes.is_empty() {
            if !policy.is_none() {
                return Err(ClientError::Status(StatusCode::BAD_CERTIFICATE_INVALID));
            }
            None
        } else {
            let chain = Certificate::chain_from_der(cert_bytes)?;
            let leaf = chain
                .into_iter()
                .next()
                .ok_or(ClientError::Status(StatusCode::BAD_CERTIFICATE_INVALID))?;
            // the certificate protects the channel or the user token: it must be trusted
            let used = !policy.is_none()
                || self.config.identity.token_type() != opcua_rs_types::UserTokenType::Anonymous;
            if used {
                self.verify_server_certificate(&leaf, policy, &endpoint, url)?;
            }
            Some(leaf)
        };
        let own = self.identity_for(policy)?;
        let security = if policy.is_none() {
            ChannelSecurity::none()
        } else {
            let (cert, key) = own
                .clone()
                .ok_or_else(|| ClientError::Config("a client certificate is required (pki_dir)".into()))?;
            ChannelSecurity::new(policy, mode, cert, key)
        };
        let mut config = self.channel_config(url, security);
        // verified above; the channel pins it (byte comparison with the OPN response)
        config.server_certificate = server_certificate.clone().filter(|_| !policy.is_none());
        let channel = ClientChannel::connect(config).await?;
        Ok(ConnectedChannel {
            channel,
            endpoint,
            policy,
            mode,
            server_certificate,
            own,
        })
    }

    /// CreateSession + ActivateSession on a fresh channel.
    pub(crate) async fn create_and_activate(
        &self,
        c: &ConnectedChannel,
        url: &str,
    ) -> ClientResult<SessionData> {
        let client_nonce = random_bytes(32);
        let client_certificate = c.own.as_ref().map(|(c, _)| c.to_der()).unwrap_or_default();
        let request = CreateSessionRequest {
            request_header: self.session_header(NodeId::NULL, c.policy),
            client_description: ApplicationDescription {
                application_uri: self.config.application_uri.as_str().into(),
                product_uri: self.config.product_uri.as_str().into(),
                application_name: LocalizedText::text(self.config.application_name.as_str()),
                application_type: ApplicationType::Client,
                ..Default::default()
            },
            server_uri: c.endpoint.server.application_uri.clone(),
            endpoint_url: url.into(),
            session_name: self.config.session_name.as_str().into(),
            client_nonce: ByteString::from(client_nonce.clone()),
            client_certificate: if client_certificate.is_empty() {
                ByteString::null()
            } else {
                ByteString::from(client_certificate.clone())
            },
            requested_session_timeout: self.config.session_timeout.as_secs_f64() * 1000.0,
            max_response_message_size: 0,
        };
        let ServiceResponse::CreateSession(r) = check_response(c.channel.send(request.into()).await?)? else {
            return Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE));
        };
        let server_nonce = r.server_nonce.as_bytes().to_vec();
        if !c.policy.is_none() {
            if server_nonce.len() < crate::identity::MIN_SERVER_NONCE {
                return Err(ClientError::Status(StatusCode::BAD_NONCE_INVALID));
            }
            // the certificate in CreateSession must be the one of the endpoint
            let expected = c
                .server_certificate
                .as_ref()
                .ok_or(ClientError::Status(StatusCode::BAD_CERTIFICATE_INVALID))?;
            let chain = Certificate::chain_from_der(r.server_certificate.as_bytes())
                .map_err(|_| ClientError::Status(StatusCode::BAD_CERTIFICATE_INVALID))?;
            if chain.first().map(Certificate::as_der) != Some(expected.as_der()) {
                return Err(ClientError::Status(StatusCode::BAD_CERTIFICATE_INVALID));
            }
            verify_server_signature(
                c.policy,
                expected,
                &client_certificate,
                &client_nonce,
                &r.server_signature,
            )?;
            // the endpoint list must still offer what was selected, and nothing better when the
            // choice was free (downgrade protection)
            if let Some(eps) = r.server_endpoints.as_ref().filter(|e| !e.is_empty())
                && !is_confirmed(
                    eps,
                    self.config.security,
                    self.config.identity.token_type(),
                    (c.policy, c.mode),
                )
            {
                tracing::warn!("the endpoints announced by GetEndpoints are not those of the server");
                return Err(ClientError::Status(StatusCode::BAD_SECURITY_CHECKS_FAILED));
            }
        }
        let mut data = SessionData {
            session_id: r.session_id.clone(),
            authentication_token: r.authentication_token.clone(),
            server_nonce,
            server_key: server_ephemeral_key(c, &r.response_header.additional_header)?,
            revised_timeout_ms: r.revised_session_timeout,
        };
        match self.activate(c, &mut data).await {
            Ok(()) => Ok(data),
            Err(e) => {
                tracing::warn!(error = %e, "ActivateSession failed");
                Err(e)
            }
        }
    }

    /// ActivateSession (first activation or reactivation on a new channel). Updates the
    /// server nonce.
    pub(crate) async fn activate(&self, c: &ConnectedChannel, data: &mut SessionData) -> ClientResult<()> {
        let server_cert_der = c
            .server_certificate
            .as_ref()
            .map(|c| c.as_der())
            .unwrap_or_default();
        let client_signature = client_signature(
            c.policy,
            c.own.as_ref().map(|(_, k)| k.as_ref()),
            server_cert_der,
            &data.server_nonce,
        )?;
        let (token, token_signature) = build_identity_token(
            &self.config.identity,
            &TokenContext {
                endpoint: &c.endpoint,
                channel_mode: c.mode,
                server_certificate: c.server_certificate.as_ref(),
                server_nonce: &data.server_nonce,
                client_key: c.own.as_ref().map(|(_, k)| k.as_ref()),
                server_ephemeral_key: data.server_key.as_deref(),
                allow_insecure_password: self.config.allow_insecure_password,
            },
        )?;
        let request = ActivateSessionRequest {
            request_header: self.session_header(data.authentication_token.clone(), c.policy),
            client_signature,
            client_software_certificates: None,
            locale_ids: (!self.config.locale_ids.is_empty()).then(|| {
                self.config
                    .locale_ids
                    .iter()
                    .map(|l| UaString::from(l.as_str()))
                    .collect()
            }),
            user_identity_token: token,
            user_token_signature: token_signature,
        };
        let ServiceResponse::ActivateSession(r) = check_response(c.channel.send(request.into()).await?)?
        else {
            return Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE));
        };
        // a key is used once: without a new one, the next password token cannot be protected
        data.server_key = server_ephemeral_key(c, &r.response_header.additional_header)?;
        let nonce = r.server_nonce.as_bytes();
        if !c.policy.is_none() && nonce.len() < crate::identity::MIN_SERVER_NONCE {
            return Err(ClientError::Status(StatusCode::BAD_NONCE_INVALID));
        }
        if !nonce.is_empty() {
            data.server_nonce = nonce.to_vec();
        }
        Ok(())
    }
}

/// The ephemeral key of a CreateSession / ActivateSession response. It must be signed with
/// the server certificate; a server may give none (it is needed for passwords only).
fn server_ephemeral_key(c: &ConnectedChannel, header: &ExtensionObject) -> ClientResult<Option<Vec<u8>>> {
    if !c.policy.is_ecc() {
        return Ok(None);
    }
    match read_ecdh_key(header, &DecodingOptions::default()) {
        Some(EcdhKey::Key {
            public_key,
            signature,
        }) => {
            let cert = c
                .server_certificate
                .as_ref()
                .ok_or(ClientError::Status(StatusCode::BAD_CERTIFICATE_INVALID))?;
            verify_ephemeral_key(c.policy, cert, public_key.as_bytes(), signature.as_bytes())
                .map_err(|_| ClientError::Status(StatusCode::BAD_SECURITY_CHECKS_FAILED))?;
            Ok(public_key.into_inner())
        }
        Some(EcdhKey::Refused(status)) => {
            tracing::debug!(%status, "the server gives no ephemeral key");
            Ok(None)
        }
        None => Ok(None),
    }
}

/// Turns a `ServiceFault` or a bad `serviceResult` into [`ClientError::Status`].
pub(crate) fn check_response(response: ServiceResponse) -> ClientResult<ServiceResponse> {
    let status = response.service_result();
    if response.is_service_fault() || status.is_bad() {
        return Err(ClientError::Status(status));
    }
    Ok(response)
}
