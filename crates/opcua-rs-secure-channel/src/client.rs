//! Client side of secure channels.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures::StreamExt;
use opcua_rs_crypto::zeroize::Zeroizing;
use opcua_rs_crypto::{Certificate, CertificateUsage, MessageSecurityMode, SecurityPolicy, VerifyContext};
use opcua_rs_transport::{
    Chunk, ChunkAssembler, ChunkType, ErrorMessage, MessageType, PROTOCOL_VERSION,
    SECURE_MESSAGE_HEADER_SIZE, TcpCodec, client_handshake, next_chunk, parse_endpoint_url,
};
use opcua_rs_types::{
    ByteString, CloseSecureChannelRequest, DecodingOptions, MemoryReservation, NodeId,
    OpenSecureChannelRequest, OpenSecureChannelResponse, RequestHeader, SecurityTokenRequestType,
    ServiceRequest, ServiceResponse, StatusCode, decode_from_slice,
};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter, ReadHalf};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::codec::FramedRead;
use tokio_util::sync::CancellationToken;

use crate::channel::{
    AsymmetricContext, COMMAND_QUEUE, ClientNonce, RecvToken, SendLimits, WRITE_BUFFER, Writer,
    WriterCommand, assembler_limits, encode_request, encode_request_plain, protocol_error, take_nonce,
};
use crate::chunk::{
    AsymmetricSecurityHeader, SYMMETRIC_HEADROOM, open_asymmetric_zeroizing, open_symmetric,
    symmetric_max_body_size, symmetric_token_id,
};
use crate::config::{ChannelInfo, ClientChannelConfig};
use crate::sequence::{SequenceNumberGenerator, SequenceValidator};
use crate::server::security_mode_to_wire;
use crate::{ChannelError, ChannelResult, fault_to_error};

type Reply = oneshot::Sender<ChannelResult<ServiceResponse>>;

fn status(code: StatusCode, msg: impl Into<String>) -> ChannelError {
    ChannelError::status(code, msg)
}

struct PendingRenew {
    request_id: u32,
    client_nonce: ClientNonce,
}

struct ClientShared {
    info: ChannelInfo,
    config: ClientChannelConfig,
    cmd_tx: mpsc::Sender<WriterCommand>,
    pending: Mutex<HashMap<u32, Reply>>,
    renew: Mutex<Option<PendingRenew>>,
    next_request_id: AtomicU32,
    next_handle: AtomicU32,
    connected: AtomicBool,
    close_reason: Mutex<Option<(StatusCode, String)>>,
    limits: SendLimits,
    cancel: CancellationToken,
}

impl ClientShared {
    fn next_request_id(&self) -> u32 {
        loop {
            let id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    fn next_handle(&self) -> u32 {
        loop {
            let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    fn closed_error(&self) -> ChannelError {
        match &*self.close_reason.lock() {
            Some((code, reason)) => ChannelError::Status(*code, reason.clone()),
            None => ChannelError::Closed,
        }
    }

    /// Marks the channel closed, records why and fails every pending request.
    fn shutdown(&self, error: Option<&ChannelError>) {
        if let Some(e) = error.filter(|e| !matches!(e, ChannelError::Closed)) {
            let mut reason = self.close_reason.lock();
            if reason.is_none() {
                *reason = Some((e.status_code(), e.to_string()));
            }
        }
        self.connected.store(false, Ordering::SeqCst);
        let drained: Vec<Reply> = self.pending.lock().drain().map(|(_, v)| v).collect();
        for reply in drained {
            let _ = reply.send(Err(self.closed_error()));
        }
        self.cancel.cancel();
    }

    fn complete(&self, request_id: u32, result: ChannelResult<ServiceResponse>) {
        let reply = self.pending.lock().remove(&request_id);
        match reply {
            Some(r) => {
                let _ = r.send(result);
            }
            None => tracing::debug!(request_id, "response for an unknown or timed out request"),
        }
    }

    async fn request(
        &self,
        request_id: u32,
        cmd: WriterCommand,
        timeout: Duration,
    ) -> ChannelResult<ServiceResponse> {
        let (tx, rx) = oneshot::channel();
        self.pending.lock().insert(request_id, tx);
        let _guard = PendingGuard {
            shared: self,
            request_id,
        };
        if !self.connected.load(Ordering::SeqCst) {
            return Err(self.closed_error());
        }
        if self.cmd_tx.send(cmd).await.is_err() {
            return Err(self.closed_error());
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err(self.closed_error()),
            Err(_) => Err(ChannelError::Timeout),
        }
    }
}

/// Removes the pending entry when the request completes, times out or is cancelled.
struct PendingGuard<'a> {
    shared: &'a ClientShared,
    request_id: u32,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.shared.pending.lock().remove(&self.request_id);
    }
}

struct Handle {
    shared: Arc<ClientShared>,
}

impl Drop for Handle {
    fn drop(&mut self) {
        // last clone dropped: close the socket
        let _ = self.shared.cmd_tx.try_send(WriterCommand::Close { done: None });
        self.shared.shutdown(None);
    }
}

/// Client secure channel. Cheap to clone (`Arc` inside), `Send + Sync`; requests may be sent
/// concurrently from several tasks. The channel is closed when [`close`](Self::close) is
/// called or the last clone is dropped.
#[derive(Clone)]
pub struct ClientChannel {
    handle: Arc<Handle>,
}

impl std::fmt::Debug for ClientChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientChannel")
            .field("info", &self.handle.shared.info)
            .field("connected", &self.is_connected())
            .finish()
    }
}

impl ClientChannel {
    /// Connects to `config.endpoint_url`, performs Hello / Acknowledge and opens the secure
    /// channel, all within `config.connect_timeout`. The token is then renewed
    /// automatically at 75 % of its lifetime.
    pub async fn connect(config: ClientChannelConfig) -> ChannelResult<ClientChannel> {
        let address = parse_endpoint_url(&config.endpoint_url)?;
        let stream = tokio::time::timeout(
            config.connect_timeout,
            tokio::net::TcpStream::connect((address.host.as_str(), address.port)),
        )
        .await
        .map_err(|_| ChannelError::Timeout)??;
        let _ = stream.set_nodelay(true);
        let remote_addr = stream.peer_addr().ok();
        Self::connect_stream(stream, remote_addr, config).await
    }

    /// Same as [`connect`](Self::connect) over an already connected byte stream.
    pub async fn connect_stream<S>(
        stream: S,
        remote_addr: Option<SocketAddr>,
        config: ClientChannelConfig,
    ) -> ChannelResult<ClientChannel>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let timeout = config.connect_timeout;
        tokio::time::timeout(timeout, open(stream, remote_addr, config))
            .await
            .map_err(|_| ChannelError::Timeout)?
    }

    /// Sends a request and waits for its response (matched by request id).
    ///
    /// The timeout is `config.request_timeout`, or the request's `timeoutHint` when larger.
    /// A `ServiceFault` is returned as `Ok(ServiceResponse::ServiceFault(..))`, see
    /// [`send_checked`](Self::send_checked). Request headers are left untouched.
    pub async fn send(&self, request: ServiceRequest) -> ChannelResult<ServiceResponse> {
        let shared = &self.handle.shared;
        if !shared.connected.load(Ordering::SeqCst) {
            return Err(shared.closed_error());
        }
        let body = encode_request(&request)?;
        if !shared
            .limits
            .accepts(body.len().saturating_sub(SYMMETRIC_HEADROOM))
        {
            return Err(status(
                StatusCode::BAD_REQUEST_TOO_LARGE,
                format!("{} exceeds the server limits", request.type_name()),
            ));
        }
        let hint = Duration::from_millis(u64::from(request.request_header().timeout_hint));
        let timeout = shared.config.request_timeout.max(hint);
        let request_id = shared.next_request_id();
        let cmd = WriterCommand::Message {
            message_type: MessageType::Message,
            request_id,
            body,
            reservation: MemoryReservation::none(),
        };
        shared.request(request_id, cmd, timeout).await
    }

    /// Like [`send`](Self::send) but a `ServiceFault` becomes
    /// `Err(ChannelError::Status(service_result, ..))`.
    pub async fn send_checked(&self, request: ServiceRequest) -> ChannelResult<ServiceResponse> {
        fault_to_error(self.send(request).await?)
    }

    /// Description of the channel.
    pub fn info(&self) -> ChannelInfo {
        self.handle.shared.info.clone()
    }

    /// `false` once the channel is closed or broken.
    pub fn is_connected(&self) -> bool {
        self.handle.shared.connected.load(Ordering::SeqCst)
    }

    /// Why the channel closed, if it closed on an error (for instance an `ERR` message from
    /// the server).
    pub fn close_reason(&self) -> Option<(StatusCode, String)> {
        self.handle.shared.close_reason.lock().clone()
    }

    /// Sends CloseSecureChannel and closes the connection. Pending requests fail with
    /// [`ChannelError::Closed`].
    pub async fn close(&self) {
        let shared = &self.handle.shared;
        if !shared.connected.swap(false, Ordering::SeqCst) {
            return;
        }
        let request = ServiceRequest::CloseSecureChannel(Box::new(CloseSecureChannelRequest {
            request_header: RequestHeader::new(NodeId::NULL, shared.next_handle(), 0),
        }));
        if let Ok(body) = encode_request(&request) {
            let _ = shared
                .cmd_tx
                .send(WriterCommand::Message {
                    message_type: MessageType::CloseSecureChannel,
                    request_id: shared.next_request_id(),
                    body,
                    reservation: MemoryReservation::none(),
                })
                .await;
        }
        let (done_tx, done_rx) = oneshot::channel();
        if shared
            .cmd_tx
            .send(WriterCommand::Close { done: Some(done_tx) })
            .await
            .is_ok()
        {
            let _ = tokio::time::timeout(Duration::from_secs(2), done_rx).await;
        }
        shared.shutdown(None);
    }
}

/// Encodes an OpenSecureChannel request (zeroizing buffer) and zeroizes the nonce copy of
/// the request.
fn encode_open_request(
    config: &ClientChannelConfig,
    request_type: SecurityTokenRequestType,
    handle: u32,
    client_nonce: &[u8],
) -> ChannelResult<Zeroizing<Vec<u8>>> {
    let request = open_request(config, request_type, handle, client_nonce);
    let body = encode_request_plain(&request);
    if let ServiceRequest::OpenSecureChannel(mut r) = request {
        drop(take_nonce(std::mem::take(&mut r.client_nonce)));
    }
    body
}

fn open_request(
    config: &ClientChannelConfig,
    request_type: SecurityTokenRequestType,
    handle: u32,
    client_nonce: &[u8],
) -> ServiceRequest {
    let timeout_ms = u32::try_from(config.request_timeout.as_millis()).unwrap_or(u32::MAX);
    ServiceRequest::OpenSecureChannel(Box::new(OpenSecureChannelRequest {
        request_header: RequestHeader::new(NodeId::NULL, handle, timeout_ms),
        client_protocol_version: PROTOCOL_VERSION,
        request_type,
        security_mode: security_mode_to_wire(config.security.mode),
        client_nonce: ByteString::from(client_nonce.to_vec()),
        requested_lifetime: u32::try_from(config.requested_lifetime.as_millis()).unwrap_or(u32::MAX),
    }))
}

/// Checks the security configuration and verifies the server certificate.
fn check_security(config: &ClientChannelConfig) -> ChannelResult<Option<Certificate>> {
    let sec = &config.security;
    if sec.policy.is_none() != (sec.mode == MessageSecurityMode::None) {
        return Err(status(
            StatusCode::BAD_SECURITY_MODE_REJECTED,
            "mode None requires policy None and vice versa",
        ));
    }
    if sec.policy.is_none() {
        return Ok(None);
    }
    let (Some(cert), Some(key)) = (&sec.certificate, &sec.private_key) else {
        return Err(status(
            StatusCode::BAD_CONFIGURATION_ERROR,
            "a client certificate and private key are required for a secure channel",
        ));
    };
    if sec.policy.check_certificate(cert).is_err() || sec.policy.check_private_key(key).is_err() {
        return Err(status(
            StatusCode::BAD_CONFIGURATION_ERROR,
            format!(
                "the client certificate is not usable with {} (it needs a key of type {})",
                sec.policy,
                sec.policy
                    .key_type()
                    .map_or_else(|| "none".to_owned(), |k| k.to_string())
            ),
        ));
    }
    if !key.matches_certificate(cert) {
        return Err(status(
            StatusCode::BAD_CONFIGURATION_ERROR,
            "the private key does not match the client certificate",
        ));
    }
    let server = config.server_certificate.clone().ok_or_else(|| {
        status(
            StatusCode::BAD_CONFIGURATION_ERROR,
            "the server certificate is required for a secure channel",
        )
    })?;
    if let Some(pki) = &config.certificate_manager {
        let host_name = if config.verify_server_host_name {
            Some(parse_endpoint_url(&config.endpoint_url)?.host)
        } else {
            None
        };
        let ctx = VerifyContext {
            security_policy: Some(sec.policy),
            host_name,
            usage: Some(CertificateUsage::Server),
            ..Default::default()
        };
        pki.verify(&server, &ctx)?;
    } else {
        sec.policy.check_certificate(&server)?;
    }
    Ok(Some(server))
}

/// Checks the asymmetric header of an OpenSecureChannel response.
fn check_response_header(
    header: &AsymmetricSecurityHeader,
    policy: SecurityPolicy,
    asym: &AsymmetricContext,
) -> ChannelResult<()> {
    if header.security_policy_uri != policy.uri() {
        return Err(status(
            StatusCode::BAD_SECURITY_POLICY_REJECTED,
            "server answered with another security policy",
        ));
    }
    if policy.is_none() {
        return Ok(());
    }
    let same_cert = match (&header.sender_certificate, &asym.remote_certificate) {
        (Some(der), Some(cert)) => der.get(..cert.as_der().len()) == Some(cert.as_der()),
        _ => false,
    };
    if !same_cert {
        return Err(status(
            StatusCode::BAD_CERTIFICATE_INVALID,
            "the server certificate differs from the expected one",
        ));
    }
    let own = asym.own_certificate.as_ref().map(|c| c.thumbprint());
    if header.receiver_certificate_thumbprint.as_deref() != own.as_ref().map(|t| &t[..]) {
        return Err(status(
            StatusCode::BAD_SECURITY_CHECKS_FAILED,
            "receiver thumbprint does not match the client certificate",
        ));
    }
    Ok(())
}

/// Opens and decodes an OpenSecureChannel response chunk; the server nonce is taken out of
/// the response into a zeroizing buffer (empty for other responses).
fn read_open_response(
    chunk: Chunk,
    asym: &AsymmetricContext,
    seq: &mut SequenceValidator,
    decoding: &DecodingOptions,
) -> ChannelResult<(u32, ServiceResponse, Zeroizing<Vec<u8>>)> {
    if chunk.header.chunk_type != ChunkType::Final {
        return Err(protocol_error(
            "chunked OpenSecureChannel responses are not supported",
        ));
    }
    let (header, header_len) =
        AsymmetricSecurityHeader::decode(chunk.data.get(SECURE_MESSAGE_HEADER_SIZE..).unwrap_or_default())?;
    check_response_header(&header, asym.policy, asym)?;
    let opened = open_asymmetric_zeroizing(
        chunk.data,
        SECURE_MESSAGE_HEADER_SIZE + header_len,
        asym.policy,
        asym.own_key.as_deref(),
        asym.remote_certificate.as_ref(),
    )?;
    seq.check(opened.sequence_number)?;
    let mut response = decode_from_slice::<ServiceResponse>(&opened.body, decoding)?;
    let nonce = match &mut response {
        ServiceResponse::OpenSecureChannel(r) => take_nonce(std::mem::take(&mut r.server_nonce)),
        _ => Zeroizing::new(Vec::new()),
    };
    Ok((opened.request_id, response, nonce))
}

fn into_open_response(
    response: ServiceResponse,
    policy: SecurityPolicy,
    server_nonce: &[u8],
) -> ChannelResult<Box<OpenSecureChannelResponse>> {
    let response = match fault_to_error(response)? {
        ServiceResponse::OpenSecureChannel(r) => r,
        other => {
            return Err(protocol_error(format!(
                "{} in an OpenSecureChannel message",
                other.type_name()
            )));
        }
    };
    let result = response.response_header.service_result;
    if result.is_bad() {
        return Err(status(result, "OpenSecureChannel failed"));
    }
    if !policy.is_none() && server_nonce.len() != policy.nonce_length() {
        return Err(status(
            StatusCode::BAD_NONCE_INVALID,
            "invalid server nonce length",
        ));
    }
    if response.security_token.channel_id == 0 {
        return Err(status(
            StatusCode::BAD_SECURE_CHANNEL_ID_INVALID,
            "server assigned channel id 0",
        ));
    }
    Ok(response)
}

async fn open<S>(
    stream: S,
    remote_addr: Option<SocketAddr>,
    config: ClientChannelConfig,
) -> ChannelResult<ClientChannel>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let server_certificate = check_security(&config)?;
    let policy = config.security.policy;
    let mode = config.security.mode;
    let (r, w) = tokio::io::split(stream);
    let mut framed = FramedRead::with_capacity(r, TcpCodec::default(), 8192);
    let mut out = BufWriter::with_capacity(WRITE_BUFFER, w);
    let negotiated = client_handshake(
        &mut framed,
        &mut out,
        &config.limits,
        &config.endpoint_url,
        config.connect_timeout,
    )
    .await?;
    let asym = Arc::new(AsymmetricContext {
        policy,
        own_certificate: config.security.certificate.clone(),
        own_key: config.security.private_key.clone(),
        remote_certificate: server_certificate.clone(),
    });
    let chunk_size = negotiated.send_buffer_size as usize;

    // OpenSecureChannel (Issue)
    let client_nonce = ClientNonce::new(policy)?;
    let body = encode_open_request(&config, SecurityTokenRequestType::Issue, 1, &client_nonce.nonce)?;
    let mut send_seq = SequenceNumberGenerator::for_policy(policy);
    let request_id = 1;
    let chunk = asym.seal(0, send_seq.next(), request_id, &body, chunk_size)?;
    drop(body);
    out.write_all(&chunk).await?;
    out.flush().await?;
    let chunk = next_chunk(&mut framed).await?;
    let mut recv_seq = SequenceValidator::for_policy(policy);
    let header_channel_id = chunk.secure_channel_id();
    let (response_id, response, server_nonce) = match chunk.header.message_type {
        MessageType::OpenSecureChannel => read_open_response(chunk, &asym, &mut recv_seq, &config.decoding)?,
        MessageType::Error => return Err(ErrorMessage::decode(chunk.body())?.into_error().into()),
        other => return Err(protocol_error(format!("unexpected {other:?} message"))),
    };
    if response_id != request_id {
        return Err(protocol_error(
            "OpenSecureChannel response with another request id",
        ));
    }
    let response = into_open_response(response, policy, &server_nonce)?;
    let token = &response.security_token;
    if header_channel_id != Some(token.channel_id) {
        return Err(status(
            StatusCode::BAD_SECURE_CHANNEL_ID_INVALID,
            "the message and the security token have different channel ids",
        ));
    }
    let (send_keys, recv_keys) = client_nonce.keys(policy, mode, &server_nonce)?;
    drop((client_nonce, server_nonce));
    let channel_id = token.channel_id;
    tracing::debug!(channel_id, %policy, ?mode, lifetime = token.revised_lifetime, "secure channel opened");

    let info = ChannelInfo {
        channel_id,
        policy,
        mode,
        remote_certificate: server_certificate,
        endpoint_url: config.endpoint_url.clone(),
        remote_addr,
        negotiated_limits: negotiated,
    };
    let cancel = CancellationToken::new();
    let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_QUEUE);
    let writer = Writer {
        out,
        channel_id,
        policy,
        mode,
        token_id: token.token_id,
        keys: send_keys,
        seq: send_seq,
        chunk_size,
        max_body: symmetric_max_body_size(policy, mode, chunk_size).max(1),
        asym: asym.clone(),
        scratch: BytesMut::new(),
    };
    tokio::spawn(writer.run(cmd_rx, cancel.clone()));
    let shared = Arc::new(ClientShared {
        limits: SendLimits::new(policy, mode, &negotiated, &config.limits),
        info,
        config,
        cmd_tx,
        pending: Mutex::new(HashMap::new()),
        renew: Mutex::new(None),
        next_request_id: AtomicU32::new(2),
        next_handle: AtomicU32::new(2),
        connected: AtomicBool::new(true),
        close_reason: Mutex::new(None),
        cancel: cancel.clone(),
    });
    let reader = ClientReader {
        assembler: ChunkAssembler::new(assembler_limits(&negotiated, &shared.config.decoding)),
        framed,
        shared: shared.clone(),
        channel_id,
        policy,
        mode,
        asym,
        seq: recv_seq,
        current: RecvToken::new(token.token_id, recv_keys, token.revised_lifetime),
        previous: None,
    };
    tokio::spawn(reader.run());
    tokio::spawn(renew_loop(
        Arc::downgrade(&shared),
        Duration::from_millis(u64::from(token.revised_lifetime)),
        cancel,
    ));
    Ok(ClientChannel {
        handle: Arc::new(Handle { shared }),
    })
}

/// Shortest delay between two renewals: a server revising the lifetime to 0 (or a few ms)
/// must not make the client renew in a tight loop (one RSA operation pair per renewal).
const MIN_RENEWAL_DELAY: Duration = Duration::from_secs(1);

/// 75 % of the token lifetime, at least [`MIN_RENEWAL_DELAY`].
fn renewal_delay(lifetime: Duration) -> Duration {
    (lifetime * 3 / 4).max(MIN_RENEWAL_DELAY)
}

/// Renews the security token at 75 % of its lifetime.
async fn renew_loop(
    shared: std::sync::Weak<ClientShared>,
    mut lifetime: Duration,
    cancel: CancellationToken,
) {
    loop {
        let wait = renewal_delay(lifetime);
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(wait) => {}
        }
        let Some(shared) = shared.upgrade() else { return };
        match renew_once(&shared).await {
            Ok(new_lifetime) => lifetime = new_lifetime,
            Err(e) => {
                if !cancel.is_cancelled() {
                    tracing::warn!(channel_id = shared.info.channel_id, error = %e, "security token renewal failed");
                    let _ = shared.cmd_tx.try_send(WriterCommand::Close { done: None });
                    shared.shutdown(Some(&e));
                }
                return;
            }
        }
    }
}

async fn renew_once(shared: &ClientShared) -> ChannelResult<Duration> {
    let policy = shared.info.policy;
    let client_nonce = ClientNonce::new(policy)?;
    let request_id = shared.next_request_id();
    let body = encode_open_request(
        &shared.config,
        SecurityTokenRequestType::Renew,
        shared.next_handle(),
        &client_nonce.nonce,
    )?;
    *shared.renew.lock() = Some(PendingRenew {
        request_id,
        client_nonce,
    });
    let response = shared
        .request(
            request_id,
            WriterCommand::Open { request_id, body },
            shared.config.request_timeout,
        )
        .await?;
    // already checked by the reader (into_open_response) before it completed the request
    let response = match fault_to_error(response)? {
        ServiceResponse::OpenSecureChannel(r) => r,
        other => {
            return Err(protocol_error(format!(
                "{} in an OpenSecureChannel message",
                other.type_name()
            )));
        }
    };
    Ok(Duration::from_millis(u64::from(
        response.security_token.revised_lifetime,
    )))
}

struct ClientReader<S> {
    framed: FramedRead<ReadHalf<S>, TcpCodec>,
    shared: Arc<ClientShared>,
    channel_id: u32,
    policy: SecurityPolicy,
    mode: MessageSecurityMode,
    asym: Arc<AsymmetricContext>,
    seq: SequenceValidator,
    assembler: ChunkAssembler,
    current: RecvToken,
    previous: Option<RecvToken>,
}

impl<S: AsyncRead + Send + 'static> ClientReader<S> {
    async fn run(mut self) {
        let result = self.read_loop().await;
        let error = result.err();
        if let Some(e) = &error {
            tracing::debug!(channel_id = self.channel_id, error = %e, "client channel closed on error");
        }
        let _ = self.shared.cmd_tx.try_send(WriterCommand::Close { done: None });
        self.shared.shutdown(error.as_ref());
    }

    async fn read_loop(&mut self) -> ChannelResult<()> {
        let cancel = self.shared.cancel.clone();
        loop {
            let next = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Ok(()),
                c = self.framed.next() => c,
            };
            let chunk = match next {
                None => return Err(ChannelError::Closed),
                Some(c) => c?,
            };
            match chunk.header.message_type {
                MessageType::Message => self.on_message(chunk)?,
                MessageType::OpenSecureChannel => self.on_renew_response(chunk).await?,
                MessageType::Error => {
                    let e = ErrorMessage::decode(chunk.body())?;
                    tracing::debug!(channel_id = self.channel_id, status = %e.error, reason = %e.reason, "ERR received");
                    return Err(ChannelError::Status(e.error, e.reason));
                }
                MessageType::CloseSecureChannel => return Err(ChannelError::Closed),
                other => return Err(protocol_error(format!("unexpected {other:?} message"))),
            }
        }
    }

    /// End of the current token. A lifetime shorter than the delay between two renewals does not
    /// count: the client could not follow it.
    fn current_end(&self) -> Instant {
        let shortest = self.current.created + 2 * MIN_RENEWAL_DELAY;
        self.current.expires_with_grace().max(shortest)
    }

    fn on_message(&mut self, chunk: Chunk) -> ChannelResult<()> {
        if chunk.secure_channel_id() != Some(self.channel_id) {
            return Err(status(
                StatusCode::BAD_TCP_SECURE_CHANNEL_UNKNOWN,
                "wrong secure channel id",
            ));
        }
        let token_id = symmetric_token_id(&chunk.data).ok_or_else(|| protocol_error("chunk too short"))?;
        let keys = if token_id == self.current.id && Instant::now() <= self.current_end() {
            &self.current.keys
        } else {
            match &self.previous {
                Some(p) if p.id == token_id && Instant::now() <= p.expires_with_grace() => &p.keys,
                _ => {
                    return Err(status(
                        StatusCode::BAD_SECURE_CHANNEL_TOKEN_UNKNOWN,
                        format!("unknown or expired security token {token_id}"),
                    ));
                }
            }
        };
        let chunk_type = chunk.header.chunk_type;
        let opened = open_symmetric(chunk.data, self.policy, self.mode, keys)?;
        self.seq.check(opened.sequence_number)?;
        let request_id = opened.request_id;
        if chunk_type == ChunkType::Abort {
            self.assembler.abort(request_id);
            let e = ErrorMessage::decode(&opened.body)
                .map(ErrorMessage::into_error)
                .unwrap_or_else(|e| e);
            self.shared.complete(request_id, Err(e.into()));
            return Ok(());
        }
        let body: Bytes = match self.assembler.push(request_id, chunk_type, opened.body)? {
            Some(b) => b,
            None => return Ok(()),
        };
        let result = decode_from_slice::<ServiceResponse>(&body, &self.shared.config.decoding)
            .map_err(ChannelError::from);
        self.shared.complete(request_id, result);
        Ok(())
    }

    async fn on_renew_response(&mut self, chunk: Chunk) -> ChannelResult<()> {
        if chunk.secure_channel_id() != Some(self.channel_id) {
            return Err(status(
                StatusCode::BAD_TCP_SECURE_CHANNEL_UNKNOWN,
                "wrong secure channel id",
            ));
        }
        let (request_id, response, server_nonce) =
            read_open_response(chunk, &self.asym, &mut self.seq, &self.shared.config.decoding)?;
        let renew = self.shared.renew.lock().take();
        let Some(renew) = renew.filter(|r| r.request_id == request_id) else {
            return Err(status(
                StatusCode::BAD_SECURITY_CHECKS_FAILED,
                "unexpected OpenSecureChannel response",
            ));
        };
        let open = match into_open_response(response.clone(), self.policy, &server_nonce) {
            Ok(r) => r,
            Err(e) => {
                self.shared.complete(request_id, Err(e.duplicate()));
                return Err(e);
            }
        };
        let token = &open.security_token;
        if token.channel_id != self.channel_id {
            return Err(status(
                StatusCode::BAD_SECURE_CHANNEL_ID_INVALID,
                "channel id changed on renewal",
            ));
        }
        let (send_keys, recv_keys) = renew.client_nonce.keys(self.policy, self.mode, &server_nonce)?;
        drop((renew, server_nonce));
        let old = std::mem::replace(
            &mut self.current,
            RecvToken::new(token.token_id, recv_keys, token.revised_lifetime),
        );
        self.previous = Some(old);
        tracing::debug!(
            channel_id = self.channel_id,
            token_id = token.token_id,
            "security token renewed"
        );
        self.shared
            .cmd_tx
            .send(WriterCommand::InstallToken {
                token_id: token.token_id,
                keys: send_keys,
            })
            .await
            .map_err(|_| ChannelError::Closed)?;
        self.shared.complete(request_id, Ok(response));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression (security review): a revised lifetime of 0 made the client renew in a
    /// tight loop.
    #[test]
    fn renewal_delay_has_a_floor() {
        assert_eq!(renewal_delay(Duration::ZERO), MIN_RENEWAL_DELAY);
        assert_eq!(renewal_delay(Duration::from_millis(10)), MIN_RENEWAL_DELAY);
        assert_eq!(
            renewal_delay(Duration::from_secs(10)),
            Duration::from_millis(7500)
        );
    }
}
