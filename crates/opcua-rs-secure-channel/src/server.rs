//! Server side of secure channels.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use bytes::{Bytes, BytesMut};
use futures::StreamExt;
use opcua_rs_crypto::{
    Certificate, CertificateUsage, MessageSecurityMode, SecurityPolicy, SymmetricKeys, VerifyContext,
    random_nonce,
};
use opcua_rs_transport::{
    Chunk, ChunkAssembler, ChunkType, MessageType, PROTOCOL_VERSION, SECURE_MESSAGE_HEADER_SIZE, TcpCodec,
    next_chunk, send_error_and_close, server_handshake,
};
use opcua_rs_types::{
    ByteString, ChannelSecurityToken, DateTime, Decoder, DecodingOptions, NodeId, OpenSecureChannelRequest,
    OpenSecureChannelResponse, RequestHeader, ResponseHeader, SecurityTokenRequestType, ServiceFault,
    ServiceRequest, ServiceResponse, StatusCode, decode_from_slice,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter, ReadHalf};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::codec::FramedRead;
use tokio_util::sync::CancellationToken;

use crate::channel::{
    AsymmetricContext, COMMAND_QUEUE, RecvToken, SendLimits, WRITE_BUFFER, Writer, WriterCommand,
    assembler_limits, cancel_later, encode_response, encode_response_plain, protocol_error, reportable,
};
use crate::chunk::{
    AsymmetricSecurityHeader, open_asymmetric, open_symmetric, symmetric_max_body_size, symmetric_token_id,
};
use crate::config::{ChannelInfo, ServerChannelConfig};
use crate::sequence::{SequenceNumberGenerator, SequenceValidator};
use crate::{ChannelError, ChannelResult};

static NEXT_CHANNEL_ID: AtomicU32 = AtomicU32::new(1);

fn next_channel_id() -> u32 {
    loop {
        let id = NEXT_CHANNEL_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

fn status(code: StatusCode, msg: impl Into<String>) -> ChannelError {
    ChannelError::status(code, msg)
}

/// Converts the wire `MessageSecurityMode` of `opcua-rs-types` into the one of
/// `opcua-rs-crypto` used by this crate (`Invalid` gives `None`).
pub fn security_mode_from_wire(m: opcua_rs_types::MessageSecurityMode) -> Option<MessageSecurityMode> {
    u32::try_from(m.as_i32())
        .ok()
        .and_then(MessageSecurityMode::from_u32)
}

/// Converts the `MessageSecurityMode` of `opcua-rs-crypto` into the wire one of
/// `opcua-rs-types` (for `EndpointDescription`s).
pub fn security_mode_to_wire(m: MessageSecurityMode) -> opcua_rs_types::MessageSecurityMode {
    match m {
        MessageSecurityMode::None => opcua_rs_types::MessageSecurityMode::None,
        MessageSecurityMode::Sign => opcua_rs_types::MessageSecurityMode::Sign,
        MessageSecurityMode::SignAndEncrypt => opcua_rs_types::MessageSecurityMode::SignAndEncrypt,
    }
}

/// A request received on a server channel.
#[derive(Debug)]
pub struct IncomingRequest {
    /// Request id of the secure channel layer; pass it to [`ResponseSender::send`].
    pub request_id: u32,
    /// The decoded request.
    pub request: ServiceRequest,
}

/// An established server channel (after Hello / Acknowledge and OpenSecureChannel).
#[derive(Debug)]
pub struct ServerChannel {
    receiver: RequestReceiver,
    sender: ResponseSender,
}

impl ServerChannel {
    /// Description of the channel.
    pub fn info(&self) -> &ChannelInfo {
        self.sender.info()
    }

    /// Splits the channel into its receiving and sending halves.
    pub fn split(self) -> (RequestReceiver, ResponseSender) {
        (self.receiver, self.sender)
    }
}

/// Receiving half of a server channel.
#[derive(Debug)]
pub struct RequestReceiver {
    rx: mpsc::Receiver<ChannelResult<IncomingRequest>>,
}

impl RequestReceiver {
    /// Next request. `None` when the channel is closed (CloseSecureChannel, disconnection,
    /// [`ResponseSender::close`]). A fatal error is reported once as `Some(Err(..))` (the
    /// `ERR` message has already been sent to the client), then `None` follows.
    /// OpenSecureChannel renewals are handled internally.
    ///
    /// Requests are queued up to `max_pending_requests`; while the queue is full the channel
    /// stops reading from the socket.
    pub async fn recv(&mut self) -> Option<ChannelResult<IncomingRequest>> {
        self.rx.recv().await
    }
}

#[derive(Debug)]
struct ServerShared {
    info: ChannelInfo,
    cmd_tx: mpsc::Sender<WriterCommand>,
    limits: SendLimits,
    cancel: CancellationToken,
}

/// Sending half of a server channel. Cheap to clone; responses may be sent concurrently and
/// in any order, a single writer task serialises the chunks.
#[derive(Debug, Clone)]
pub struct ResponseSender {
    shared: Arc<ServerShared>,
}

impl ResponseSender {
    /// Sends the response to the request `request_id`.
    ///
    /// A response larger than the client accepts (MaxMessageSize / MaxChunkCount) is
    /// replaced by a `ServiceFault` with `BadResponseTooLarge`. Fails with
    /// [`ChannelError::Closed`] when the channel is closed.
    pub async fn send(&self, request_id: u32, response: ServiceResponse) -> ChannelResult<()> {
        if self.shared.cancel.is_cancelled() {
            return Err(ChannelError::Closed);
        }
        let mut body = encode_response(&response)?;
        if !self
            .shared
            .limits
            .accepts(body.len().saturating_sub(crate::chunk::SYMMETRIC_HEADROOM))
        {
            tracing::debug!(channel_id = self.shared.info.channel_id, "response too large");
            let fault = ServiceResponse::ServiceFault(Box::new(ServiceFault {
                response_header: ResponseHeader::for_handle(
                    response.request_handle(),
                    StatusCode::BAD_RESPONSE_TOO_LARGE,
                ),
            }));
            body = encode_response(&fault)?;
        }
        self.shared
            .cmd_tx
            .send(WriterCommand::Message {
                message_type: MessageType::Message,
                request_id,
                body,
            })
            .await
            .map_err(|_| ChannelError::Closed)
    }

    /// Description of the channel.
    pub fn info(&self) -> &ChannelInfo {
        &self.shared.info
    }

    /// `true` once the channel is closed.
    pub fn is_closed(&self) -> bool {
        self.shared.cancel.is_cancelled() || self.shared.cmd_tx.is_closed()
    }

    /// Closes the channel: with a bad `status` an `ERR` message is sent first. Responses
    /// already queued are written before closing. Waits (at most 5 s) for the socket to be
    /// flushed.
    pub async fn close(&self, status: StatusCode) {
        let (done_tx, done_rx) = oneshot::channel();
        let cmd = if status.is_good() {
            WriterCommand::Close { done: Some(done_tx) }
        } else {
            WriterCommand::Error {
                status,
                reason: "closed by the server".into(),
            }
        };
        if self.shared.cmd_tx.send(cmd).await.is_ok() {
            let _ = tokio::time::timeout(crate::channel::CLOSE_GRACE, done_rx).await;
        }
        self.shared.cancel.cancel();
    }
}

/// Accepts a secure channel on a freshly accepted TCP connection: Hello / Acknowledge then
/// the first OpenSecureChannel (both within `config.hello_timeout`).
///
/// On failure the client gets an `ERR` message with the status code (for instance
/// `BadSecurityPolicyRejected`, `BadCertificateUntrusted`, `BadSecurityChecksFailed`,
/// `BadTimeout`) and the connection is closed.
pub async fn accept(
    stream: tokio::net::TcpStream,
    config: Arc<ServerChannelConfig>,
) -> ChannelResult<ServerChannel> {
    let remote_addr = stream.peer_addr().ok();
    let _ = stream.set_nodelay(true);
    accept_stream(stream, remote_addr, config).await
}

/// Same as [`accept`] over any async byte stream (tests, TLS tunnels...).
pub async fn accept_stream<S>(
    stream: S,
    remote_addr: Option<SocketAddr>,
    config: Arc<ServerChannelConfig>,
) -> ChannelResult<ServerChannel>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let deadline = Instant::now() + config.hello_timeout;
    let (r, w) = tokio::io::split(stream);
    let mut framed = FramedRead::with_capacity(r, TcpCodec::default(), 8192);
    let mut out = BufWriter::with_capacity(WRITE_BUFFER, w);
    let (hello, negotiated) =
        server_handshake(&mut framed, &mut out, &config.limits, config.hello_timeout).await?;

    let first = match tokio::time::timeout_at(deadline, open_first(&mut framed, &config)).await {
        Ok(r) => r,
        Err(_) => Err(ChannelError::Timeout),
    };
    let first = match first {
        Ok(f) => f,
        Err(e) => {
            tracing::debug!(error = %e, ?remote_addr, "OpenSecureChannel rejected");
            if let Some((code, reason)) = reportable(&e) {
                send_error_and_close(&mut out, code, &reason).await;
            }
            return Err(e);
        }
    };
    let FirstOpen {
        policy,
        mode,
        remote_certificate,
        request_id,
        request,
        seq: recv_seq,
    } = first;

    let channel_id = next_channel_id();
    let token_id = 1;
    let revised_lifetime = config.revise_lifetime(request.requested_lifetime);
    let server_nonce = random_nonce(policy);
    let client_nonce = request.client_nonce.as_bytes();
    let recv_keys = policy.derive_keys(&server_nonce, client_nonce);
    let send_keys = policy.derive_keys(client_nonce, &server_nonce);
    let response = open_response(
        &request.request_header,
        channel_id,
        token_id,
        revised_lifetime,
        server_nonce,
    );

    let asym = Arc::new(AsymmetricContext {
        policy,
        own_certificate: config.certificate.clone(),
        own_key: config.private_key.clone(),
        remote_certificate: remote_certificate.clone(),
    });
    let mut send_seq = SequenceNumberGenerator::new();
    let chunk_size = negotiated.send_buffer_size as usize;
    let write = async {
        let body = encode_response_plain(&response)?;
        let chunk = asym.seal(channel_id, send_seq.next(), request_id, &body, chunk_size)?;
        out.write_all(&chunk).await?;
        out.flush().await?;
        Ok::<(), ChannelError>(())
    };
    match tokio::time::timeout_at(deadline, write).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            if let Some((code, reason)) = reportable(&e) {
                send_error_and_close(&mut out, code, &reason).await;
            }
            return Err(e);
        }
        Err(_) => return Err(ChannelError::Timeout),
    }
    tracing::debug!(channel_id, %policy, ?mode, ?remote_addr, "secure channel opened");

    let info = ChannelInfo {
        channel_id,
        policy,
        mode,
        remote_certificate,
        endpoint_url: hello.endpoint_url,
        remote_addr,
        negotiated_limits: negotiated,
    };
    let cancel = CancellationToken::new();
    let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_QUEUE);
    let (req_tx, req_rx) = mpsc::channel(config.max_pending_requests.max(1));
    let writer = Writer {
        out,
        channel_id,
        policy,
        mode,
        token_id,
        keys: send_keys,
        seq: send_seq,
        chunk_size,
        max_body: symmetric_max_body_size(policy, mode, chunk_size).max(1),
        asym: asym.clone(),
        scratch: BytesMut::new(),
    };
    tokio::spawn(writer.run(cmd_rx, cancel.clone()));
    let reader = ServerReader {
        assembler: ChunkAssembler::new(assembler_limits(&negotiated, &config.decoding)),
        framed,
        config: config.clone(),
        channel_id,
        policy,
        mode,
        asym,
        seq: recv_seq,
        current: RecvToken::new(token_id, recv_keys, revised_lifetime),
        previous: None,
        pending_send: None,
        req_tx,
        cmd_tx: cmd_tx.clone(),
        cancel: cancel.clone(),
    };
    tokio::spawn(reader.run());
    Ok(ServerChannel {
        receiver: RequestReceiver { rx: req_rx },
        sender: ResponseSender {
            shared: Arc::new(ServerShared {
                limits: SendLimits::new(policy, mode, &negotiated, &config.limits),
                info,
                cmd_tx,
                cancel,
            }),
        },
    })
}

fn open_response(
    request_header: &RequestHeader,
    channel_id: u32,
    token_id: u32,
    revised_lifetime: u32,
    server_nonce: Vec<u8>,
) -> ServiceResponse {
    ServiceResponse::OpenSecureChannel(Box::new(OpenSecureChannelResponse {
        response_header: ResponseHeader::new(request_header, StatusCode::GOOD),
        server_protocol_version: PROTOCOL_VERSION,
        security_token: ChannelSecurityToken {
            channel_id,
            token_id,
            created_at: DateTime::now(),
            revised_lifetime,
        },
        server_nonce: ByteString::from(server_nonce),
    }))
}

struct FirstOpen {
    policy: SecurityPolicy,
    mode: MessageSecurityMode,
    remote_certificate: Option<Certificate>,
    request_id: u32,
    request: OpenSecureChannelRequest,
    seq: SequenceValidator,
}

fn decode_open_request(body: &[u8], decoding: &DecodingOptions) -> ChannelResult<OpenSecureChannelRequest> {
    match decode_from_slice::<ServiceRequest>(body, decoding)? {
        ServiceRequest::OpenSecureChannel(r) => Ok(*r),
        other => Err(protocol_error(format!(
            "{} in an OpenSecureChannel message",
            other.type_name()
        ))),
    }
}

fn check_nonce(policy: SecurityPolicy, nonce: &ByteString) -> ChannelResult<()> {
    if !policy.is_none() && nonce.as_bytes().len() != policy.nonce_length() {
        return Err(status(
            StatusCode::BAD_NONCE_INVALID,
            "invalid client nonce length",
        ));
    }
    Ok(())
}

async fn open_first<R: AsyncRead + Unpin>(
    framed: &mut FramedRead<R, TcpCodec>,
    config: &ServerChannelConfig,
) -> ChannelResult<FirstOpen> {
    let chunk = next_chunk(framed).await?;
    if chunk.header.message_type != MessageType::OpenSecureChannel
        || chunk.header.chunk_type != ChunkType::Final
    {
        return Err(protocol_error("expected an OpenSecureChannel request"));
    }
    let (header, header_len) =
        AsymmetricSecurityHeader::decode(chunk.data.get(SECURE_MESSAGE_HEADER_SIZE..).unwrap_or_default())?;
    let policy = SecurityPolicy::from_uri(&header.security_policy_uri).ok_or_else(|| {
        status(
            StatusCode::BAD_SECURITY_POLICY_REJECTED,
            "unsupported security policy",
        )
    })?;
    if !config.allowed.iter().any(|(p, _)| *p == policy) {
        return Err(status(
            StatusCode::BAD_SECURITY_POLICY_REJECTED,
            format!("security policy {policy} not allowed"),
        ));
    }
    let mut remote_certificate = None;
    if !policy.is_none() {
        let own = config.certificate.as_ref().ok_or_else(|| {
            status(
                StatusCode::BAD_SECURITY_POLICY_REJECTED,
                "server has no certificate",
            )
        })?;
        if config.private_key.is_none() {
            return Err(status(
                StatusCode::BAD_SECURITY_POLICY_REJECTED,
                "server has no private key",
            ));
        }
        if header.receiver_certificate_thumbprint.as_deref() != Some(&own.thumbprint()[..]) {
            return Err(status(
                StatusCode::BAD_SECURITY_CHECKS_FAILED,
                "receiver certificate thumbprint does not match the server certificate",
            ));
        }
        let der = header.sender_certificate.as_deref().ok_or_else(|| {
            status(
                StatusCode::BAD_SECURITY_CHECKS_FAILED,
                "missing client certificate",
            )
        })?;
        let mut chain = Certificate::chain_from_der(der)?.into_iter();
        let leaf = chain
            .next()
            .ok_or_else(|| status(StatusCode::BAD_CERTIFICATE_INVALID, "empty client certificate"))?;
        let pki = config.certificate_manager.as_ref().ok_or_else(|| {
            status(
                StatusCode::BAD_SECURITY_CHECKS_FAILED,
                "no certificate manager configured to verify client certificates",
            )
        })?;
        let ctx = VerifyContext {
            security_policy: Some(policy),
            usage: Some(CertificateUsage::Client),
            chain: chain.collect(),
            ..Default::default()
        };
        pki.verify(&leaf, &ctx)?;
        remote_certificate = Some(leaf);
    }
    let opened = open_asymmetric(
        chunk.data,
        SECURE_MESSAGE_HEADER_SIZE + header_len,
        policy,
        config.private_key.as_deref(),
        remote_certificate.as_ref(),
    )?;
    let mut seq = SequenceValidator::new();
    seq.check(opened.sequence_number)?;
    let request = decode_open_request(&opened.body, &config.decoding)?;
    if request.request_type != SecurityTokenRequestType::Issue {
        return Err(status(
            StatusCode::BAD_REQUEST_TYPE_INVALID,
            "expected an Issue request",
        ));
    }
    let mode = security_mode_from_wire(request.security_mode)
        .ok_or_else(|| status(StatusCode::BAD_SECURITY_MODE_REJECTED, "invalid security mode"))?;
    if policy.is_none() != (mode == MessageSecurityMode::None) || !config.allowed.contains(&(policy, mode)) {
        return Err(status(
            StatusCode::BAD_SECURITY_MODE_REJECTED,
            format!("security mode {mode:?} not allowed with {policy}"),
        ));
    }
    check_nonce(policy, &request.client_nonce)?;
    Ok(FirstOpen {
        policy,
        mode,
        remote_certificate,
        request_id: opened.request_id,
        request,
        seq,
    })
}

fn decode_request_header(body: &[u8], decoding: &DecodingOptions) -> Option<RequestHeader> {
    let mut dec = Decoder::new(body, decoding);
    dec.decode::<NodeId>().ok()?;
    dec.decode::<RequestHeader>().ok()
}

enum TokenSlot {
    Current,
    Previous,
}

struct ServerReader<S> {
    framed: FramedRead<ReadHalf<S>, TcpCodec>,
    config: Arc<ServerChannelConfig>,
    channel_id: u32,
    policy: SecurityPolicy,
    mode: MessageSecurityMode,
    asym: Arc<AsymmetricContext>,
    seq: SequenceValidator,
    assembler: ChunkAssembler,
    current: RecvToken,
    previous: Option<RecvToken>,
    /// Sending keys of the renewed token, installed in the writer when the client starts
    /// using it.
    pending_send: Option<(u32, SymmetricKeys)>,
    req_tx: mpsc::Sender<ChannelResult<IncomingRequest>>,
    cmd_tx: mpsc::Sender<WriterCommand>,
    cancel: CancellationToken,
}

impl<S: AsyncRead + Send + 'static> ServerReader<S> {
    async fn run(mut self) {
        let result = self.read_loop().await;
        let cmd = match &result {
            Err(e) => match reportable(e) {
                Some((status, reason)) => WriterCommand::Error { status, reason },
                None => WriterCommand::Close { done: None },
            },
            Ok(()) => WriterCommand::Close { done: None },
        };
        if let Err(e) = result {
            tracing::debug!(channel_id = self.channel_id, error = %e, "secure channel closed on error");
            let _ = self.req_tx.try_send(Err(e));
        } else {
            tracing::debug!(channel_id = self.channel_id, "secure channel closed");
        }
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), self.cmd_tx.send(cmd)).await;
        cancel_later(self.cancel.clone());
    }

    async fn read_loop(&mut self) -> ChannelResult<()> {
        loop {
            let token_end = self.current.expires();
            let previous_end = self.previous.as_ref().map(RecvToken::expires);
            let next = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return Ok(()),
                // the RequestReceiver was dropped: nobody will process requests
                _ = self.req_tx.closed() => return Ok(()),
                _ = tokio::time::sleep_until(token_end) => {
                    return Err(status(StatusCode::BAD_SECURE_CHANNEL_TOKEN_UNKNOWN, "security token expired"));
                }
                _ = tokio::time::sleep_until(previous_end.unwrap_or(token_end)), if previous_end.is_some() => {
                    self.activate_new_token().await?;
                    continue;
                }
                c = self.framed.next() => c,
            };
            let chunk = match next {
                None => return Ok(()),
                Some(c) => c?,
            };
            let keep_going = match chunk.header.message_type {
                MessageType::Message | MessageType::CloseSecureChannel => self.on_symmetric(chunk).await?,
                MessageType::OpenSecureChannel => {
                    self.on_renew(chunk).await?;
                    true
                }
                other => return Err(protocol_error(format!("unexpected {other:?} message"))),
            };
            if !keep_going {
                return Ok(());
            }
        }
    }

    async fn activate_new_token(&mut self) -> ChannelResult<()> {
        self.previous = None;
        if let Some((token_id, keys)) = self.pending_send.take() {
            self.cmd_tx
                .send(WriterCommand::InstallToken { token_id, keys })
                .await
                .map_err(|_| ChannelError::Closed)?;
        }
        Ok(())
    }

    fn select_token(&self, token_id: u32) -> ChannelResult<TokenSlot> {
        if token_id == self.current.id {
            return Ok(TokenSlot::Current);
        }
        match &self.previous {
            Some(p) if p.id == token_id && Instant::now() <= p.expires() => Ok(TokenSlot::Previous),
            _ => Err(status(
                StatusCode::BAD_SECURE_CHANNEL_TOKEN_UNKNOWN,
                format!("unknown or expired security token {token_id}"),
            )),
        }
    }

    fn check_channel_id(&self, chunk: &Chunk) -> ChannelResult<()> {
        if chunk.secure_channel_id() != Some(self.channel_id) {
            return Err(status(
                StatusCode::BAD_TCP_SECURE_CHANNEL_UNKNOWN,
                "wrong secure channel id",
            ));
        }
        Ok(())
    }

    /// Handles a `MSG` / `CLO` chunk; returns `false` when the channel must close.
    async fn on_symmetric(&mut self, chunk: Chunk) -> ChannelResult<bool> {
        self.check_channel_id(&chunk)?;
        let token_id = symmetric_token_id(&chunk.data).ok_or_else(|| protocol_error("chunk too short"))?;
        let slot = self.select_token(token_id)?;
        let first_with_new_token = matches!(slot, TokenSlot::Current) && self.previous.is_some();
        let keys = match slot {
            TokenSlot::Current => &self.current.keys,
            TokenSlot::Previous => match &self.previous {
                Some(p) => &p.keys,
                None => &self.current.keys,
            },
        };
        let header = chunk.header;
        let opened = open_symmetric(chunk.data, self.policy, self.mode, keys)?;
        self.seq.check(opened.sequence_number)?;
        if first_with_new_token {
            // the client uses the renewed token: switch too and forget the old one
            self.activate_new_token().await?;
        }
        if header.message_type == MessageType::CloseSecureChannel {
            tracing::debug!(channel_id = self.channel_id, "CloseSecureChannel received");
            return Ok(false);
        }
        let Some(body) = self
            .assembler
            .push(opened.request_id, header.chunk_type, opened.body)?
        else {
            return Ok(true);
        };
        self.dispatch(opened.request_id, body).await
    }

    async fn dispatch(&mut self, request_id: u32, body: Bytes) -> ChannelResult<bool> {
        match decode_from_slice::<ServiceRequest>(&body, &self.config.decoding) {
            Ok(ServiceRequest::OpenSecureChannel(_) | ServiceRequest::CloseSecureChannel(_)) => {
                Err(protocol_error("secure channel service in a MSG message"))
            }
            Ok(request) => {
                let item = Ok(IncomingRequest { request_id, request });
                tokio::select! {
                    r = self.req_tx.send(item) => Ok(r.is_ok()),
                    _ = self.cancel.cancelled() => Ok(false),
                }
            }
            Err(e) => {
                let code = e.status_code();
                let Some(header) = decode_request_header(&body, &self.config.decoding) else {
                    return Err(e.into());
                };
                tracing::debug!(channel_id = self.channel_id, %code, "request rejected with a ServiceFault");
                let fault = ServiceResponse::fault(&header, code);
                let body = encode_response(&fault)?;
                self.cmd_tx
                    .send(WriterCommand::Message {
                        message_type: MessageType::Message,
                        request_id,
                        body,
                    })
                    .await
                    .map_err(|_| ChannelError::Closed)?;
                Ok(true)
            }
        }
    }

    async fn on_renew(&mut self, chunk: Chunk) -> ChannelResult<()> {
        self.check_channel_id(&chunk)?;
        if chunk.header.chunk_type != ChunkType::Final {
            return Err(protocol_error(
                "chunked OpenSecureChannel requests are not supported",
            ));
        }
        let (header, header_len) = AsymmetricSecurityHeader::decode(
            chunk.data.get(SECURE_MESSAGE_HEADER_SIZE..).unwrap_or_default(),
        )?;
        if header.security_policy_uri != self.policy.uri() {
            return Err(status(
                StatusCode::BAD_SECURITY_POLICY_REJECTED,
                "security policy changed on renewal",
            ));
        }
        if !self.policy.is_none() {
            let same_cert = match (&header.sender_certificate, &self.asym.remote_certificate) {
                (Some(der), Some(cert)) => der.get(..cert.as_der().len()) == Some(cert.as_der()),
                _ => false,
            };
            let own_thumbprint = self.asym.own_certificate.as_ref().map(|c| c.thumbprint());
            if !same_cert
                || header.receiver_certificate_thumbprint.as_deref()
                    != own_thumbprint.as_ref().map(|t| &t[..])
            {
                return Err(status(
                    StatusCode::BAD_SECURITY_CHECKS_FAILED,
                    "certificates changed on renewal",
                ));
            }
        }
        let opened = open_asymmetric(
            chunk.data,
            SECURE_MESSAGE_HEADER_SIZE + header_len,
            self.policy,
            self.asym.own_key.as_deref(),
            self.asym.remote_certificate.as_ref(),
        )?;
        self.seq.check(opened.sequence_number)?;
        let request = decode_open_request(&opened.body, &self.config.decoding)?;
        if request.request_type != SecurityTokenRequestType::Renew {
            return Err(status(
                StatusCode::BAD_REQUEST_TYPE_INVALID,
                "expected a Renew request",
            ));
        }
        if security_mode_from_wire(request.security_mode) != Some(self.mode) {
            return Err(status(
                StatusCode::BAD_SECURITY_MODE_REJECTED,
                "security mode changed on renewal",
            ));
        }
        check_nonce(self.policy, &request.client_nonce)?;
        let token_id = match self.current.id.wrapping_add(1) {
            0 => 1,
            id => id,
        };
        let revised = self.config.revise_lifetime(request.requested_lifetime);
        let server_nonce = random_nonce(self.policy);
        let client_nonce = request.client_nonce.as_bytes();
        let recv_keys = self.policy.derive_keys(&server_nonce, client_nonce);
        let send_keys = self.policy.derive_keys(client_nonce, &server_nonce);
        let old = std::mem::replace(&mut self.current, RecvToken::new(token_id, recv_keys, revised));
        self.previous = Some(old);
        self.pending_send = Some((token_id, send_keys));
        tracing::debug!(
            channel_id = self.channel_id,
            token_id,
            revised,
            "security token renewed"
        );
        let response = open_response(
            &request.request_header,
            self.channel_id,
            token_id,
            revised,
            server_nonce,
        );
        let body = encode_response_plain(&response)?;
        self.cmd_tx
            .send(WriterCommand::Open {
                request_id: opened.request_id,
                body,
            })
            .await
            .map_err(|_| ChannelError::Closed)
    }
}
