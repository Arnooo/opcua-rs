//! Server side of secure channels.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use bytes::{Bytes, BytesMut};
use futures::StreamExt;
use opcua_rs_crypto::zeroize::Zeroizing;
use opcua_rs_crypto::{
    Certificate, CertificateUsage, MessageSecurityMode, PrivateKey, SecurityPolicy, SymmetricKeys,
    VerifyContext,
};
use opcua_rs_transport::{
    Chunk, ChunkAssembler, ChunkType, MessageType, PROTOCOL_VERSION, SECURE_MESSAGE_HEADER_SIZE, TcpCodec,
    next_chunk, send_error_and_close, server_handshake,
};
use opcua_rs_types::{
    ByteString, ChannelSecurityToken, DateTime, Decoder, DecodingOptions, EncodingError, MemoryBudget,
    MemoryReservation, NodeId, OpenSecureChannelRequest, OpenSecureChannelResponse, RequestHeader, Reserved,
    ResponseHeader, SecurityTokenRequestType, ServiceFault, ServiceRequest, ServiceResponse, StatusCode,
    decode_from_slice, decode_reserved,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter, ReadHalf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_util::codec::FramedRead;
use tokio_util::sync::CancellationToken;

use crate::channel::{
    AsymmetricContext, COMMAND_QUEUE, RecvToken, SendLimits, WRITE_BUFFER, Writer, WriterCommand,
    assembler_limits, cancel_later, encode_response, encode_response_plain, protocol_error, reportable,
    server_keys, take_nonce,
};
use crate::chunk::{
    AsymmetricSecurityHeader, open_asymmetric_zeroizing, open_symmetric, symmetric_max_body_size,
    symmetric_token_id,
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
    /// Memory reserved for the request from the
    /// [`MemoryBudget`](opcua_rs_types::MemoryBudget) of
    /// [`ServerChannelConfig::decoding`] (empty without budget): keep it until the response
    /// has been sent.
    pub reservation: MemoryReservation,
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
    /// `true` while a session is bound to the channel (A-01 idle-channel timeout).
    bound_tx: watch::Sender<bool>,
    local_certificate: Option<Arc<Certificate>>,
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
        self.send_reserved(request_id, response, MemoryReservation::none())
            .await
    }

    /// [`send`](Self::send) of a response accounted for in a memory budget: `reservation` is
    /// released once the response is written to the socket, which a slow client may delay.
    pub async fn send_reserved(
        &self,
        request_id: u32,
        response: ServiceResponse,
        reservation: MemoryReservation,
    ) -> ChannelResult<()> {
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
        drop(response);
        self.shared
            .cmd_tx
            .send(WriterCommand::Message {
                message_type: MessageType::Message,
                request_id,
                body,
                reservation,
            })
            .await
            .map_err(|_| ChannelError::Closed)
    }

    /// Description of the channel.
    pub fn info(&self) -> &ChannelInfo {
        &self.shared.info
    }

    /// The own certificate this channel was opened with (chosen per policy, see
    /// [`ServerChannelConfig::identity_for`]); `None` for policy None. CreateSession must
    /// return this certificate and sign with its key.
    pub fn local_certificate(&self) -> Option<&Arc<Certificate>> {
        self.shared.local_certificate.as_ref()
    }

    /// Tells the channel that a session is now bound to it (after a successful
    /// ActivateSession): the [`session_bind_timeout`](ServerChannelConfig::session_bind_timeout)
    /// no longer applies.
    pub fn mark_session_bound(&self) {
        self.set_session_bound(true);
    }

    /// Binds (`true`) or unbinds (`false`, e.g. the last session of the channel was closed or
    /// moved to another channel) a session. Unbinding restarts the
    /// [`session_bind_timeout`](ServerChannelConfig::session_bind_timeout).
    pub fn set_session_bound(&self, bound: bool) {
        self.shared.bound_tx.send_if_modified(|b| {
            let changed = *b != bound;
            *b = bound;
            changed
        });
    }

    /// `true` while a session is bound (see [`mark_session_bound`](Self::mark_session_bound)).
    pub fn is_session_bound(&self) -> bool {
        *self.shared.bound_tx.borrow()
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
                done: Some(done_tx),
            }
        };
        // a peer that does not read keeps the queue of the writer full: the time to queue the
        // command counts too
        let _ = tokio::time::timeout(crate::channel::CLOSE_GRACE, async {
            if self.shared.cmd_tx.send(cmd).await.is_ok() {
                let _ = done_rx.await;
            }
        })
        .await;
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
        own,
        request_id,
        request,
        client_nonce,
        seq: recv_seq,
    } = first;

    let channel_id = next_channel_id();
    let token_id = 1;
    let revised_lifetime = config.revise_lifetime(request.requested_lifetime);
    let keys = server_keys(policy, mode, &client_nonce);
    let (server_nonce, recv_keys, send_keys) = match keys {
        Ok(k) => k,
        Err(e) => {
            if let Some((code, reason)) = reportable(&e) {
                send_error_and_close(&mut out, code, &reason).await;
            }
            return Err(e);
        }
    };
    let response = open_response(
        &request.request_header,
        channel_id,
        token_id,
        revised_lifetime,
        &server_nonce,
    );
    drop(server_nonce);

    let (own_certificate, own_key) = own.unzip();
    let asym = Arc::new(AsymmetricContext {
        policy,
        own_certificate: own_certificate.clone(),
        own_key,
        remote_certificate: remote_certificate.clone(),
    });
    let mut send_seq = SequenceNumberGenerator::for_policy(policy);
    let chunk_size = negotiated.send_buffer_size as usize;
    let write = async {
        let body = encode_response_plain(&response)?;
        scrub_open_response(response);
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
    let (bound_tx, bound_rx) = watch::channel(false);
    let now = Instant::now();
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
        bound_rx,
        bound_watch_open: true,
        unbound_since: now,
        last_activity: now,
        buffered: MemoryReservation::none(),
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
                bound_tx,
                local_certificate: own_certificate,
            }),
        },
    })
}

fn open_response(
    request_header: &RequestHeader,
    channel_id: u32,
    token_id: u32,
    revised_lifetime: u32,
    server_nonce: &[u8],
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
        server_nonce: ByteString::from(server_nonce.to_vec()),
    }))
}

/// Zeroizes the server nonce of an encoded OpenSecureChannel response.
fn scrub_open_response(response: ServiceResponse) {
    if let ServiceResponse::OpenSecureChannel(mut r) = response {
        drop(take_nonce(std::mem::take(&mut r.server_nonce)));
    }
}

/// Own identity of a channel.
type Identity = (Arc<Certificate>, Arc<PrivateKey>);

struct FirstOpen {
    policy: SecurityPolicy,
    mode: MessageSecurityMode,
    remote_certificate: Option<Certificate>,
    own: Option<Identity>,
    request_id: u32,
    request: OpenSecureChannelRequest,
    /// The client nonce, taken out of `request`.
    client_nonce: Zeroizing<Vec<u8>>,
    seq: SequenceValidator,
}

/// Decodes an OpenSecureChannel request and takes its client nonce into a zeroizing buffer.
fn decode_open_request(
    body: &[u8],
    decoding: &DecodingOptions,
) -> ChannelResult<(OpenSecureChannelRequest, Zeroizing<Vec<u8>>)> {
    match decode_from_slice::<ServiceRequest>(body, decoding)? {
        ServiceRequest::OpenSecureChannel(mut r) => {
            let nonce = take_nonce(std::mem::take(&mut r.client_nonce));
            Ok((*r, nonce))
        }
        other => Err(protocol_error(format!(
            "{} in an OpenSecureChannel message",
            other.type_name()
        ))),
    }
}

fn check_nonce(policy: SecurityPolicy, nonce: &[u8]) -> ChannelResult<()> {
    if !policy.is_none() && nonce.len() != policy.nonce_length() {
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
    if chunk.secure_channel_id() != Some(0) {
        return Err(status(
            StatusCode::BAD_SECURE_CHANNEL_ID_INVALID,
            "the channel id of an Issue request must be 0",
        ));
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
    let mut identity: Option<Identity> = None;
    if !policy.is_none() {
        let (own, own_key) = config.identity_for(policy).ok_or_else(|| {
            status(
                StatusCode::BAD_SECURITY_POLICY_REJECTED,
                format!("server has no certificate and private key for {policy}"),
            )
        })?;
        identity = Some((own.clone(), own_key.clone()));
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
    let opened = open_asymmetric_zeroizing(
        chunk.data,
        SECURE_MESSAGE_HEADER_SIZE + header_len,
        policy,
        identity.as_ref().map(|(_, k)| &**k),
        remote_certificate.as_ref(),
    )?;
    let mut seq = SequenceValidator::for_policy(policy);
    seq.check(opened.sequence_number)?;
    let (request, client_nonce) = decode_open_request(&opened.body, &config.decoding)?;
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
    check_nonce(policy, &client_nonce)?;
    Ok(FirstOpen {
        policy,
        mode,
        remote_certificate,
        own: identity,
        request_id: opened.request_id,
        request,
        client_nonce,
        seq,
    })
}

fn decode_request_header(body: &[u8], decoding: &DecodingOptions) -> Option<RequestHeader> {
    // a header is small: it must be readable to answer when the memory budget is exhausted
    let decoding = DecodingOptions {
        memory_budget: None,
        ..decoding.clone()
    };
    let mut dec = Decoder::new(body, &decoding);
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
    /// Session bound flag set through the `ResponseSender`.
    bound_rx: watch::Receiver<bool>,
    /// `false` once every `ResponseSender` is gone (the flag cannot change anymore).
    bound_watch_open: bool,
    /// Start of the current period without a bound session.
    unbound_since: Instant,
    /// Reception of the last chunk.
    last_activity: Instant,
    /// Bytes of the partially received messages, reserved from the global memory budget.
    buffered: MemoryReservation,
}

impl<S: AsyncRead + Send + 'static> ServerReader<S> {
    async fn run(mut self) {
        let result = self.read_loop().await;
        let cmd = match &result {
            Err(e) => match reportable(e) {
                Some((status, reason)) => WriterCommand::Error {
                    status,
                    reason,
                    done: None,
                },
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
            let bind_end = match self.config.session_bind_timeout {
                Some(t) if !*self.bound_rx.borrow() => Some(self.unbound_since + t),
                _ => None,
            };
            let idle_end = self.config.idle_timeout.map(|t| self.last_activity + t);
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
                _ = tokio::time::sleep_until(bind_end.unwrap_or(token_end)), if bind_end.is_some() => {
                    tracing::debug!(channel_id = self.channel_id, "no session bound in time: closing the channel");
                    return Err(status(StatusCode::BAD_TIMEOUT, "no session activated on the secure channel in time"));
                }
                _ = tokio::time::sleep_until(idle_end.unwrap_or(token_end)), if idle_end.is_some() => {
                    tracing::debug!(channel_id = self.channel_id, "idle channel: closing");
                    return Err(status(StatusCode::BAD_TIMEOUT, "secure channel idle"));
                }
                changed = self.bound_rx.changed(), if self.bound_watch_open => {
                    if changed.is_err() {
                        self.bound_watch_open = false;
                    } else if !*self.bound_rx.borrow_and_update() {
                        self.unbound_since = Instant::now();
                    }
                    continue;
                }
                c = self.framed.next() => c,
            };
            let chunk = match next {
                None => return Ok(()),
                Some(c) => c?,
            };
            self.last_activity = Instant::now();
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
            self.reserve_buffered()?;
            return Ok(true);
        };
        self.dispatch(opened.request_id, body).await
    }

    /// Accounts for the chunks buffered by the assembler in the global memory budget: many
    /// connections each sending most of a large message must not exceed it.
    fn reserve_buffered(&mut self) -> ChannelResult<()> {
        let bytes = self.assembler.buffered_bytes();
        let held = self.buffered.bytes();
        if bytes == 0 {
            self.buffered = MemoryReservation::none();
        } else if bytes > held
            && let Some(budget) = &self.config.decoding.memory_budget
        {
            let more = budget.try_reserve(bytes - held).map_err(|_| {
                status(
                    StatusCode::BAD_TCP_NOT_ENOUGH_RESOURCES,
                    "memory budget exhausted",
                )
            })?;
            self.buffered.merge(more);
        }
        Ok(())
    }

    async fn dispatch(&mut self, request_id: u32, body: Bytes) -> ChannelResult<bool> {
        // the reassembled message is accounted for by its own reservation
        self.reserve_buffered()?;
        let decoded =
            decode_reserved::<ServiceRequest>(&body, &self.config.decoding).map(Reserved::into_parts);
        let fault_header = match &decoded {
            Err(_) => decode_request_header(&body, &self.config.decoding),
            Ok(_) => None,
        };
        if self.mode == MessageSecurityMode::SignAndEncrypt {
            // the decrypted request may hold secrets (passwords of user tokens): wipe it once
            // decoded (single-chunk messages decrypted in place, or reassembled ones)
            if let Ok(mut plain) = body.try_into_mut() {
                opcua_rs_crypto::zeroize::Zeroize::zeroize(&mut plain[..]);
            }
        }
        match decoded {
            Ok((ServiceRequest::OpenSecureChannel(_) | ServiceRequest::CloseSecureChannel(_), _)) => {
                Err(protocol_error("secure channel service in a MSG message"))
            }
            Ok((request, reservation)) => {
                let item = Ok(IncomingRequest {
                    request_id,
                    request,
                    reservation,
                });
                tokio::select! {
                    r = self.req_tx.send(item) => Ok(r.is_ok()),
                    _ = self.cancel.cancelled() => Ok(false),
                }
            }
            Err(e) => {
                let code = match &e {
                    // transient: the client may retry later, or with a smaller request
                    EncodingError::LimitExceeded { what, .. } if *what == MemoryBudget::LIMIT_NAME => {
                        StatusCode::BAD_OUT_OF_MEMORY
                    }
                    _ => e.status_code(),
                };
                let Some(header) = fault_header else {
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
                        reservation: MemoryReservation::none(),
                    })
                    .await
                    .map_err(|_| ChannelError::Closed)?;
                Ok(true)
            }
        }
    }

    /// The client certificate may have expired, or been revoked or removed from the trust list since
    /// the channel was opened: it is checked again at each renewal (OPC 10000-4 §5.5.2).
    fn check_client_certificate(&self, sender: Option<&[u8]>) -> ChannelResult<()> {
        let (Some(leaf), Some(pki)) = (&self.asym.remote_certificate, &self.config.certificate_manager)
        else {
            return Ok(()); // policy None: a secure channel is never opened without them
        };
        let chain = Certificate::chain_from_der(sender.unwrap_or_default())?;
        let ctx = VerifyContext {
            security_policy: Some(self.policy),
            usage: Some(CertificateUsage::Client),
            chain: chain.into_iter().skip(1).collect(),
            ..Default::default()
        };
        Ok(pki.verify(leaf, &ctx)?)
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
        let opened = open_asymmetric_zeroizing(
            chunk.data,
            SECURE_MESSAGE_HEADER_SIZE + header_len,
            self.policy,
            self.asym.own_key.as_deref(),
            self.asym.remote_certificate.as_ref(),
        )?;
        self.seq.check(opened.sequence_number)?;
        let (request, client_nonce) = decode_open_request(&opened.body, &self.config.decoding)?;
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
        check_nonce(self.policy, &client_nonce)?;
        self.check_client_certificate(header.sender_certificate.as_deref())?;
        let token_id = match self.current.id.wrapping_add(1) {
            0 => 1,
            id => id,
        };
        let revised = self.config.revise_lifetime(request.requested_lifetime);
        let (server_nonce, recv_keys, send_keys) = server_keys(self.policy, self.mode, &client_nonce)?;
        // renewed again before the client used the last token: it has forgotten the one before, which
        // must not be used to send any more
        if self.pending_send.is_some() {
            self.activate_new_token().await?;
        }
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
            &server_nonce,
        );
        drop(server_nonce);
        let body = encode_response_plain(&response)?;
        scrub_open_response(response);
        self.cmd_tx
            .send(WriterCommand::Open {
                request_id: opened.request_id,
                body,
            })
            .await
            .map_err(|_| ChannelError::Closed)
    }
}
