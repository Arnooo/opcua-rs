//! Internals shared by the client and server channels: the writer task, token bookkeeping
//! and message encoding.

use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use opcua_rs_crypto::zeroize::Zeroizing;
use opcua_rs_crypto::{
    Certificate, EphemeralKey, MessageSecurityMode, PrivateKey, SecurityPolicy, SymmetricKeys, random_bytes,
};
use opcua_rs_transport::{
    AssemblerLimits, ChunkType, ErrorMessage, MessageType, NegotiatedLimits, TransportLimits,
};
use opcua_rs_types::{DecodingOptions, MemoryReservation, ServiceRequest, ServiceResponse, StatusCode};
use tokio::io::{AsyncWrite, AsyncWriteExt, BufWriter};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::chunk::{
    AsymmetricSeal, ChunkInfo, SYMMETRIC_HEADROOM, seal_asymmetric, seal_symmetric, symmetric_max_body_size,
};
use crate::sequence::SequenceNumberGenerator;
use crate::{ChannelError, ChannelResult};

/// Capacity of the writer command queue.
pub(crate) const COMMAND_QUEUE: usize = 256;
/// Size of the socket write buffer.
pub(crate) const WRITE_BUFFER: usize = 64 * 1024;
/// Time given to the writer to flush pending chunks when the channel closes.
pub(crate) const CLOSE_GRACE: Duration = Duration::from_secs(5);
/// Extra room reserved after a body for padding and signature.
const TRAILER_ROOM: usize = 64;

/// Commands processed in order by the writer task.
pub(crate) enum WriterCommand {
    /// A symmetric message (`MSG` or `CLO`); `body` starts with [`SYMMETRIC_HEADROOM`]
    /// reserved bytes.
    Message {
        message_type: MessageType,
        request_id: u32,
        body: BytesMut,
        /// Memory of the body, released once it is written.
        reservation: MemoryReservation,
    },
    /// An OpenSecureChannel message (asymmetric, single chunk); the body holds a nonce.
    Open {
        request_id: u32,
        body: Zeroizing<Vec<u8>>,
    },
    /// Switch the sending token.
    InstallToken { token_id: u32, keys: SymmetricKeys },
    /// Send `ERR` and stop.
    Error {
        status: StatusCode,
        reason: String,
        done: Option<oneshot::Sender<()>>,
    },
    /// Flush and stop.
    Close { done: Option<oneshot::Sender<()>> },
}

/// Long-lived asymmetric material of a channel (for OpenSecureChannel renewals).
#[derive(Debug)]
pub(crate) struct AsymmetricContext {
    pub policy: SecurityPolicy,
    pub own_certificate: Option<Arc<Certificate>>,
    pub own_key: Option<Arc<PrivateKey>>,
    pub remote_certificate: Option<Certificate>,
}

impl AsymmetricContext {
    pub(crate) fn seal(
        &self,
        channel_id: u32,
        sequence_number: u32,
        request_id: u32,
        body: &[u8],
        max_chunk_size: usize,
    ) -> ChannelResult<BytesMut> {
        seal_asymmetric(
            &AsymmetricSeal {
                channel_id,
                sequence_number,
                request_id,
                policy: self.policy,
                sender_certificate: self.own_certificate.as_deref(),
                sender_key: self.own_key.as_deref(),
                receiver_certificate: self.remote_certificate.as_ref(),
            },
            body,
            max_chunk_size,
        )
    }
}

/// Limits applied before queuing a message for sending.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SendLimits {
    pub max_body: usize,
    pub max_message: usize,
    pub max_chunks: usize,
}

impl SendLimits {
    pub(crate) fn new(
        policy: SecurityPolicy,
        mode: MessageSecurityMode,
        negotiated: &NegotiatedLimits,
        own: &TransportLimits,
    ) -> Self {
        let max_message = if negotiated.send_max_message_size != 0 {
            negotiated.send_max_message_size
        } else {
            own.max_message_size
        };
        Self {
            max_body: symmetric_max_body_size(policy, mode, negotiated.send_buffer_size as usize).max(1),
            max_message: max_message as usize,
            max_chunks: negotiated.send_max_chunk_count as usize,
        }
    }

    /// `true` when a body of `len` bytes can be sent.
    pub(crate) fn accepts(&self, len: usize) -> bool {
        (self.max_message == 0 || len <= self.max_message)
            && (self.max_chunks == 0 || len.div_ceil(self.max_body).max(1) <= self.max_chunks)
    }
}

/// Receive-side reassembly limits.
pub(crate) fn assembler_limits(negotiated: &NegotiatedLimits, decoding: &DecodingOptions) -> AssemblerLimits {
    let own = negotiated.receive_max_message_size as usize;
    let max_message_size = match (own, decoding.max_message_size) {
        (0, d) => d,
        (o, 0) => o,
        (o, d) => o.min(d),
    };
    AssemblerLimits {
        max_message_size,
        max_chunk_count: negotiated.receive_max_chunk_count as usize,
        ..AssemblerLimits::default()
    }
}

fn with_headroom(len: usize) -> BytesMut {
    let mut buf = BytesMut::with_capacity(SYMMETRIC_HEADROOM + len + TRAILER_ROOM);
    buf.put_bytes(0, SYMMETRIC_HEADROOM);
    buf
}

/// Encodes a request (type id + body) after the chunk headroom.
pub(crate) fn encode_request(request: &ServiceRequest) -> ChannelResult<BytesMut> {
    let mut buf = with_headroom(request.byte_len_with_type_id());
    request.encode_with_type_id(&mut buf)?;
    Ok(buf)
}

/// Encodes a response (type id + body) after the chunk headroom.
pub(crate) fn encode_response(response: &ServiceResponse) -> ChannelResult<BytesMut> {
    let mut buf = with_headroom(response.byte_len_with_type_id());
    response.encode_with_type_id(&mut buf)?;
    Ok(buf)
}

/// Encodes a request without headroom (OpenSecureChannel) into a zeroizing buffer (it holds
/// the client nonce).
pub(crate) fn encode_request_plain(request: &ServiceRequest) -> ChannelResult<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(request.byte_len_with_type_id()));
    request.encode_with_type_id(&mut *buf)?;
    Ok(buf)
}

/// Encodes a response without headroom (OpenSecureChannel) into a zeroizing buffer (it holds
/// the server nonce).
pub(crate) fn encode_response_plain(response: &ServiceResponse) -> ChannelResult<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(response.byte_len_with_type_id()));
    response.encode_with_type_id(&mut *buf)?;
    Ok(buf)
}

/// Takes the bytes of a decoded nonce into a zeroizing buffer.
pub(crate) fn take_nonce(nonce: opcua_rs_types::ByteString) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(nonce.into_inner().unwrap_or_default())
}

/// The nonce of an OpenSecureChannel request, made by the client: random bytes (RSA
/// policies) or the public key of a new ephemeral ECDH key (ECC policies).
pub(crate) struct ClientNonce {
    pub nonce: Zeroizing<Vec<u8>>,
    ephemeral: Option<EphemeralKey>,
}

impl ClientNonce {
    pub(crate) fn new(policy: SecurityPolicy) -> ChannelResult<Self> {
        match policy.ecc_curve() {
            Some(curve) => {
                let key = EphemeralKey::generate(curve)?;
                Ok(Self {
                    nonce: Zeroizing::new(key.public_key().to_vec()),
                    ephemeral: Some(key),
                })
            }
            None => Ok(Self {
                nonce: Zeroizing::new(random_bytes(policy.nonce_length())),
                ephemeral: None,
            }),
        }
    }

    /// `(sending keys, receiving keys)` of the client once the server nonce is known.
    pub(crate) fn keys(
        &self,
        policy: SecurityPolicy,
        mode: MessageSecurityMode,
        server_nonce: &[u8],
    ) -> ChannelResult<(SymmetricKeys, SymmetricKeys)> {
        match &self.ephemeral {
            Some(key) => {
                let secret = key.shared_secret(server_nonce)?;
                Ok(policy.derive_ecc_keys(mode, &secret, &self.nonce, server_nonce)?)
            }
            None => Ok((
                policy.derive_keys(server_nonce, &self.nonce),
                policy.derive_keys(&self.nonce, server_nonce),
            )),
        }
    }
}

/// Keys of the server for an OpenSecureChannel request with `client_nonce`:
/// `(server nonce, receiving keys, sending keys)`. ECC policies: the server nonce is the
/// public key of a new ephemeral key and the keys come from ECDH (`BadNonceInvalid` when the
/// client nonce is not a point of the curve).
pub(crate) fn server_keys(
    policy: SecurityPolicy,
    mode: MessageSecurityMode,
    client_nonce: &[u8],
) -> ChannelResult<(Zeroizing<Vec<u8>>, SymmetricKeys, SymmetricKeys)> {
    match policy.ecc_curve() {
        Some(curve) => {
            let key = EphemeralKey::generate(curve)?;
            let secret = key.shared_secret(client_nonce)?;
            let server_nonce = Zeroizing::new(key.public_key().to_vec());
            let (client, server) = policy.derive_ecc_keys(mode, &secret, client_nonce, &server_nonce)?;
            Ok((server_nonce, client, server))
        }
        None => {
            let server_nonce = Zeroizing::new(random_bytes(policy.nonce_length()));
            let recv = policy.derive_keys(&server_nonce, client_nonce);
            let send = policy.derive_keys(client_nonce, &server_nonce);
            Ok((server_nonce, recv, send))
        }
    }
}

/// Receiving keys of a security token.
pub(crate) struct RecvToken {
    pub id: u32,
    pub keys: SymmetricKeys,
    pub created: Instant,
    pub lifetime: Duration,
}

impl RecvToken {
    pub(crate) fn new(id: u32, keys: SymmetricKeys, lifetime_ms: u32) -> Self {
        Self {
            id,
            keys,
            created: Instant::now(),
            lifetime: Duration::from_millis(u64::from(lifetime_ms)),
        }
    }

    /// End of the token lifetime.
    pub(crate) fn expires(&self) -> Instant {
        self.created + self.lifetime
    }

    /// End of the lifetime plus 25 % (client side tolerance for expired tokens).
    pub(crate) fn expires_with_grace(&self) -> Instant {
        self.created + self.lifetime + self.lifetime / 4
    }
}

/// Status and reason to report in an `ERR` message for `e` (none for I/O errors and
/// normal closes).
pub(crate) fn reportable(e: &ChannelError) -> Option<(StatusCode, String)> {
    match e {
        ChannelError::Status(c, r) => Some((*c, r.clone())),
        ChannelError::Timeout => Some((StatusCode::BAD_TIMEOUT, "timeout".into())),
        ChannelError::Io(_) | ChannelError::Closed => None,
    }
}

/// Error raised when a channel is used by a peer in a way the protocol forbids.
pub(crate) fn protocol_error(msg: impl Into<String>) -> ChannelError {
    ChannelError::status(StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID, msg)
}

/// Sending side state, owned by the writer task.
pub(crate) struct Writer<W> {
    pub out: BufWriter<W>,
    pub channel_id: u32,
    pub policy: SecurityPolicy,
    pub mode: MessageSecurityMode,
    pub token_id: u32,
    pub keys: SymmetricKeys,
    pub seq: SequenceNumberGenerator,
    pub chunk_size: usize,
    pub max_body: usize,
    pub asym: Arc<AsymmetricContext>,
    pub scratch: BytesMut,
}

enum Flow {
    Continue,
    Stop(Option<oneshot::Sender<()>>),
}

impl<W: AsyncWrite + Unpin> Writer<W> {
    async fn write_message(
        &mut self,
        message_type: MessageType,
        request_id: u32,
        mut body: BytesMut,
    ) -> ChannelResult<()> {
        let body_len = body.len().saturating_sub(SYMMETRIC_HEADROOM);
        let mut info = ChunkInfo {
            message_type,
            chunk_type: ChunkType::Final,
            channel_id: self.channel_id,
            token_id: self.token_id,
            sequence_number: 0,
            request_id,
        };
        if body_len <= self.max_body {
            info.sequence_number = self.seq.next();
            seal_symmetric(&mut body, &info, self.policy, self.mode, &self.keys)?;
            self.out.write_all(&body).await?;
            return Ok(());
        }
        let content = body.get(SYMMETRIC_HEADROOM..).unwrap_or_default();
        let count = content.len().div_ceil(self.max_body);
        for (i, piece) in content.chunks(self.max_body).enumerate() {
            self.scratch.clear();
            self.scratch.reserve(self.chunk_size + TRAILER_ROOM);
            self.scratch.put_bytes(0, SYMMETRIC_HEADROOM);
            self.scratch.extend_from_slice(piece);
            info.chunk_type = if i + 1 == count {
                ChunkType::Final
            } else {
                ChunkType::Intermediate
            };
            info.sequence_number = self.seq.next();
            seal_symmetric(&mut self.scratch, &info, self.policy, self.mode, &self.keys)?;
            self.out.write_all(&self.scratch).await?;
        }
        Ok(())
    }

    async fn handle(&mut self, cmd: WriterCommand) -> ChannelResult<Flow> {
        match cmd {
            WriterCommand::Message {
                message_type,
                request_id,
                body,
                reservation,
            } => {
                self.write_message(message_type, request_id, body).await?;
                drop(reservation);
            }
            WriterCommand::Open { request_id, body } => {
                let seq = self.seq.next();
                let chunk = self
                    .asym
                    .seal(self.channel_id, seq, request_id, &body, self.chunk_size)?;
                self.out.write_all(&chunk).await?;
            }
            WriterCommand::InstallToken { token_id, keys } => {
                tracing::debug!(
                    channel_id = self.channel_id,
                    token_id,
                    "sending with new security token"
                );
                self.token_id = token_id;
                self.keys = keys;
            }
            WriterCommand::Error { status, reason, done } => {
                tracing::debug!(channel_id = self.channel_id, %status, "sending ERR");
                self.out
                    .write_all(&ErrorMessage::new(status, reason).encode())
                    .await?;
                return Ok(Flow::Stop(done));
            }
            WriterCommand::Close { done } => return Ok(Flow::Stop(done)),
        }
        Ok(Flow::Continue)
    }

    async fn process(
        &mut self,
        rx: &mut mpsc::Receiver<WriterCommand>,
    ) -> ChannelResult<Option<oneshot::Sender<()>>> {
        while let Some(cmd) = rx.recv().await {
            let mut next = Some(cmd);
            while let Some(cmd) = next.take() {
                if let Flow::Stop(done) = self.handle(cmd).await? {
                    self.out.flush().await?;
                    return Ok(done);
                }
                // batch what is already queued into the same flush
                next = rx.try_recv().ok();
            }
            self.out.flush().await?;
        }
        Ok(None)
    }

    /// Runs until a `Close` / `Error` command, the end of all senders, a write error or the
    /// cancellation of the channel; then shuts the socket down and cancels the channel.
    pub(crate) async fn run(mut self, mut rx: mpsc::Receiver<WriterCommand>, cancel: CancellationToken) {
        let result = tokio::select! {
            r = self.process(&mut rx) => r,
            _ = cancel.cancelled() => Ok(None),
        };
        let done = match result {
            Ok(done) => done,
            Err(e) => {
                tracing::debug!(channel_id = self.channel_id, error = %e, "writer stopped");
                None
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(1), self.out.shutdown()).await;
        cancel.cancel();
        rx.close();
        if let Some(done) = done {
            let _ = done.send(());
        }
    }
}

/// Lets the writer flush for [`CLOSE_GRACE`] then cancels the channel.
pub(crate) fn cancel_later(cancel: CancellationToken) {
    if cancel.is_cancelled() {
        return;
    }
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::time::sleep(CLOSE_GRACE) => cancel.cancel(),
            _ = cancel.cancelled() => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_limits() {
        let negotiated = NegotiatedLimits {
            peer_protocol_version: 0,
            send_buffer_size: 8192,
            receive_buffer_size: 8192,
            send_max_message_size: 100_000,
            send_max_chunk_count: 3,
            receive_max_message_size: 0,
            receive_max_chunk_count: 0,
        };
        let l = SendLimits::new(
            SecurityPolicy::None,
            MessageSecurityMode::None,
            &negotiated,
            &TransportLimits::default(),
        );
        assert_eq!(l.max_body, 8168);
        assert!(l.accepts(0));
        assert!(l.accepts(8168 * 3));
        assert!(!l.accepts(8168 * 3 + 1));
        let negotiated = NegotiatedLimits {
            send_max_message_size: 0,
            send_max_chunk_count: 0,
            ..negotiated
        };
        let own = TransportLimits {
            max_message_size: 1000,
            ..Default::default()
        };
        let l = SendLimits::new(SecurityPolicy::None, MessageSecurityMode::None, &negotiated, &own);
        assert!(l.accepts(1000));
        assert!(!l.accepts(1001));
        let d = DecodingOptions {
            max_message_size: 500,
            ..Default::default()
        };
        assert_eq!(assembler_limits(&negotiated, &d).max_message_size, 500);
    }
}
