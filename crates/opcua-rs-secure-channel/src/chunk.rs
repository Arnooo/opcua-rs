//! Low-level chunk security (OPC 10000-6 §6.7.2): building ("sealing") and verifying
//! ("opening") the chunks of `MSG`, `OPN` and `CLO` messages.
//!
//! Layout of a secured chunk:
//!
//! ```text
//! | message header (12) | security header | sequence header (8) | body | padding | signature |
//!                                         |<------------ encrypted (SignAndEncrypt) --------->|
//! |<------------------------------- signed -------------------------------->|
//! ```
//!
//! The symmetric security header is the 4-byte TokenId. The asymmetric security header
//! (OpenSecureChannel) holds the policy URI, the sender certificate and the thumbprint of the
//! receiver certificate. Padding: one `PaddingSize` byte followed by `PaddingSize` bytes of
//! value `PaddingSize`, plus an `ExtraPaddingSize` byte (high byte of the padding size) when
//! the encryption key is larger than 2048 bits. With the RSA policies, OpenSecureChannel
//! messages are signed *and* encrypted for both `Sign` and `SignAndEncrypt`; with the ECC
//! policies (OPC 10000-6 §6.8) they are only signed (ECDSA, no padding) whatever the mode:
//!
//! ```text
//! | message header (12) | asymmetric security header | sequence header (8) | body | ECDSA signature |
//! ```
//!
//! These functions are used by the channel tasks and exposed for tests, fuzzing and
//! benchmarks.

use bytes::{BufMut, Bytes, BytesMut};
use opcua_rs_crypto::zeroize::{Zeroize, Zeroizing};
use opcua_rs_crypto::{Certificate, MessageSecurityMode, PrivateKey, SecurityPolicy, SymmetricKeys};
use opcua_rs_transport::{ChunkType, MessageHeader, MessageType, SECURE_MESSAGE_HEADER_SIZE};
use opcua_rs_types::{Decoder, DecodingOptions, StatusCode};

use crate::{ChannelError, ChannelResult};

/// Size of the sequence header (SequenceNumber + RequestId).
pub const SEQUENCE_HEADER_SIZE: usize = 8;
/// Size of the message header plus the symmetric security header (TokenId).
pub const SYMMETRIC_HEADER_SIZE: usize = SECURE_MESSAGE_HEADER_SIZE + 4;
/// Bytes reserved in front of a message body for the headers of a symmetric chunk.
pub const SYMMETRIC_HEADROOM: usize = SYMMETRIC_HEADER_SIZE + SEQUENCE_HEADER_SIZE;
/// Size of a certificate thumbprint (SHA-1).
pub const THUMBPRINT_SIZE: usize = 20;
/// Maximum length of the security policy URI accepted in an asymmetric header.
pub const MAX_POLICY_URI_LENGTH: usize = 1024;
/// Maximum size of the sender certificate (chain) accepted in an asymmetric header.
pub const MAX_SENDER_CERTIFICATE_SIZE: usize = 8 * opcua_rs_crypto::MAX_CERTIFICATE_SIZE;

fn security_error(msg: &'static str) -> ChannelError {
    ChannelError::status(StatusCode::BAD_SECURITY_CHECKS_FAILED, msg)
}

fn malformed(msg: &'static str) -> ChannelError {
    ChannelError::status(StatusCode::BAD_DECODING_ERROR, msg)
}

fn internal(msg: &'static str) -> ChannelError {
    ChannelError::status(StatusCode::BAD_INTERNAL_ERROR, msg)
}

fn read_u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let b = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

/// `true` when messages are signed in this mode.
pub fn signs(mode: MessageSecurityMode) -> bool {
    mode != MessageSecurityMode::None
}

/// `true` when messages are encrypted in this mode.
pub fn encrypts(mode: MessageSecurityMode) -> bool {
    mode == MessageSecurityMode::SignAndEncrypt
}

/// Symmetric signature size for this policy and mode (0 when not signing).
pub fn symmetric_signature_size(policy: SecurityPolicy, mode: MessageSecurityMode) -> usize {
    if signs(mode) {
        policy.symmetric_signature_size()
    } else {
        0
    }
}

/// Number of padding bytes (`PaddingSize` byte included) of a symmetric chunk carrying
/// `body_len` bytes; 0 when not encrypting.
pub fn symmetric_padding(policy: SecurityPolicy, mode: MessageSecurityMode, body_len: usize) -> usize {
    if !encrypts(mode) {
        return 0;
    }
    let block = policy.symmetric_block_size().max(1);
    let unpadded = SEQUENCE_HEADER_SIZE + body_len + 1 + symmetric_signature_size(policy, mode);
    1 + (block - unpadded % block) % block
}

/// Size of the symmetric chunk carrying `body_len` bytes of body.
pub fn symmetric_chunk_size(policy: SecurityPolicy, mode: MessageSecurityMode, body_len: usize) -> usize {
    SYMMETRIC_HEADROOM
        + body_len
        + symmetric_padding(policy, mode, body_len)
        + symmetric_signature_size(policy, mode)
}

/// Largest body that fits in a symmetric chunk of `chunk_size` bytes (the negotiated send
/// buffer size).
pub fn symmetric_max_body_size(
    policy: SecurityPolicy,
    mode: MessageSecurityMode,
    chunk_size: usize,
) -> usize {
    let sig = symmetric_signature_size(policy, mode);
    if encrypts(mode) {
        let block = policy.symmetric_block_size().max(1);
        let blocks = chunk_size.saturating_sub(SYMMETRIC_HEADER_SIZE) / block;
        (blocks * block).saturating_sub(SEQUENCE_HEADER_SIZE + sig + 1)
    } else {
        chunk_size.saturating_sub(SYMMETRIC_HEADROOM + sig)
    }
}

/// Header fields of a symmetric chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkInfo {
    /// `MSG` or `CLO`.
    pub message_type: MessageType,
    /// `F`, `C` or `A`.
    pub chunk_type: ChunkType,
    /// SecureChannelId.
    pub channel_id: u32,
    /// TokenId of the security token securing the chunk.
    pub token_id: u32,
    /// Sequence number.
    pub sequence_number: u32,
    /// Request id.
    pub request_id: u32,
}

/// Builds a symmetric chunk in place.
///
/// `buf` must hold [`SYMMETRIC_HEADROOM`] reserved bytes followed by the body. The headers
/// are written into the reserved bytes, then padding and signature are appended and the
/// chunk is encrypted in place according to `mode`.
pub fn seal_symmetric(
    buf: &mut BytesMut,
    info: &ChunkInfo,
    policy: SecurityPolicy,
    mode: MessageSecurityMode,
    keys: &SymmetricKeys,
) -> ChannelResult<()> {
    let body_len = buf
        .len()
        .checked_sub(SYMMETRIC_HEADROOM)
        .ok_or_else(|| internal("chunk buffer without headroom"))?;
    let padding = symmetric_padding(policy, mode, body_len);
    let sig = symmetric_signature_size(policy, mode);
    let total = SYMMETRIC_HEADROOM + body_len + padding + sig;
    let size = u32::try_from(total)
        .map_err(|_| ChannelError::status(StatusCode::BAD_ENCODING_LIMITS_EXCEEDED, "chunk too large"))?;
    let mut header = [0u8; SYMMETRIC_HEADROOM];
    let mut h = &mut header[..];
    h.put_slice(&MessageHeader::new(info.message_type, info.chunk_type, size).encode());
    h.put_u32_le(info.channel_id);
    h.put_u32_le(info.token_id);
    h.put_u32_le(info.sequence_number);
    h.put_u32_le(info.request_id);
    buf.get_mut(..SYMMETRIC_HEADROOM)
        .ok_or_else(|| internal("chunk buffer without headroom"))?
        .copy_from_slice(&header);
    buf.reserve(padding + sig);
    if padding > 0 {
        let value = u8::try_from(padding - 1).map_err(|_| internal("padding too large"))?;
        buf.put_bytes(value, padding);
    }
    if sig > 0 {
        let signature = policy.symmetric_sign(keys, buf);
        if signature.len() != sig {
            return Err(internal("unexpected signature size"));
        }
        buf.extend_from_slice(&signature);
    }
    if encrypts(mode) {
        let data = buf
            .get_mut(SYMMETRIC_HEADER_SIZE..)
            .ok_or_else(|| internal("chunk too short"))?;
        policy.symmetric_encrypt(keys, data)?;
    }
    Ok(())
}

/// A verified asymmetric chunk whose body (which holds the nonces) is zeroized on drop.
#[derive(Debug)]
pub struct OpenedSecretChunk {
    /// Sequence number (to be checked by the caller).
    pub sequence_number: u32,
    /// Request id.
    pub request_id: u32,
    /// The body (decrypted, padding and signature removed), zeroized on drop.
    pub body: Zeroizing<Vec<u8>>,
}

/// A verified chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedChunk {
    /// Sequence number (to be checked by the caller).
    pub sequence_number: u32,
    /// Request id.
    pub request_id: u32,
    /// The body (decrypted, padding and signature removed).
    pub body: Bytes,
}

/// TokenId of a symmetric chunk (bytes 12..16), if present.
pub fn symmetric_token_id(chunk: &[u8]) -> Option<u32> {
    read_u32_at(chunk, SECURE_MESSAGE_HEADER_SIZE)
}

/// Decrypts (in place) and verifies a symmetric chunk, removes padding and signature.
///
/// Signature and decryption failures give `BadSecurityChecksFailed`. The signature is
/// verified (constant time) before the padding is inspected, so there is no padding oracle.
pub fn open_symmetric(
    mut data: BytesMut,
    policy: SecurityPolicy,
    mode: MessageSecurityMode,
    keys: &SymmetricKeys,
) -> ChannelResult<OpenedChunk> {
    if data.len() < SYMMETRIC_HEADROOM {
        return Err(malformed("chunk shorter than its headers"));
    }
    if encrypts(mode) {
        let block = policy.symmetric_block_size().max(1);
        let enc = data
            .get_mut(SYMMETRIC_HEADER_SIZE..)
            .ok_or_else(|| malformed("chunk shorter than its headers"))?;
        if !enc.len().is_multiple_of(block) {
            return Err(security_error(
                "encrypted data is not a multiple of the block size",
            ));
        }
        policy
            .symmetric_decrypt(keys, enc)
            .map_err(|_| security_error("decryption failed"))?;
    }
    let sig = symmetric_signature_size(policy, mode);
    let signed_end = data
        .len()
        .checked_sub(sig)
        .filter(|&e| e >= SYMMETRIC_HEADROOM)
        .ok_or_else(|| security_error("chunk too short for its signature"))?;
    if sig > 0 {
        let (signed, signature) = data.split_at(signed_end);
        policy
            .symmetric_verify(keys, signed, signature)
            .map_err(|_| security_error("invalid chunk signature"))?;
    }
    let mut body_end = signed_end;
    if encrypts(mode) {
        let n = usize::from(
            *data
                .get(body_end - 1)
                .ok_or_else(|| security_error("invalid padding"))?,
        );
        let area = n + 1;
        if body_end < SYMMETRIC_HEADROOM + area {
            return Err(security_error("invalid padding"));
        }
        let pad = data
            .get(body_end - area..body_end)
            .ok_or_else(|| security_error("invalid padding"))?;
        if pad.iter().any(|&b| usize::from(b) != n) {
            return Err(security_error("invalid padding"));
        }
        body_end -= area;
    }
    let sequence_number =
        read_u32_at(&data, SYMMETRIC_HEADER_SIZE).ok_or_else(|| malformed("sequence header"))?;
    let request_id =
        read_u32_at(&data, SYMMETRIC_HEADER_SIZE + 4).ok_or_else(|| malformed("sequence header"))?;
    let body = data.freeze().slice(SYMMETRIC_HEADROOM..body_end);
    Ok(OpenedChunk {
        sequence_number,
        request_id,
        body,
    })
}

/// Asymmetric security header of OpenSecureChannel chunks.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AsymmetricSecurityHeader {
    /// Security policy URI.
    pub security_policy_uri: String,
    /// DER certificate (or chain) of the sender, `None` for policy None.
    pub sender_certificate: Option<Vec<u8>>,
    /// SHA-1 thumbprint of the receiver certificate, `None` for policy None.
    pub receiver_certificate_thumbprint: Option<Vec<u8>>,
}

fn opt_len(v: &Option<Vec<u8>>) -> usize {
    4 + v.as_ref().map_or(0, Vec::len)
}

fn put_bytes(buf: &mut BytesMut, v: Option<&[u8]>) -> ChannelResult<()> {
    match v {
        None => buf.put_i32_le(-1),
        Some(b) => {
            let len = i32::try_from(b.len()).map_err(|_| internal("field too large"))?;
            buf.put_i32_le(len);
            buf.put_slice(b);
        }
    }
    Ok(())
}

fn read_opt_bytes(dec: &mut Decoder<'_>, what: &'static str, limit: usize) -> ChannelResult<Option<Vec<u8>>> {
    match dec.read_length(what, limit)? {
        None => Ok(None),
        Some(n) => Ok(Some(dec.read_bytes(n)?.to_vec())),
    }
}

impl AsymmetricSecurityHeader {
    /// Encoded size.
    pub fn byte_len(&self) -> usize {
        4 + self.security_policy_uri.len()
            + opt_len(&self.sender_certificate)
            + opt_len(&self.receiver_certificate_thumbprint)
    }

    /// Appends the encoded header.
    pub fn encode(&self, buf: &mut BytesMut) -> ChannelResult<()> {
        put_bytes(buf, Some(self.security_policy_uri.as_bytes()))?;
        put_bytes(buf, self.sender_certificate.as_deref())?;
        put_bytes(buf, self.receiver_certificate_thumbprint.as_deref())
    }

    /// Decodes the header at the start of `data`; returns it with its encoded size.
    ///
    /// The policy URI is limited to [`MAX_POLICY_URI_LENGTH`] bytes, the certificate to
    /// [`MAX_SENDER_CERTIFICATE_SIZE`]; the thumbprint must be null, empty or 20 bytes.
    pub fn decode(data: &[u8]) -> ChannelResult<(Self, usize)> {
        let opts = DecodingOptions::default();
        let mut dec = Decoder::new(data, &opts);
        let uri = read_opt_bytes(&mut dec, "SecurityPolicyUri", MAX_POLICY_URI_LENGTH)?.unwrap_or_default();
        let security_policy_uri = String::from_utf8(uri).map_err(|_| {
            ChannelError::status(
                StatusCode::BAD_SECURITY_POLICY_REJECTED,
                "policy URI is not UTF-8",
            )
        })?;
        let sender_certificate = read_opt_bytes(&mut dec, "SenderCertificate", MAX_SENDER_CERTIFICATE_SIZE)?
            .filter(|c| !c.is_empty());
        let receiver_certificate_thumbprint =
            read_opt_bytes(&mut dec, "ReceiverCertificateThumbprint", THUMBPRINT_SIZE)?
                .filter(|t| !t.is_empty());
        if receiver_certificate_thumbprint
            .as_ref()
            .is_some_and(|t| t.len() != THUMBPRINT_SIZE)
        {
            return Err(security_error("invalid receiver certificate thumbprint"));
        }
        Ok((
            Self {
                security_policy_uri,
                sender_certificate,
                receiver_certificate_thumbprint,
            },
            dec.position(),
        ))
    }
}

/// Parameters of an asymmetric (OpenSecureChannel) chunk.
#[derive(Debug, Clone, Copy)]
pub struct AsymmetricSeal<'a> {
    /// SecureChannelId (0 for the first OpenSecureChannel request).
    pub channel_id: u32,
    /// Sequence number.
    pub sequence_number: u32,
    /// Request id.
    pub request_id: u32,
    /// Security policy of the channel.
    pub policy: SecurityPolicy,
    /// Own certificate (required unless the policy is None).
    pub sender_certificate: Option<&'a Certificate>,
    /// Own private key (required unless the policy is None).
    pub sender_key: Option<&'a PrivateKey>,
    /// Peer certificate (required unless the policy is None).
    pub receiver_certificate: Option<&'a Certificate>,
}

/// Sizes of an asymmetric chunk for given keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsymmetricSizes {
    /// Plain text block size (receiver key, OAEP overhead removed).
    pub plain_block: usize,
    /// Cipher text block size (receiver key size in bytes).
    pub cipher_block: usize,
    /// Signature size (sender key size in bytes).
    pub signature: usize,
    /// Whether the `ExtraPaddingSize` byte is present (receiver key > 2048 bits).
    pub extra_padding: bool,
}

impl AsymmetricSizes {
    /// Sizes for `policy` with a sender key of `sender_key_bits` and a receiver key of
    /// `receiver_key_bits`. For the ECC policies only `signature` is set (the chunk is not
    /// encrypted).
    pub fn new(policy: SecurityPolicy, sender_key_bits: usize, receiver_key_bits: usize) -> Self {
        let cipher_block = policy.asymmetric_cipher_block_size(receiver_key_bits);
        Self {
            plain_block: policy.asymmetric_plain_block_size(receiver_key_bits),
            cipher_block,
            signature: policy.asymmetric_signature_size(sender_key_bits),
            extra_padding: cipher_block > 256,
        }
    }

    fn min_padding(&self) -> usize {
        1 + usize::from(self.extra_padding)
    }

    /// Padding bytes after the `PaddingSize` byte for a body of `body_len` bytes.
    pub fn padding(&self, body_len: usize) -> usize {
        let unpadded = SEQUENCE_HEADER_SIZE + body_len + self.min_padding() + self.signature;
        let block = self.plain_block.max(1);
        (block - unpadded % block) % block
    }

    /// Size of the encrypted part for a body of `body_len` bytes.
    pub fn cipher_len(&self, body_len: usize) -> usize {
        let plain =
            SEQUENCE_HEADER_SIZE + body_len + self.min_padding() + self.padding(body_len) + self.signature;
        plain / self.plain_block.max(1) * self.cipher_block
    }

    /// Largest body fitting in a chunk of `chunk_size` bytes whose headers (message header +
    /// asymmetric security header) take `header_len` bytes.
    pub fn max_body_size(&self, header_len: usize, chunk_size: usize) -> usize {
        let blocks = chunk_size.saturating_sub(header_len) / self.cipher_block.max(1);
        (blocks * self.plain_block).saturating_sub(SEQUENCE_HEADER_SIZE + self.signature + self.min_padding())
    }
}

/// Builds a complete single-chunk OpenSecureChannel message (`OPN`, chunk type `F`).
///
/// For an RSA policy the chunk is signed with `sender_key` and encrypted with the public key
/// of `receiver_certificate`; for an ECC policy it is only signed (ECDSA). The result must not
/// exceed `max_chunk_size` (`BadEncodingLimitsExceeded`). The plain text copies made while
/// encrypting are zeroized.
pub fn seal_asymmetric(
    p: &AsymmetricSeal<'_>,
    body: &[u8],
    max_chunk_size: usize,
) -> ChannelResult<BytesMut> {
    let header = AsymmetricSecurityHeader {
        security_policy_uri: p.policy.uri().to_owned(),
        sender_certificate: p
            .sender_certificate
            .filter(|_| !p.policy.is_none())
            .map(|c| c.as_der().to_vec()),
        receiver_certificate_thumbprint: p
            .receiver_certificate
            .filter(|_| !p.policy.is_none())
            .map(|c| c.thumbprint().to_vec()),
    };
    let header_len = SECURE_MESSAGE_HEADER_SIZE + header.byte_len();
    let too_large = || {
        ChannelError::status(
            StatusCode::BAD_ENCODING_LIMITS_EXCEEDED,
            "OpenSecureChannel message too large",
        )
    };
    let write_headers = |buf: &mut BytesMut, total: usize| -> ChannelResult<()> {
        let size = u32::try_from(total).map_err(|_| too_large())?;
        MessageHeader::new(MessageType::OpenSecureChannel, ChunkType::Final, size).write_to(buf);
        buf.put_u32_le(p.channel_id);
        header.encode(buf)?;
        buf.put_u32_le(p.sequence_number);
        buf.put_u32_le(p.request_id);
        buf.put_slice(body);
        Ok(())
    };
    if p.policy.is_none() {
        let total = header_len + SEQUENCE_HEADER_SIZE + body.len();
        if total > max_chunk_size {
            return Err(too_large());
        }
        let mut buf = BytesMut::with_capacity(total);
        write_headers(&mut buf, total)?;
        return Ok(buf);
    }
    let key = p
        .sender_key
        .ok_or_else(|| internal("own private key required for a secure channel"))?;
    let receiver = p
        .receiver_certificate
        .ok_or_else(|| internal("peer certificate required for a secure channel"))?;
    if p.sender_certificate.is_none() {
        return Err(internal("own certificate required for a secure channel"));
    }
    let sizes = AsymmetricSizes::new(p.policy, key.key_bits(), receiver.key_bits());
    if !p.policy.has_asymmetric_encryption() {
        // ECC: signed only, no padding
        let total = header_len + SEQUENCE_HEADER_SIZE + body.len() + sizes.signature;
        if total > max_chunk_size {
            return Err(too_large());
        }
        let mut buf = BytesMut::with_capacity(total);
        write_headers(&mut buf, total)?;
        let signature = p.policy.asymmetric_sign(key, &buf)?;
        if signature.len() != sizes.signature {
            return Err(internal("unexpected signature size"));
        }
        buf.extend_from_slice(&signature);
        return Ok(buf);
    }
    if sizes.plain_block == 0 || sizes.signature == 0 {
        return Err(security_error("RSA key too small"));
    }
    let n = sizes.padding(body.len());
    let cipher_len = sizes.cipher_len(body.len());
    let total = header_len + cipher_len;
    if total > max_chunk_size || n > 0xFFFF || (!sizes.extra_padding && n > 0xFF) {
        return Err(too_large());
    }
    let plain_len = SEQUENCE_HEADER_SIZE + body.len() + sizes.min_padding() + n + sizes.signature;
    let mut buf = BytesMut::with_capacity(header_len + plain_len.max(cipher_len));
    write_headers(&mut buf, total)?;
    let lo = u8::try_from(n & 0xFF).map_err(|_| internal("padding"))?;
    buf.put_u8(lo);
    buf.put_bytes(lo, n);
    if sizes.extra_padding {
        buf.put_u8(u8::try_from(n >> 8).map_err(|_| internal("padding"))?);
    }
    let signature = p.policy.asymmetric_sign(key, &buf)?;
    if signature.len() != sizes.signature {
        buf.zeroize();
        return Err(internal("unexpected signature size"));
    }
    buf.extend_from_slice(&signature);
    let encrypted = p
        .policy
        .asymmetric_encrypt(receiver, buf.get(header_len..).unwrap_or_default());
    // the plain text (nonce) must not stay in the spare capacity of the buffer
    if let Some(plain) = buf.get_mut(header_len..) {
        plain.zeroize();
    }
    let encrypted = encrypted?;
    if encrypted.len() != cipher_len {
        return Err(internal("unexpected cipher text size"));
    }
    buf.truncate(header_len);
    buf.extend_from_slice(&encrypted);
    Ok(buf)
}

/// Decrypts and verifies an asymmetric (OpenSecureChannel) chunk whose message header and
/// asymmetric security header take `header_len` bytes.
///
/// For a policy other than None, `receiver_key` is the own private key and
/// `sender_certificate` the peer certificate announced in the security header. Failures
/// give `BadSecurityChecksFailed`. The returned body is a copy that is not zeroized: the
/// channels use [`open_asymmetric_zeroizing`].
pub fn open_asymmetric(
    data: BytesMut,
    header_len: usize,
    policy: SecurityPolicy,
    receiver_key: Option<&PrivateKey>,
    sender_certificate: Option<&Certificate>,
) -> ChannelResult<OpenedChunk> {
    let opened = open_asymmetric_zeroizing(data, header_len, policy, receiver_key, sender_certificate)?;
    Ok(OpenedChunk {
        sequence_number: opened.sequence_number,
        request_id: opened.request_id,
        body: Bytes::copy_from_slice(&opened.body),
    })
}

/// Same as [`open_asymmetric`], the body (and every decrypted copy) is zeroized on drop.
///
/// RSA policies: decrypt with `receiver_key`, verify the signature of `sender_certificate`,
/// check the padding. ECC policies: the chunk is not encrypted, only the ECDSA signature is
/// verified (`receiver_key` is not used).
pub fn open_asymmetric_zeroizing(
    data: BytesMut,
    header_len: usize,
    policy: SecurityPolicy,
    receiver_key: Option<&PrivateKey>,
    sender_certificate: Option<&Certificate>,
) -> ChannelResult<OpenedSecretChunk> {
    if policy.is_none() {
        let sequence_number = read_u32_at(&data, header_len).ok_or_else(|| malformed("sequence header"))?;
        let request_id = read_u32_at(&data, header_len + 4).ok_or_else(|| malformed("sequence header"))?;
        let body = data
            .get(header_len + SEQUENCE_HEADER_SIZE..)
            .ok_or_else(|| malformed("sequence header"))?;
        return Ok(OpenedSecretChunk {
            sequence_number,
            request_id,
            body: Zeroizing::new(body.to_vec()),
        });
    }
    let cert = sender_certificate.ok_or_else(|| security_error("no sender certificate"))?;
    if !policy.has_asymmetric_encryption() {
        // ECC: signed only
        let sig_len = policy.asymmetric_signature_size(cert.key_bits());
        let end = data
            .len()
            .checked_sub(sig_len)
            .filter(|&e| sig_len > 0 && e >= header_len + SEQUENCE_HEADER_SIZE)
            .ok_or_else(|| security_error("chunk too short for its signature"))?;
        let (signed, signature) = data.split_at(end);
        policy
            .asymmetric_verify(cert, signed, signature)
            .map_err(|_| security_error("invalid asymmetric signature"))?;
        let sequence_number = read_u32_at(signed, header_len).ok_or_else(|| malformed("sequence header"))?;
        let request_id = read_u32_at(signed, header_len + 4).ok_or_else(|| malformed("sequence header"))?;
        let body = signed
            .get(header_len + SEQUENCE_HEADER_SIZE..)
            .ok_or_else(|| malformed("sequence header"))?;
        return Ok(OpenedSecretChunk {
            sequence_number,
            request_id,
            body: Zeroizing::new(body.to_vec()),
        });
    }
    let key = receiver_key.ok_or_else(|| security_error("no private key"))?;
    let sizes = AsymmetricSizes::new(policy, cert.key_bits(), key.key_bits());
    let cipher = data
        .get(header_len..)
        .ok_or_else(|| malformed("chunk too short"))?;
    if cipher.is_empty() || sizes.cipher_block == 0 || !cipher.len().is_multiple_of(sizes.cipher_block) {
        return Err(security_error("invalid asymmetric cipher text length"));
    }
    let plain = Zeroizing::new(
        policy
            .asymmetric_decrypt(key, cipher)
            .map_err(|_| security_error("asymmetric decryption failed"))?,
    );
    let mut signed = Zeroizing::new(Vec::with_capacity(header_len + plain.len()));
    signed.extend_from_slice(data.get(..header_len).unwrap_or_default());
    signed.extend_from_slice(&plain);
    drop(plain);
    let end = signed
        .len()
        .checked_sub(sizes.signature)
        .filter(|&e| e >= header_len + SEQUENCE_HEADER_SIZE + sizes.min_padding())
        .ok_or_else(|| security_error("chunk too short for its signature"))?;
    {
        let (signed_part, signature) = signed.split_at(end);
        policy
            .asymmetric_verify(cert, signed_part, signature)
            .map_err(|_| security_error("invalid asymmetric signature"))?;
    }
    let byte = |i: usize| {
        signed
            .get(i)
            .copied()
            .ok_or_else(|| security_error("invalid padding"))
    };
    let (lo, n, area) = if sizes.extra_padding {
        let hi = byte(end - 1)?;
        let lo = byte(end - 2)?;
        let n = (usize::from(hi) << 8) | usize::from(lo);
        (lo, n, n + 2)
    } else {
        let lo = byte(end - 1)?;
        (lo, usize::from(lo), usize::from(lo) + 1)
    };
    let body_end = end
        .checked_sub(area)
        .filter(|&e| e >= header_len + SEQUENCE_HEADER_SIZE)
        .ok_or_else(|| security_error("invalid padding"))?;
    let pad = signed
        .get(body_end..body_end + 1 + n)
        .ok_or_else(|| security_error("invalid padding"))?;
    if pad.iter().any(|&b| b != lo) {
        return Err(security_error("invalid padding"));
    }
    let sequence_number = read_u32_at(&signed, header_len).ok_or_else(|| malformed("sequence header"))?;
    let request_id = read_u32_at(&signed, header_len + 4).ok_or_else(|| malformed("sequence header"))?;
    let body = signed
        .get(header_len + SEQUENCE_HEADER_SIZE..body_end)
        .ok_or_else(|| security_error("invalid padding"))?;
    Ok(OpenedSecretChunk {
        sequence_number,
        request_id,
        body: Zeroizing::new(body.to_vec()),
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::cast_possible_truncation
    )]
    use super::*;
    use opcua_rs_crypto::random_nonce;

    const MODES: [MessageSecurityMode; 3] = [
        MessageSecurityMode::None,
        MessageSecurityMode::Sign,
        MessageSecurityMode::SignAndEncrypt,
    ];

    fn keys(policy: SecurityPolicy) -> SymmetricKeys {
        policy.derive_keys(&random_nonce(policy), &random_nonce(policy))
    }

    fn info() -> ChunkInfo {
        ChunkInfo {
            message_type: MessageType::Message,
            chunk_type: ChunkType::Final,
            channel_id: 7,
            token_id: 3,
            sequence_number: 51,
            request_id: 9,
        }
    }

    fn with_headroom(body: &[u8]) -> BytesMut {
        let mut b = BytesMut::with_capacity(SYMMETRIC_HEADROOM + body.len() + 64);
        b.put_bytes(0, SYMMETRIC_HEADROOM);
        b.extend_from_slice(body);
        b
    }

    fn combos() -> Vec<(SecurityPolicy, MessageSecurityMode)> {
        let mut v = vec![(SecurityPolicy::None, MessageSecurityMode::None)];
        for p in SecurityPolicy::ALL.into_iter().filter(|p| !p.is_none()) {
            for m in MODES {
                v.push((p, m));
            }
        }
        v
    }

    #[test]
    fn symmetric_round_trip_all_sizes() {
        for (policy, mode) in combos() {
            let k = keys(policy);
            for len in 0..=100usize {
                let body: Vec<u8> = (0..len).map(|i| i as u8).collect();
                let mut buf = with_headroom(&body);
                seal_symmetric(&mut buf, &info(), policy, mode, &k).unwrap();
                assert_eq!(
                    buf.len(),
                    symmetric_chunk_size(policy, mode, len),
                    "{policy} {mode:?} {len}"
                );
                assert_eq!(
                    u32::from_le_bytes(buf[4..8].try_into().unwrap()) as usize,
                    buf.len()
                );
                if encrypts(mode) {
                    assert_eq!((buf.len() - SYMMETRIC_HEADER_SIZE) % 16, 0);
                    // body is not visible in clear
                    if len >= 16 {
                        assert!(!buf.windows(16).any(|w| w == &body[..16]));
                    }
                } else {
                    assert_eq!(&buf[SYMMETRIC_HEADROOM..SYMMETRIC_HEADROOM + len], &body[..]);
                }
                assert_eq!(symmetric_token_id(&buf), Some(3));
                let opened = open_symmetric(buf, policy, mode, &k).unwrap();
                assert_eq!(opened.sequence_number, 51);
                assert_eq!(opened.request_id, 9);
                assert_eq!(&opened.body[..], &body[..]);
            }
        }
    }

    #[test]
    fn symmetric_max_body_fills_chunk() {
        for (policy, mode) in combos() {
            for chunk_size in [8192usize, 8193, 8200, 65535, 65536] {
                let max = symmetric_max_body_size(policy, mode, chunk_size);
                assert!(
                    symmetric_chunk_size(policy, mode, max) <= chunk_size,
                    "{policy} {mode:?} {chunk_size}"
                );
                assert!(
                    symmetric_chunk_size(policy, mode, max + 1) > chunk_size,
                    "{policy} {mode:?} {chunk_size}"
                );
            }
        }
        // known values for 8192-byte chunks
        let b = SecurityPolicy::Basic256Sha256;
        assert_eq!(
            symmetric_max_body_size(SecurityPolicy::None, MessageSecurityMode::None, 8192),
            8168
        );
        assert_eq!(symmetric_max_body_size(b, MessageSecurityMode::Sign, 8192), 8136);
        // (8192 - 16) / 16 * 16 = 8176 - 8 - 32 - 1
        assert_eq!(
            symmetric_max_body_size(b, MessageSecurityMode::SignAndEncrypt, 8192),
            8135
        );
    }

    #[test]
    fn symmetric_tampering_detected() {
        for (policy, mode) in combos().into_iter().filter(|(_, m)| signs(*m)) {
            let k = keys(policy);
            let mut buf = with_headroom(b"hello secure world");
            seal_symmetric(&mut buf, &info(), policy, mode, &k).unwrap();
            for i in 0..buf.len() {
                let mut t = buf.clone();
                t[i] ^= 0x01;
                let e = open_symmetric(t, policy, mode, &k).unwrap_err();
                assert_eq!(
                    e.status_code(),
                    StatusCode::BAD_SECURITY_CHECKS_FAILED,
                    "{policy} {mode:?} byte {i}"
                );
            }
            // truncated / wrong key
            let t = BytesMut::from(&buf[..buf.len() - 16]);
            assert!(open_symmetric(t, policy, mode, &k).is_err());
            assert!(open_symmetric(buf.clone(), policy, mode, &keys(policy)).is_err());
        }
    }

    #[test]
    fn open_symmetric_rejects_short_chunks() {
        let k = keys(SecurityPolicy::None);
        assert!(
            open_symmetric(
                BytesMut::from(&[0u8; 10][..]),
                SecurityPolicy::None,
                MessageSecurityMode::None,
                &k
            )
            .is_err()
        );
        let k = keys(SecurityPolicy::Basic256Sha256);
        for len in [16usize, 24, 32, 48] {
            assert!(
                open_symmetric(
                    BytesMut::from(&vec![0u8; len][..]),
                    SecurityPolicy::Basic256Sha256,
                    MessageSecurityMode::SignAndEncrypt,
                    &k
                )
                .is_err()
            );
        }
    }

    #[test]
    fn asymmetric_header_round_trip_and_limits() {
        let h = AsymmetricSecurityHeader {
            security_policy_uri: SecurityPolicy::Basic256Sha256.uri().into(),
            sender_certificate: Some(vec![1, 2, 3]),
            receiver_certificate_thumbprint: Some(vec![9; 20]),
        };
        let mut buf = BytesMut::new();
        h.encode(&mut buf).unwrap();
        assert_eq!(buf.len(), h.byte_len());
        assert_eq!(AsymmetricSecurityHeader::decode(&buf).unwrap(), (h, buf.len()));
        let bad = AsymmetricSecurityHeader {
            receiver_certificate_thumbprint: Some(vec![9; 19]),
            ..Default::default()
        };
        let mut buf = BytesMut::new();
        bad.encode(&mut buf).unwrap();
        assert!(AsymmetricSecurityHeader::decode(&buf).is_err());
        let mut buf = BytesMut::new();
        buf.put_i32_le(2000);
        buf.put_bytes(b'x', 2000);
        assert!(AsymmetricSecurityHeader::decode(&buf).is_err());
    }

    #[test]
    fn asymmetric_sizes() {
        let p = SecurityPolicy::Basic256Sha256;
        let s = AsymmetricSizes::new(p, 2048, 2048);
        assert_eq!(
            (s.plain_block, s.cipher_block, s.signature, s.extra_padding),
            (214, 256, 256, false)
        );
        let s = AsymmetricSizes::new(p, 2048, 4096);
        assert_eq!(
            (s.plain_block, s.cipher_block, s.signature, s.extra_padding),
            (470, 512, 256, true)
        );
        let s = AsymmetricSizes::new(SecurityPolicy::Aes256Sha256RsaPss, 3072, 3072);
        assert_eq!(
            (s.plain_block, s.cipher_block, s.signature, s.extra_padding),
            (318, 384, 384, true)
        );
        for body in 0..1000 {
            let plain = SEQUENCE_HEADER_SIZE + body + 2 + s.signature + s.padding(body);
            assert_eq!(plain % 318, 0);
        }
        let s = AsymmetricSizes::new(p, 2048, 2048);
        let max = s.max_body_size(100, 8192);
        assert!(100 + s.cipher_len(max) <= 8192);
        assert!(100 + s.cipher_len(max + 1) > 8192);
    }
}
