//! Connection protocol messages: Hello, Acknowledge, Error, ReverseHello (OPC 10000-6 §7.1.2).

use bytes::{BufMut, BytesMut};
use opcua_rs_types::{Decoder, DecodingOptions, StatusCode};

use crate::header::{ChunkType, MESSAGE_HEADER_SIZE, MessageHeader, MessageType};
use crate::limits::{MAX_ENDPOINT_URL_LENGTH, MAX_ERROR_REASON_LENGTH};
use crate::{TransportError, TransportResult};

/// Maximum length of the `ServerUri` of a ReverseHello message.
pub const MAX_SERVER_URI_LENGTH: usize = 4096;

fn header_for(message_type: MessageType, body_len: usize) -> TransportResult<MessageHeader> {
    let size = u32::try_from(MESSAGE_HEADER_SIZE + body_len)
        .map_err(|_| TransportError::status(StatusCode::BAD_ENCODING_LIMITS_EXCEEDED, "message too large"))?;
    Ok(MessageHeader::new(message_type, ChunkType::Final, size))
}

fn string_len(s: &str) -> usize {
    4 + s.len()
}

fn put_string(buf: &mut BytesMut, s: &str) {
    // lengths are validated by the callers (<= 4096)
    let len = i32::try_from(s.len()).unwrap_or(i32::MAX);
    buf.put_i32_le(len);
    buf.put_slice(s.as_bytes());
}

/// Reads a String limited to `limit` bytes; a null string decodes as empty.
fn read_string(
    dec: &mut Decoder<'_>,
    what: &'static str,
    limit: usize,
    status: StatusCode,
) -> TransportResult<String> {
    let len = dec
        .read_length(what, limit)
        .map_err(|e| TransportError::status(status, e.to_string()))?;
    match len {
        None => Ok(String::new()),
        Some(n) => {
            let bytes = dec.read_bytes(n)?;
            String::from_utf8(bytes.to_vec())
                .map_err(|_| TransportError::status(status, format!("{what} is not valid UTF-8")))
        }
    }
}

fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default()
}

/// Hello message sent by the client right after connecting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloMessage {
    /// Protocol version requested by the client (0).
    pub protocol_version: u32,
    /// Largest chunk the client can receive.
    pub receive_buffer_size: u32,
    /// Largest chunk the client will send.
    pub send_buffer_size: u32,
    /// Largest response message the client accepts (`0` = unlimited).
    pub max_message_size: u32,
    /// Largest number of chunks per response the client accepts (`0` = unlimited).
    pub max_chunk_count: u32,
    /// URL of the endpoint the client wants to reach (at most 4096 bytes).
    pub endpoint_url: String,
}

impl HelloMessage {
    /// Encodes the complete message, header included. An `endpoint_url` longer than 4096
    /// bytes fails with `BadTcpEndpointUrlInvalid`.
    pub fn encode(&self) -> TransportResult<BytesMut> {
        if self.endpoint_url.len() > MAX_ENDPOINT_URL_LENGTH {
            return Err(TransportError::status(
                StatusCode::BAD_TCP_ENDPOINT_URL_INVALID,
                "endpoint URL longer than 4096 bytes",
            ));
        }
        let body = 20 + string_len(&self.endpoint_url);
        let mut buf = BytesMut::with_capacity(MESSAGE_HEADER_SIZE + body);
        header_for(MessageType::Hello, body)?.write_to(&mut buf);
        buf.put_u32_le(self.protocol_version);
        buf.put_u32_le(self.receive_buffer_size);
        buf.put_u32_le(self.send_buffer_size);
        buf.put_u32_le(self.max_message_size);
        buf.put_u32_le(self.max_chunk_count);
        put_string(&mut buf, &self.endpoint_url);
        Ok(buf)
    }

    /// Decodes the body of a `HEL` message (after the 8-byte header).
    pub fn decode(body: &[u8]) -> TransportResult<Self> {
        let opts = DecodingOptions::default();
        let mut dec = Decoder::new(body, &opts);
        Ok(Self {
            protocol_version: dec.read_u32()?,
            receive_buffer_size: dec.read_u32()?,
            send_buffer_size: dec.read_u32()?,
            max_message_size: dec.read_u32()?,
            max_chunk_count: dec.read_u32()?,
            endpoint_url: read_string(
                &mut dec,
                "EndpointUrl",
                MAX_ENDPOINT_URL_LENGTH,
                StatusCode::BAD_TCP_ENDPOINT_URL_INVALID,
            )?,
        })
    }
}

/// Acknowledge message sent by the server in answer to a Hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcknowledgeMessage {
    /// Protocol version supported by the server (0).
    pub protocol_version: u32,
    /// Largest chunk the server can receive.
    pub receive_buffer_size: u32,
    /// Largest chunk the server will send.
    pub send_buffer_size: u32,
    /// Largest request message the server accepts (`0` = unlimited).
    pub max_message_size: u32,
    /// Largest number of chunks per request the server accepts (`0` = unlimited).
    pub max_chunk_count: u32,
}

impl AcknowledgeMessage {
    /// Encodes the complete message, header included.
    pub fn encode(&self) -> BytesMut {
        let mut buf = BytesMut::with_capacity(MESSAGE_HEADER_SIZE + 20);
        MessageHeader::new(MessageType::Acknowledge, ChunkType::Final, 28).write_to(&mut buf);
        buf.put_u32_le(self.protocol_version);
        buf.put_u32_le(self.receive_buffer_size);
        buf.put_u32_le(self.send_buffer_size);
        buf.put_u32_le(self.max_message_size);
        buf.put_u32_le(self.max_chunk_count);
        buf
    }

    /// Decodes the body of an `ACK` message.
    pub fn decode(body: &[u8]) -> TransportResult<Self> {
        let opts = DecodingOptions::default();
        let mut dec = Decoder::new(body, &opts);
        Ok(Self {
            protocol_version: dec.read_u32()?,
            receive_buffer_size: dec.read_u32()?,
            send_buffer_size: dec.read_u32()?,
            max_message_size: dec.read_u32()?,
            max_chunk_count: dec.read_u32()?,
        })
    }
}

/// Error message: sent before closing the connection (also the body of an abort chunk).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorMessage {
    /// Error status code.
    pub error: StatusCode,
    /// Human readable reason (at most 4096 bytes, truncated on encoding).
    pub reason: String,
}

impl ErrorMessage {
    /// Creates an error message.
    pub fn new(error: StatusCode, reason: impl Into<String>) -> Self {
        Self {
            error,
            reason: reason.into(),
        }
    }

    /// Size of the encoded body (status code + reason).
    pub fn body_len(&self) -> usize {
        4 + string_len(truncate_utf8(&self.reason, MAX_ERROR_REASON_LENGTH))
    }

    /// Appends the body (status code + reason) to `buf`, as used in `ERR` messages and
    /// abort (`A`) chunks.
    pub fn encode_body(&self, buf: &mut BytesMut) {
        buf.put_u32_le(self.error.bits());
        put_string(buf, truncate_utf8(&self.reason, MAX_ERROR_REASON_LENGTH));
    }

    /// Encodes a complete `ERR` message, header included.
    pub fn encode(&self) -> BytesMut {
        let body = self.body_len();
        let mut buf = BytesMut::with_capacity(MESSAGE_HEADER_SIZE + body);
        // body <= 4 + 4 + 4096: always fits in u32
        let size = u32::try_from(MESSAGE_HEADER_SIZE + body).unwrap_or(u32::MAX);
        MessageHeader::new(MessageType::Error, ChunkType::Final, size).write_to(&mut buf);
        self.encode_body(&mut buf);
        buf
    }

    /// Decodes the body of an `ERR` message or abort chunk. A reason longer than 4096
    /// bytes or not valid UTF-8 fails with `BadDecodingError`. Control characters of the
    /// reason (chosen by the peer, and logged) are replaced with U+FFFD, so that a peer
    /// cannot forge log lines or terminal escape sequences.
    pub fn decode(body: &[u8]) -> TransportResult<Self> {
        let opts = DecodingOptions::default();
        let mut dec = Decoder::new(body, &opts);
        let error = StatusCode::from_u32(dec.read_u32()?);
        let mut reason = read_string(
            &mut dec,
            "Reason",
            MAX_ERROR_REASON_LENGTH,
            StatusCode::BAD_DECODING_ERROR,
        )?;
        if reason.chars().any(char::is_control) {
            reason = reason
                .chars()
                .map(|c| if c.is_control() { '\u{fffd}' } else { c })
                .collect();
        }
        Ok(Self { error, reason })
    }

    /// Turns the message into a [`TransportError::Status`].
    pub fn into_error(self) -> TransportError {
        TransportError::Status(self.error, self.reason)
    }
}

/// ReverseHello message (reverse connect). Decoded for completeness; this implementation
/// does not initiate reverse connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverseHelloMessage {
    /// Application URI of the server.
    pub server_uri: String,
    /// Endpoint URL the client should use.
    pub endpoint_url: String,
}

impl ReverseHelloMessage {
    /// Encodes the complete message, header included.
    pub fn encode(&self) -> TransportResult<BytesMut> {
        if self.server_uri.len() > MAX_SERVER_URI_LENGTH || self.endpoint_url.len() > MAX_ENDPOINT_URL_LENGTH
        {
            return Err(TransportError::status(
                StatusCode::BAD_TCP_ENDPOINT_URL_INVALID,
                "ReverseHello string too long",
            ));
        }
        let body = string_len(&self.server_uri) + string_len(&self.endpoint_url);
        let mut buf = BytesMut::with_capacity(MESSAGE_HEADER_SIZE + body);
        header_for(MessageType::ReverseHello, body)?.write_to(&mut buf);
        put_string(&mut buf, &self.server_uri);
        put_string(&mut buf, &self.endpoint_url);
        Ok(buf)
    }

    /// Decodes the body of an `RHE` message.
    pub fn decode(body: &[u8]) -> TransportResult<Self> {
        let opts = DecodingOptions::default();
        let mut dec = Decoder::new(body, &opts);
        Ok(Self {
            server_uri: read_string(
                &mut dec,
                "ServerUri",
                MAX_SERVER_URI_LENGTH,
                StatusCode::BAD_TCP_ENDPOINT_URL_INVALID,
            )?,
            endpoint_url: read_string(
                &mut dec,
                "EndpointUrl",
                MAX_ENDPOINT_URL_LENGTH,
                StatusCode::BAD_TCP_ENDPOINT_URL_INVALID,
            )?,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn hello_round_trip() {
        let h = HelloMessage {
            protocol_version: 0,
            receive_buffer_size: 65536,
            send_buffer_size: 65536,
            max_message_size: 16 << 20,
            max_chunk_count: 4096,
            endpoint_url: "opc.tcp://localhost:4840/UA".into(),
        };
        let buf = h.encode().unwrap();
        assert_eq!(&buf[..4], b"HELF");
        assert_eq!(
            u32::from_le_bytes(buf[4..8].try_into().unwrap()) as usize,
            buf.len()
        );
        assert_eq!(HelloMessage::decode(&buf[8..]).unwrap(), h);
    }

    #[test]
    fn hello_endpoint_url_limit() {
        let mut h = HelloMessage {
            protocol_version: 0,
            receive_buffer_size: 8192,
            send_buffer_size: 8192,
            max_message_size: 0,
            max_chunk_count: 0,
            endpoint_url: "x".repeat(4096),
        };
        assert!(h.encode().is_ok());
        h.endpoint_url.push('x');
        assert_eq!(
            h.encode().unwrap_err().status_code(),
            StatusCode::BAD_TCP_ENDPOINT_URL_INVALID
        );
        // forged length on the wire
        let mut body = vec![0u8; 20];
        body.extend_from_slice(&4097i32.to_le_bytes());
        body.extend(std::iter::repeat_n(b'x', 4097));
        assert_eq!(
            HelloMessage::decode(&body).unwrap_err().status_code(),
            StatusCode::BAD_TCP_ENDPOINT_URL_INVALID
        );
        // length larger than the input
        let mut body = vec![0u8; 20];
        body.extend_from_slice(&100i32.to_le_bytes());
        assert!(HelloMessage::decode(&body).is_err());
        // truncated
        assert!(HelloMessage::decode(&[0u8; 10]).is_err());
    }

    /// Regression (security review): the reason of an ERR message is peer-controlled and
    /// ends up in logs and `close_reason()`.
    #[test]
    fn error_reason_control_characters_are_replaced() {
        let msg = ErrorMessage::new(
            StatusCode::BAD_TIMEOUT,
            "bad\r\n2026-01-01 INFO forged line \u{1b}[31mred",
        )
        .encode();
        let decoded = ErrorMessage::decode(&msg[8..]).unwrap();
        assert_eq!(decoded.error, StatusCode::BAD_TIMEOUT);
        assert!(
            !decoded.reason.chars().any(char::is_control),
            "{:?}",
            decoded.reason
        );
        assert!(decoded.reason.starts_with("bad\u{fffd}\u{fffd}2026"));
    }

    #[test]
    fn ack_round_trip() {
        let a = AcknowledgeMessage {
            protocol_version: 0,
            receive_buffer_size: 8192,
            send_buffer_size: 65536,
            max_message_size: 0,
            max_chunk_count: 0,
        };
        let buf = a.encode();
        assert_eq!(buf.len(), 28);
        assert_eq!(&buf[..8], b"ACKF\x1c\0\0\0");
        assert_eq!(AcknowledgeMessage::decode(&buf[8..]).unwrap(), a);
    }

    #[test]
    fn error_round_trip_and_wire_format() {
        let e = ErrorMessage::new(StatusCode::BAD_TCP_MESSAGE_TOO_LARGE, "too big");
        let buf = e.encode();
        assert_eq!(&buf[..4], b"ERRF");
        assert_eq!(buf.len(), 8 + 4 + 4 + 7);
        assert_eq!(&buf[8..12], &0x8080_0000u32.to_le_bytes());
        assert_eq!(&buf[12..16], &7i32.to_le_bytes());
        assert_eq!(ErrorMessage::decode(&buf[8..]).unwrap(), e);
        // long reasons are truncated to 4096 bytes on a char boundary
        let long = ErrorMessage::new(StatusCode::BAD_INTERNAL_ERROR, "é".repeat(3000));
        let buf = long.encode();
        let d = ErrorMessage::decode(&buf[8..]).unwrap();
        assert_eq!(d.reason.len(), 4096);
        // null reason
        let mut body = 0x8000_0000u32.to_le_bytes().to_vec();
        body.extend_from_slice(&(-1i32).to_le_bytes());
        assert_eq!(ErrorMessage::decode(&body).unwrap().reason, "");
    }

    #[test]
    fn reverse_hello_round_trip() {
        let r = ReverseHelloMessage {
            server_uri: "urn:server".into(),
            endpoint_url: "opc.tcp://h:4840".into(),
        };
        let buf = r.encode().unwrap();
        assert_eq!(&buf[..4], b"RHEF");
        assert_eq!(ReverseHelloMessage::decode(&buf[8..]).unwrap(), r);
    }
}
