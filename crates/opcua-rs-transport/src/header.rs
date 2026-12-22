//! Message header framing (OPC 10000-6 §7.1.2.2).

use bytes::BufMut;
use opcua_rs_types::StatusCode;

use crate::{TransportError, TransportResult};

/// Size of the message header common to every OPC UA TCP message.
pub const MESSAGE_HEADER_SIZE: usize = 8;
/// Size of the header of `MSG` / `OPN` / `CLO` messages (message header + SecureChannelId).
pub const SECURE_MESSAGE_HEADER_SIZE: usize = 12;

/// Type of an OPC UA TCP message (first three bytes of the header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageType {
    /// `HEL`: Hello, client → server.
    Hello,
    /// `ACK`: Acknowledge, server → client.
    Acknowledge,
    /// `ERR`: Error, server → client (then the connection is closed).
    Error,
    /// `RHE`: ReverseHello, server → client (reverse connect; accepted by the framing and
    /// ignored by this implementation).
    ReverseHello,
    /// `MSG`: secure channel service message.
    Message,
    /// `OPN`: OpenSecureChannel.
    OpenSecureChannel,
    /// `CLO`: CloseSecureChannel.
    CloseSecureChannel,
}

impl MessageType {
    /// The three ASCII bytes on the wire.
    pub const fn as_bytes(self) -> [u8; 3] {
        match self {
            Self::Hello => *b"HEL",
            Self::Acknowledge => *b"ACK",
            Self::Error => *b"ERR",
            Self::ReverseHello => *b"RHE",
            Self::Message => *b"MSG",
            Self::OpenSecureChannel => *b"OPN",
            Self::CloseSecureChannel => *b"CLO",
        }
    }

    /// Parses the three ASCII bytes of the header; unknown types return `None`.
    pub fn from_bytes(bytes: [u8; 3]) -> Option<Self> {
        Some(match &bytes {
            b"HEL" => Self::Hello,
            b"ACK" => Self::Acknowledge,
            b"ERR" => Self::Error,
            b"RHE" => Self::ReverseHello,
            b"MSG" => Self::Message,
            b"OPN" => Self::OpenSecureChannel,
            b"CLO" => Self::CloseSecureChannel,
            _ => return None,
        })
    }

    /// `true` for the secure channel messages `MSG`, `OPN` and `CLO`, which carry a
    /// SecureChannelId and may be split into chunks.
    pub const fn is_secure(self) -> bool {
        matches!(
            self,
            Self::Message | Self::OpenSecureChannel | Self::CloseSecureChannel
        )
    }
}

/// Chunk type (fourth byte of the header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChunkType {
    /// `F`: final chunk of a message.
    Final,
    /// `C`: intermediate chunk.
    Intermediate,
    /// `A`: final chunk of an aborted message (the body holds an error code and a reason).
    Abort,
}

impl ChunkType {
    /// ASCII byte on the wire.
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Final => b'F',
            Self::Intermediate => b'C',
            Self::Abort => b'A',
        }
    }

    /// Parses the ASCII byte; anything else returns `None`.
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            b'F' => Some(Self::Final),
            b'C' => Some(Self::Intermediate),
            b'A' => Some(Self::Abort),
            _ => None,
        }
    }
}

/// The 8-byte header of every OPC UA TCP message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageHeader {
    /// Message type.
    pub message_type: MessageType,
    /// Chunk type (always `Final` for `HEL`, `ACK`, `ERR`, `RHE`).
    pub chunk_type: ChunkType,
    /// Total size of the chunk, header included.
    pub message_size: u32,
}

impl MessageHeader {
    /// Creates a header.
    pub const fn new(message_type: MessageType, chunk_type: ChunkType, message_size: u32) -> Self {
        Self {
            message_type,
            chunk_type,
            message_size,
        }
    }

    /// Decodes and validates a header: known message type, valid chunk type (`F` only for
    /// the connection protocol messages) and a size large enough for the header itself.
    ///
    /// Unknown message or chunk types fail with `BadTcpMessageTypeInvalid`. The size is
    /// *not* checked against the receive buffer size here (see [`crate::TcpCodec`]).
    pub fn decode(bytes: [u8; MESSAGE_HEADER_SIZE]) -> TransportResult<Self> {
        let [t0, t1, t2, c, s0, s1, s2, s3] = bytes;
        let message_type = MessageType::from_bytes([t0, t1, t2]).ok_or_else(|| {
            TransportError::status(StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID, "unknown message type")
        })?;
        let chunk_type = ChunkType::from_byte(c).ok_or_else(|| {
            TransportError::status(StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID, "unknown chunk type")
        })?;
        if !message_type.is_secure() && chunk_type != ChunkType::Final {
            return Err(TransportError::status(
                StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID,
                "connection protocol messages cannot be chunked",
            ));
        }
        let message_size = u32::from_le_bytes([s0, s1, s2, s3]);
        let min = if message_type.is_secure() {
            SECURE_MESSAGE_HEADER_SIZE
        } else {
            MESSAGE_HEADER_SIZE
        };
        if (message_size as usize) < min {
            return Err(TransportError::status(
                StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID,
                "message size smaller than its header",
            ));
        }
        Ok(Self {
            message_type,
            chunk_type,
            message_size,
        })
    }

    /// Encodes the header.
    pub fn encode(&self) -> [u8; MESSAGE_HEADER_SIZE] {
        let [t0, t1, t2] = self.message_type.as_bytes();
        let [s0, s1, s2, s3] = self.message_size.to_le_bytes();
        [t0, t1, t2, self.chunk_type.as_byte(), s0, s1, s2, s3]
    }

    /// Appends the encoded header to `buf`.
    pub fn write_to<B: BufMut + ?Sized>(&self, buf: &mut B) {
        buf.put_slice(&self.encode());
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn round_trip_all_types() {
        for t in [
            MessageType::Hello,
            MessageType::Acknowledge,
            MessageType::Error,
            MessageType::ReverseHello,
            MessageType::Message,
            MessageType::OpenSecureChannel,
            MessageType::CloseSecureChannel,
        ] {
            let chunk_types: &[ChunkType] = if t.is_secure() {
                &[ChunkType::Final, ChunkType::Intermediate, ChunkType::Abort]
            } else {
                &[ChunkType::Final]
            };
            for &c in chunk_types {
                let h = MessageHeader::new(t, c, 1234);
                assert_eq!(MessageHeader::decode(h.encode()).unwrap(), h);
            }
        }
    }

    #[test]
    fn wire_layout() {
        let h = MessageHeader::new(MessageType::Message, ChunkType::Final, 0x74);
        assert_eq!(h.encode(), [b'M', b'S', b'G', b'F', 0x74, 0, 0, 0]);
    }

    #[test]
    fn rejects_unknown_and_invalid() {
        let code = |b: [u8; 8]| MessageHeader::decode(b).unwrap_err().status_code();
        assert_eq!(code(*b"XYZF\x10\0\0\0"), StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID);
        assert_eq!(code(*b"MSGX\x10\0\0\0"), StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID);
        assert_eq!(code(*b"HELC\x10\0\0\0"), StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID);
        assert_eq!(code(*b"ERRA\x10\0\0\0"), StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID);
        // too small for the header
        assert_eq!(code(*b"HELF\x07\0\0\0"), StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID);
        assert_eq!(code(*b"MSGF\x0b\0\0\0"), StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID);
        assert!(MessageHeader::decode(*b"MSGF\x0c\0\0\0").is_ok());
    }
}
