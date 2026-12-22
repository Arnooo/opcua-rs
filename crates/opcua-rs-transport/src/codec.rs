//! Framed reader / writer of OPC UA TCP chunks.

use bytes::{Bytes, BytesMut};
use opcua_rs_types::StatusCode;
use tokio_util::codec::{Decoder, Encoder};

use crate::header::{MESSAGE_HEADER_SIZE, MessageHeader, SECURE_MESSAGE_HEADER_SIZE};
use crate::limits::PRE_HANDSHAKE_MAX_CHUNK_SIZE;
use crate::{TransportError, TransportResult};

/// One complete chunk as read from the wire.
#[derive(Debug)]
pub struct Chunk {
    /// The validated header.
    pub header: MessageHeader,
    /// The whole chunk, header included (`data.len() == header.message_size`). Mutable so
    /// that the secure channel can decrypt it in place.
    pub data: BytesMut,
}

impl Chunk {
    /// The bytes after the 8-byte message header.
    pub fn body(&self) -> &[u8] {
        self.data.get(MESSAGE_HEADER_SIZE..).unwrap_or_default()
    }

    /// The SecureChannelId of `MSG` / `OPN` / `CLO` chunks.
    pub fn secure_channel_id(&self) -> Option<u32> {
        if !self.header.message_type.is_secure() {
            return None;
        }
        let b = self.data.get(MESSAGE_HEADER_SIZE..SECURE_MESSAGE_HEADER_SIZE)?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    }
}

/// `tokio_util` codec for OPC UA TCP chunks.
///
/// Decoding validates the 8-byte header (known message / chunk type) and checks
/// `MessageSize` against the maximum chunk size *before* buffering the body, so a peer
/// can never make it allocate more than `max_chunk_size` bytes per chunk. Oversized chunks
/// fail with `BadTcpMessageTooLarge`, unknown types with `BadTcpMessageTypeInvalid`.
///
/// Encoding writes pre-built chunks (`Bytes`) as they are.
#[derive(Debug)]
pub struct TcpCodec {
    max_chunk_size: usize,
    pending: Option<MessageHeader>,
}

impl Default for TcpCodec {
    fn default() -> Self {
        Self::new(PRE_HANDSHAKE_MAX_CHUNK_SIZE)
    }
}

impl TcpCodec {
    /// Creates a codec accepting chunks of at most `max_chunk_size` bytes (header included).
    pub fn new(max_chunk_size: usize) -> Self {
        Self {
            max_chunk_size: max_chunk_size.max(SECURE_MESSAGE_HEADER_SIZE),
            pending: None,
        }
    }

    /// Current maximum chunk size.
    pub fn max_chunk_size(&self) -> usize {
        self.max_chunk_size
    }

    /// Changes the maximum chunk size (after the Hello / Acknowledge negotiation).
    pub fn set_max_chunk_size(&mut self, max_chunk_size: usize) {
        self.max_chunk_size = max_chunk_size.max(SECURE_MESSAGE_HEADER_SIZE);
    }

    /// Decodes and checks a header against the size limit.
    fn read_header(&self, src: &[u8]) -> TransportResult<Option<MessageHeader>> {
        let Some(raw) = src.get(..MESSAGE_HEADER_SIZE) else {
            return Ok(None);
        };
        let mut bytes = [0u8; MESSAGE_HEADER_SIZE];
        bytes.copy_from_slice(raw);
        let header = MessageHeader::decode(bytes)?;
        if header.message_size as usize > self.max_chunk_size {
            return Err(TransportError::status(
                StatusCode::BAD_TCP_MESSAGE_TOO_LARGE,
                format!(
                    "chunk of {} bytes exceeds the receive buffer size {}",
                    header.message_size, self.max_chunk_size
                ),
            ));
        }
        Ok(Some(header))
    }
}

impl Decoder for TcpCodec {
    type Item = Chunk;
    type Error = TransportError;

    fn decode(&mut self, src: &mut BytesMut) -> TransportResult<Option<Chunk>> {
        let header = match self.pending {
            Some(h) => h,
            None => match self.read_header(src)? {
                Some(h) => {
                    self.pending = Some(h);
                    h
                }
                None => return Ok(None),
            },
        };
        let size = header.message_size as usize;
        if src.len() < size {
            // bounded by max_chunk_size (checked above)
            src.reserve(size - src.len());
            return Ok(None);
        }
        self.pending = None;
        Ok(Some(Chunk {
            header,
            data: src.split_to(size),
        }))
    }

    fn decode_eof(&mut self, buf: &mut BytesMut) -> TransportResult<Option<Chunk>> {
        match self.decode(buf)? {
            Some(c) => Ok(Some(c)),
            None if buf.is_empty() => Ok(None),
            None => Err(TransportError::Closed),
        }
    }
}

impl Encoder<Bytes> for TcpCodec {
    type Error = TransportError;

    fn encode(&mut self, item: Bytes, dst: &mut BytesMut) -> TransportResult<()> {
        dst.extend_from_slice(&item);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::cast_possible_truncation
    )]
    use super::*;
    use crate::header::{ChunkType, MessageType};

    fn chunk(t: MessageType, c: ChunkType, body: &[u8]) -> Vec<u8> {
        let size = (8 + body.len()) as u32;
        let mut v = MessageHeader::new(t, c, size).encode().to_vec();
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn decodes_byte_by_byte() {
        let mut codec = TcpCodec::new(8192);
        let mut wire = chunk(
            MessageType::Message,
            ChunkType::Intermediate,
            &[1, 2, 3, 4, 5, 6, 7, 8],
        );
        wire.extend(chunk(MessageType::Hello, ChunkType::Final, &[9; 20]));
        let mut src = BytesMut::new();
        let mut out = Vec::new();
        for b in wire {
            src.extend_from_slice(&[b]);
            while let Some(c) = codec.decode(&mut src).unwrap() {
                out.push(c);
            }
        }
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].header.message_type, MessageType::Message);
        assert_eq!(out[0].header.chunk_type, ChunkType::Intermediate);
        assert_eq!(out[0].secure_channel_id(), Some(0x0403_0201));
        assert_eq!(out[0].body(), &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(out[1].header.message_type, MessageType::Hello);
        assert_eq!(out[1].secure_channel_id(), None);
        assert_eq!(out[1].data.len(), 28);
    }

    #[test]
    fn rejects_oversized_before_buffering() {
        let mut codec = TcpCodec::new(8192);
        let mut src =
            BytesMut::from(&MessageHeader::new(MessageType::Message, ChunkType::Final, 8193).encode()[..]);
        let e = codec.decode(&mut src).unwrap_err();
        assert_eq!(e.status_code(), StatusCode::BAD_TCP_MESSAGE_TOO_LARGE);
        // nothing was reserved for the body
        assert!(src.capacity() < 8193);
        let mut codec = TcpCodec::new(8192);
        let mut src = BytesMut::from(
            &MessageHeader::new(MessageType::Message, ChunkType::Final, u32::MAX).encode()[..],
        );
        assert!(codec.decode(&mut src).is_err());
    }

    #[test]
    fn rejects_unknown_type() {
        let mut codec = TcpCodec::default();
        let mut src = BytesMut::from(&b"GETF\x10\0\0\0"[..]);
        assert_eq!(
            codec.decode(&mut src).unwrap_err().status_code(),
            StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID
        );
        // e.g. an HTTP request
        let mut src = BytesMut::from(&b"GET / HTTP/1.1\r\n"[..]);
        assert!(TcpCodec::default().decode(&mut src).is_err());
    }

    #[test]
    fn truncated_at_eof() {
        let mut codec = TcpCodec::default();
        let mut src = BytesMut::from(&chunk(MessageType::Hello, ChunkType::Final, &[0; 10])[..15]);
        assert!(matches!(codec.decode_eof(&mut src), Err(TransportError::Closed)));
        let mut empty = BytesMut::new();
        assert!(TcpCodec::default().decode_eof(&mut empty).unwrap().is_none());
    }

    proptest::proptest! {
        #[test]
        fn never_panics_and_respects_limit(data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2000)) {
            let mut codec = TcpCodec::new(8192);
            let mut src = BytesMut::from(&data[..]);
            while let Ok(Some(c)) = codec.decode(&mut src) {
                proptest::prop_assert!(c.data.len() <= 8192);
                proptest::prop_assert_eq!(c.data.len(), c.header.message_size as usize);
            }
        }
    }
}
