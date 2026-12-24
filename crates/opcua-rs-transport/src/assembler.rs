//! Reassembly of chunked messages (port of node-opcua-chunkmanager / packet-assembler).

use std::collections::HashMap;

use bytes::{Bytes, BytesMut};
use opcua_rs_types::StatusCode;

use crate::header::ChunkType;
use crate::{TransportError, TransportResult};

/// Limits of a [`ChunkAssembler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssemblerLimits {
    /// Maximum size of one reassembled message body (`0` = unlimited).
    pub max_message_size: usize,
    /// Maximum number of chunks of one message (`0` = unlimited).
    pub max_chunk_count: usize,
    /// Maximum number of messages being reassembled at the same time (interleaved
    /// request ids).
    pub max_partial_messages: usize,
    /// Maximum number of bytes buffered for all partial messages together (`0` = same as
    /// `max_message_size`).
    pub max_buffered_bytes: usize,
}

impl Default for AssemblerLimits {
    fn default() -> Self {
        Self {
            max_message_size: 16 * 1024 * 1024,
            max_chunk_count: 4096,
            max_partial_messages: 16,
            max_buffered_bytes: 0,
        }
    }
}

#[derive(Debug, Default)]
struct Partial {
    chunks: Vec<Bytes>,
    size: usize,
}

/// Accumulates the bodies of `C` chunks until the `F` chunk of the same request id.
///
/// Each request id is reassembled separately, so chunks of different messages may be
/// interleaved. Limits are checked on every chunk, before buffering it:
/// message size and chunk count fail with `BadTcpMessageTooLarge`, too many
/// concurrent partial messages with `BadTcpNotEnoughResources`. After an error the caller
/// is expected to close the connection.
///
/// A single-chunk message is returned without copying.
#[derive(Debug)]
pub struct ChunkAssembler {
    limits: AssemblerLimits,
    partial: HashMap<u32, Partial>,
    buffered: usize,
    /// Number of buffered chunks.
    chunks: usize,
}

/// Memory of a buffered chunk besides its content. Without limit on the number of chunks, empty ones
/// would otherwise take memory without end.
const CHUNK_OVERHEAD: usize = 64;
/// Overhead always allowed, whatever the limit of the content.
const MIN_OVERHEAD: usize = 64 * 1024;

impl ChunkAssembler {
    /// Creates an assembler.
    pub fn new(limits: AssemblerLimits) -> Self {
        Self {
            limits,
            partial: HashMap::new(),
            buffered: 0,
            chunks: 0,
        }
    }

    /// The limits in force.
    pub fn limits(&self) -> &AssemblerLimits {
        &self.limits
    }

    fn max_message(&self) -> usize {
        if self.limits.max_message_size == 0 {
            usize::MAX
        } else {
            self.limits.max_message_size
        }
    }

    fn max_buffered(&self) -> usize {
        if self.limits.max_buffered_bytes == 0 {
            self.max_message()
        } else {
            self.limits.max_buffered_bytes
        }
    }

    fn too_large(msg: String) -> TransportError {
        TransportError::Status(StatusCode::BAD_TCP_MESSAGE_TOO_LARGE, msg)
    }

    /// Adds the body of a chunk (after the security headers have been removed).
    ///
    /// Returns the complete message body when `chunk_type` is `Final`. For `Abort`, the
    /// partial message is discarded and `Ok(None)` is returned (the body of the abort chunk
    /// is the caller's business, see [`crate::ErrorMessage::decode`]).
    pub fn push(
        &mut self,
        request_id: u32,
        chunk_type: ChunkType,
        body: Bytes,
    ) -> TransportResult<Option<Bytes>> {
        if chunk_type == ChunkType::Abort {
            self.abort(request_id);
            return Ok(None);
        }
        let max_message = self.max_message();
        let max_buffered = self.max_buffered();
        let max_chunks = self.limits.max_chunk_count;
        let (count, size) = self
            .partial
            .get(&request_id)
            .map_or((0, 0), |p| (p.chunks.len(), p.size));
        let new_count = count + 1;
        let new_size = size.saturating_add(body.len());
        if max_chunks != 0 && new_count > max_chunks {
            self.abort(request_id);
            return Err(Self::too_large(format!(
                "message has more than {max_chunks} chunks"
            )));
        }
        if new_size > max_message {
            self.abort(request_id);
            return Err(Self::too_large(format!(
                "message larger than {max_message} bytes"
            )));
        }
        match chunk_type {
            ChunkType::Final => {
                let Some(p) = self.partial.remove(&request_id) else {
                    return Ok(Some(body));
                };
                self.buffered = self.buffered.saturating_sub(p.size);
                self.chunks = self.chunks.saturating_sub(p.chunks.len());
                let mut out = BytesMut::with_capacity(new_size);
                for c in &p.chunks {
                    out.extend_from_slice(c);
                }
                out.extend_from_slice(&body);
                Ok(Some(out.freeze()))
            }
            _ => {
                if count == 0 && self.partial.len() >= self.limits.max_partial_messages {
                    return Err(TransportError::status(
                        StatusCode::BAD_TCP_NOT_ENOUGH_RESOURCES,
                        "too many interleaved chunked messages",
                    ));
                }
                if self.buffered.saturating_add(body.len()) > max_buffered {
                    self.abort(request_id);
                    return Err(Self::too_large(
                        "too many bytes buffered for chunked messages".into(),
                    ));
                }
                let overhead = self.chunks.saturating_add(1).saturating_mul(CHUNK_OVERHEAD);
                if overhead > max_buffered.max(MIN_OVERHEAD) {
                    self.abort(request_id);
                    return Err(Self::too_large("too many small chunks buffered".into()));
                }
                self.chunks += 1;
                self.buffered += body.len();
                let p = self.partial.entry(request_id).or_default();
                p.size = new_size;
                p.chunks.push(body);
                Ok(None)
            }
        }
    }

    /// Discards the partial message of `request_id`; returns `true` if there was one.
    pub fn abort(&mut self, request_id: u32) -> bool {
        match self.partial.remove(&request_id) {
            Some(p) => {
                self.buffered = self.buffered.saturating_sub(p.size);
                self.chunks = self.chunks.saturating_sub(p.chunks.len());
                true
            }
            None => false,
        }
    }

    /// Number of messages being reassembled.
    pub fn pending(&self) -> usize {
        self.partial.len()
    }

    /// Bytes currently buffered.
    pub fn buffered_bytes(&self) -> usize {
        self.buffered
    }

    /// Discards every partial message.
    pub fn clear(&mut self) {
        self.partial.clear();
        self.buffered = 0;
        self.chunks = 0;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn b(v: &[u8]) -> Bytes {
        Bytes::copy_from_slice(v)
    }

    #[test]
    fn single_and_multi_chunk() {
        let mut a = ChunkAssembler::new(AssemblerLimits::default());
        assert_eq!(
            a.push(1, ChunkType::Final, b(b"abc")).unwrap().unwrap(),
            b(b"abc")
        );
        assert!(a.push(2, ChunkType::Intermediate, b(b"he")).unwrap().is_none());
        assert!(a.push(2, ChunkType::Intermediate, b(b"ll")).unwrap().is_none());
        assert_eq!(a.buffered_bytes(), 4);
        assert_eq!(
            a.push(2, ChunkType::Final, b(b"o")).unwrap().unwrap(),
            b(b"hello")
        );
        assert_eq!(a.pending(), 0);
        assert_eq!(a.buffered_bytes(), 0);
    }

    /// Issue 15: chunks without content were not limited when `max_chunk_count` is 0.
    #[test]
    fn empty_chunks_are_limited() {
        let mut a = ChunkAssembler::new(AssemblerLimits {
            max_chunk_count: 0,
            max_message_size: 1 << 20,
            max_buffered_bytes: 1 << 20,
            ..AssemblerLimits::default()
        });
        let refused = (0..100_000).position(|_| a.push(1, ChunkType::Intermediate, b(b"")).is_err());
        assert_eq!(refused, Some((1 << 20) / CHUNK_OVERHEAD));
        assert_eq!((a.pending(), a.chunks), (0, 0));
    }

    #[test]
    fn interleaved_request_ids_are_isolated() {
        let mut a = ChunkAssembler::new(AssemblerLimits::default());
        a.push(1, ChunkType::Intermediate, b(b"1a")).unwrap();
        a.push(2, ChunkType::Intermediate, b(b"2a")).unwrap();
        a.push(1, ChunkType::Intermediate, b(b"1b")).unwrap();
        assert_eq!(
            a.push(2, ChunkType::Final, b(b"2b")).unwrap().unwrap(),
            b(b"2a2b")
        );
        assert_eq!(
            a.push(1, ChunkType::Final, b(b"1c")).unwrap().unwrap(),
            b(b"1a1b1c")
        );
    }

    #[test]
    fn abort_discards() {
        let mut a = ChunkAssembler::new(AssemblerLimits::default());
        a.push(7, ChunkType::Intermediate, b(b"xx")).unwrap();
        assert!(a.push(7, ChunkType::Abort, b(b"")).unwrap().is_none());
        assert_eq!(a.pending(), 0);
        assert_eq!(a.buffered_bytes(), 0);
        assert_eq!(a.push(7, ChunkType::Final, b(b"y")).unwrap().unwrap(), b(b"y"));
        assert!(!a.abort(7));
    }

    #[test]
    fn chunk_count_limit() {
        let mut a = ChunkAssembler::new(AssemblerLimits {
            max_chunk_count: 3,
            ..Default::default()
        });
        a.push(1, ChunkType::Intermediate, b(b"a")).unwrap();
        a.push(1, ChunkType::Intermediate, b(b"a")).unwrap();
        assert!(a.push(1, ChunkType::Final, b(b"a")).unwrap().is_some());
        a.push(1, ChunkType::Intermediate, b(b"a")).unwrap();
        a.push(1, ChunkType::Intermediate, b(b"a")).unwrap();
        a.push(1, ChunkType::Intermediate, b(b"a")).unwrap();
        let e = a.push(1, ChunkType::Final, b(b"a")).unwrap_err();
        assert_eq!(e.status_code(), StatusCode::BAD_TCP_MESSAGE_TOO_LARGE);
        assert_eq!(a.pending(), 0);
    }

    #[test]
    fn message_size_limit() {
        let mut a = ChunkAssembler::new(AssemblerLimits {
            max_message_size: 10,
            ..Default::default()
        });
        assert!(a.push(1, ChunkType::Final, b(&[0; 10])).unwrap().is_some());
        assert!(a.push(1, ChunkType::Final, b(&[0; 11])).is_err());
        a.push(2, ChunkType::Intermediate, b(&[0; 6])).unwrap();
        let e = a.push(2, ChunkType::Intermediate, b(&[0; 5])).unwrap_err();
        assert_eq!(e.status_code(), StatusCode::BAD_TCP_MESSAGE_TOO_LARGE);
        assert_eq!(a.buffered_bytes(), 0);
    }

    #[test]
    fn partial_message_and_buffer_limits() {
        let mut a = ChunkAssembler::new(AssemblerLimits {
            max_message_size: 100,
            max_partial_messages: 2,
            max_buffered_bytes: 15,
            ..Default::default()
        });
        a.push(1, ChunkType::Intermediate, b(&[0; 5])).unwrap();
        a.push(2, ChunkType::Intermediate, b(&[0; 5])).unwrap();
        let e = a.push(3, ChunkType::Intermediate, b(&[0; 5])).unwrap_err();
        assert_eq!(e.status_code(), StatusCode::BAD_TCP_NOT_ENOUGH_RESOURCES);
        a.push(1, ChunkType::Intermediate, b(&[0; 5])).unwrap();
        assert!(a.push(2, ChunkType::Intermediate, b(&[0; 5])).is_err());
    }
}
