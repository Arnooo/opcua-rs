//! (c) Transport: message header framing (`TcpCodec`), Hello / Acknowledge / Error parsing,
//! limit negotiation and `ChunkAssembler` sequences.
#![no_main]

use bytes::{Bytes, BytesMut};
use libfuzzer_sys::fuzz_target;
use opcua_rs_transport::{
    AcknowledgeMessage, AssemblerLimits, ChunkAssembler, ChunkType, ErrorMessage, HelloMessage, TcpCodec,
    TransportLimits, negotiate_client, negotiate_server,
};
use tokio_util::codec::Decoder as _;

fn framing(data: &[u8], split: usize) {
    let mut codec = TcpCodec::new(8192);
    let mut src = BytesMut::new();
    let (a, b) = data.split_at(split.min(data.len()));
    for part in [a, b] {
        src.extend_from_slice(part);
        loop {
            match codec.decode(&mut src) {
                Ok(Some(chunk)) => {
                    assert!(chunk.data.len() <= 8192);
                    assert_eq!(chunk.data.len(), chunk.header.message_size as usize);
                    let body = chunk.body();
                    let limits = TransportLimits::default();
                    if let Ok(hello) = HelloMessage::decode(body) {
                        let _ = negotiate_server(&limits, &hello);
                    }
                    if let Ok(ack) = AcknowledgeMessage::decode(body) {
                        let _ = negotiate_client(&limits, &ack);
                    }
                    if let Ok(err) = ErrorMessage::decode(body) {
                        let _ = err.into_error();
                    }
                    let _ = chunk.secure_channel_id();
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
    let _ = codec.decode_eof(&mut src);
}

/// Each operation: 1 byte (request id + chunk type), 1 byte body length, the body.
fn assembler(data: &[u8]) {
    let mut a = ChunkAssembler::new(AssemblerLimits {
        max_message_size: 1024,
        max_chunk_count: 16,
        max_partial_messages: 4,
        max_buffered_bytes: 2048,
    });
    let mut rest = data;
    while let [op, len, tail @ ..] = rest {
        let n = usize::from(*len).min(tail.len());
        let (body, tail) = tail.split_at(n);
        rest = tail;
        let request_id = u32::from(op & 0x0F);
        let chunk_type = match (op >> 4) & 0x3 {
            0 => ChunkType::Intermediate,
            1 => ChunkType::Final,
            2 => ChunkType::Abort,
            _ => {
                a.clear();
                continue;
            }
        };
        if let Ok(Some(message)) = a.push(request_id, chunk_type, Bytes::copy_from_slice(body)) {
            assert!(message.len() <= 1024);
        }
        assert!(a.buffered_bytes() <= 2048, "buffered {}", a.buffered_bytes());
        assert!(a.pending() <= 4);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    if selector & 1 == 0 {
        framing(rest, usize::from(selector >> 1));
    } else {
        assembler(rest);
    }
});
