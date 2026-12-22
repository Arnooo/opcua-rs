//! Transport limits and Hello / Acknowledge negotiation (OPC 10000-6 §7.1.2.3–4).

use std::time::Duration;

use opcua_rs_types::StatusCode;

use crate::messages::{AcknowledgeMessage, HelloMessage};
use crate::{TransportError, TransportResult};

/// The only version of the OPC UA TCP protocol (UACP).
pub const PROTOCOL_VERSION: u32 = 0;
/// Minimum `ReceiveBufferSize` / `SendBufferSize` allowed by the specification.
pub const MIN_BUFFER_SIZE: u32 = 8192;
/// Largest buffer size accepted in a configuration (16 MiB): larger chunks only make
/// memory exhaustion easier.
pub const MAX_BUFFER_SIZE: u32 = 16 * 1024 * 1024;
/// Maximum length of the `EndpointUrl` of a Hello message, in bytes.
pub const MAX_ENDPOINT_URL_LENGTH: usize = 4096;
/// Maximum length of the `Reason` of an Error message, in bytes.
pub const MAX_ERROR_REASON_LENGTH: usize = 4096;
/// Default deadline for the Hello message (and the first OpenSecureChannel) to arrive.
pub const DEFAULT_HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Chunk size accepted before the Hello / Acknowledge exchange: large enough for any
/// valid `HEL`, `ACK` or `ERR`.
pub const PRE_HANDSHAKE_MAX_CHUNK_SIZE: usize = MIN_BUFFER_SIZE as usize;

/// Local transport limits, announced in the Hello (client) or Acknowledge (server).
///
/// `max_message_size` and `max_chunk_count` bound what *this* side accepts to receive; `0`
/// means "no limit" on the wire, but this implementation always enforces the
/// [`opcua_rs_types::DecodingOptions::max_message_size`] as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportLimits {
    /// Largest chunk this side can receive.
    pub receive_buffer_size: u32,
    /// Largest chunk this side will send.
    pub send_buffer_size: u32,
    /// Largest message (sum of the chunk bodies) this side accepts, `0` = unlimited.
    pub max_message_size: u32,
    /// Largest number of chunks per message this side accepts, `0` = unlimited.
    pub max_chunk_count: u32,
}

impl Default for TransportLimits {
    fn default() -> Self {
        Self {
            receive_buffer_size: 64 * 1024,
            send_buffer_size: 64 * 1024,
            max_message_size: 16 * 1024 * 1024,
            max_chunk_count: 4096,
        }
    }
}

impl TransportLimits {
    /// Checks the configured values: buffer sizes within
    /// [`MIN_BUFFER_SIZE`]..=[`MAX_BUFFER_SIZE`].
    pub fn validate(&self) -> TransportResult<()> {
        for (name, v) in [
            ("receive_buffer_size", self.receive_buffer_size),
            ("send_buffer_size", self.send_buffer_size),
        ] {
            if !(MIN_BUFFER_SIZE..=MAX_BUFFER_SIZE).contains(&v) {
                return Err(TransportError::status(
                    StatusCode::BAD_CONFIGURATION_ERROR,
                    format!("{name} must be within {MIN_BUFFER_SIZE}..={MAX_BUFFER_SIZE}"),
                ));
            }
        }
        Ok(())
    }
}

/// Limits in force on a connection after the Hello / Acknowledge exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegotiatedLimits {
    /// Protocol version announced by the peer.
    pub peer_protocol_version: u32,
    /// Largest chunk this side may send.
    pub send_buffer_size: u32,
    /// Largest chunk this side accepts.
    pub receive_buffer_size: u32,
    /// Largest message the peer accepts (`0` = unlimited).
    pub send_max_message_size: u32,
    /// Largest number of chunks per message the peer accepts (`0` = unlimited).
    pub send_max_chunk_count: u32,
    /// Largest message this side accepts (`0` = unlimited).
    pub receive_max_message_size: u32,
    /// Largest number of chunks per message this side accepts (`0` = unlimited).
    pub receive_max_chunk_count: u32,
}

fn check_peer_buffer(name: &str, v: u32) -> TransportResult<()> {
    if v < MIN_BUFFER_SIZE {
        return Err(TransportError::status(
            StatusCode::BAD_CONNECTION_REJECTED,
            format!("peer {name} {v} is smaller than {MIN_BUFFER_SIZE}"),
        ));
    }
    Ok(())
}

/// Server side: computes the Acknowledge answering `hello` and the resulting limits.
///
/// The server sends chunks of at most `min(own send, client receive)` bytes and accepts
/// chunks of at most `min(own receive, client send)` bytes. Peer buffer sizes below
/// 8192 bytes fail with `BadConnectionRejected`.
pub fn negotiate_server(
    own: &TransportLimits,
    hello: &HelloMessage,
) -> TransportResult<(AcknowledgeMessage, NegotiatedLimits)> {
    own.validate()?;
    check_peer_buffer("ReceiveBufferSize", hello.receive_buffer_size)?;
    check_peer_buffer("SendBufferSize", hello.send_buffer_size)?;
    let send = own.send_buffer_size.min(hello.receive_buffer_size);
    let receive = own.receive_buffer_size.min(hello.send_buffer_size);
    let ack = AcknowledgeMessage {
        protocol_version: PROTOCOL_VERSION,
        receive_buffer_size: receive,
        send_buffer_size: send,
        max_message_size: own.max_message_size,
        max_chunk_count: own.max_chunk_count,
    };
    let limits = NegotiatedLimits {
        peer_protocol_version: hello.protocol_version,
        send_buffer_size: send,
        receive_buffer_size: receive,
        send_max_message_size: hello.max_message_size,
        send_max_chunk_count: hello.max_chunk_count,
        receive_max_message_size: own.max_message_size,
        receive_max_chunk_count: own.max_chunk_count,
    };
    Ok((ack, limits))
}

/// Client side: checks the Acknowledge and computes the resulting limits.
///
/// A protocol version above [`PROTOCOL_VERSION`] fails with
/// `BadProtocolVersionUnsupported`; buffer sizes below 8192 with `BadConnectionRejected`.
/// Values larger than what the client announced are clamped to the client's values.
pub fn negotiate_client(
    own: &TransportLimits,
    ack: &AcknowledgeMessage,
) -> TransportResult<NegotiatedLimits> {
    own.validate()?;
    if ack.protocol_version > PROTOCOL_VERSION {
        return Err(TransportError::status(
            StatusCode::BAD_PROTOCOL_VERSION_UNSUPPORTED,
            format!("server protocol version {}", ack.protocol_version),
        ));
    }
    check_peer_buffer("ReceiveBufferSize", ack.receive_buffer_size)?;
    check_peer_buffer("SendBufferSize", ack.send_buffer_size)?;
    Ok(NegotiatedLimits {
        peer_protocol_version: ack.protocol_version,
        send_buffer_size: own.send_buffer_size.min(ack.receive_buffer_size),
        receive_buffer_size: own.receive_buffer_size.min(ack.send_buffer_size),
        send_max_message_size: ack.max_message_size,
        send_max_chunk_count: ack.max_chunk_count,
        receive_max_message_size: own.max_message_size,
        receive_max_chunk_count: own.max_chunk_count,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn hello(receive: u32, send: u32) -> HelloMessage {
        HelloMessage {
            protocol_version: 0,
            receive_buffer_size: receive,
            send_buffer_size: send,
            max_message_size: 1_000_000,
            max_chunk_count: 10,
            endpoint_url: "opc.tcp://localhost:4840".into(),
        }
    }

    #[test]
    fn server_takes_minimum() {
        let own = TransportLimits::default();
        let (ack, l) = negotiate_server(&own, &hello(8192, 1 << 20)).unwrap();
        assert_eq!(l.send_buffer_size, 8192);
        assert_eq!(l.receive_buffer_size, 65536);
        assert_eq!(ack.send_buffer_size, 8192);
        assert_eq!(ack.receive_buffer_size, 65536);
        assert_eq!(ack.max_message_size, own.max_message_size);
        assert_eq!(ack.max_chunk_count, own.max_chunk_count);
        assert_eq!(l.send_max_message_size, 1_000_000);
        assert_eq!(l.send_max_chunk_count, 10);
        assert_eq!(l.receive_max_message_size, own.max_message_size);
    }

    #[test]
    fn server_rejects_small_buffers() {
        let own = TransportLimits::default();
        for (r, s) in [(8191, 8192), (8192, 0), (0, 0)] {
            let e = negotiate_server(&own, &hello(r, s)).unwrap_err();
            assert_eq!(e.status_code(), StatusCode::BAD_CONNECTION_REJECTED);
        }
    }

    #[test]
    fn client_checks_ack() {
        let own = TransportLimits {
            receive_buffer_size: 16384,
            ..Default::default()
        };
        let mut ack = AcknowledgeMessage {
            protocol_version: 0,
            receive_buffer_size: 1 << 20,
            send_buffer_size: 1 << 20,
            max_message_size: 0,
            max_chunk_count: 0,
        };
        let l = negotiate_client(&own, &ack).unwrap();
        assert_eq!(l.receive_buffer_size, 16384);
        assert_eq!(l.send_buffer_size, 65536);
        assert_eq!(l.send_max_message_size, 0);
        ack.protocol_version = 1;
        assert_eq!(
            negotiate_client(&own, &ack).unwrap_err().status_code(),
            StatusCode::BAD_PROTOCOL_VERSION_UNSUPPORTED
        );
        ack.protocol_version = 0;
        ack.send_buffer_size = 100;
        assert_eq!(
            negotiate_client(&own, &ack).unwrap_err().status_code(),
            StatusCode::BAD_CONNECTION_REJECTED
        );
    }

    #[test]
    fn config_validation() {
        assert!(TransportLimits::default().validate().is_ok());
        let bad = TransportLimits {
            receive_buffer_size: 4096,
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        let bad = TransportLimits {
            send_buffer_size: MAX_BUFFER_SIZE + 1,
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }
}
