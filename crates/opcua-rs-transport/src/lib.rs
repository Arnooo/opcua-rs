//! OPC UA TCP transport (UA Connection Protocol, OPC 10000-6 §7.1): message framing,
//! Hello / Acknowledge negotiation, Error messages and chunk reassembly.
//!
//! Port of node-opcua-transport, node-opcua-chunkmanager and node-opcua-packet-assembler.
//! Part of [opcua-rs](https://github.com/Arnooo/opcua-rs). The secure channel layer
//! (`opcua-rs-secure-channel`) builds on it.
//!
//! * [`MessageHeader`], [`MessageType`], [`ChunkType`]: the 8-byte header of every message.
//! * [`TcpCodec`]: a `tokio_util` codec yielding complete [`Chunk`]s; `MessageSize` is
//!   checked against the receive buffer size *before* the body is buffered.
//! * [`HelloMessage`], [`AcknowledgeMessage`], [`ErrorMessage`], [`ReverseHelloMessage`].
//! * [`TransportLimits`], [`negotiate_server`], [`negotiate_client`],
//!   [`server_handshake`], [`client_handshake`] (with timeouts).
//! * [`ChunkAssembler`]: per request id reassembly with size / count limits.
//!
//! ```
//! use opcua_rs_transport::*;
//!
//! let hello = HelloMessage {
//!     protocol_version: PROTOCOL_VERSION,
//!     receive_buffer_size: 65536,
//!     send_buffer_size: 65536,
//!     max_message_size: 0,
//!     max_chunk_count: 0,
//!     endpoint_url: "opc.tcp://localhost:4840".into(),
//! };
//! let (ack, limits) = negotiate_server(&TransportLimits::default(), &hello).unwrap();
//! assert_eq!(ack.receive_buffer_size, 65536);
//! assert_eq!(limits.send_max_message_size, 0);
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod assembler;
mod codec;
mod error;
mod handshake;
mod header;
mod limits;
mod messages;
mod url;

pub use assembler::{AssemblerLimits, ChunkAssembler};
pub use codec::{Chunk, TcpCodec};
pub use error::{TransportError, TransportResult};
pub use handshake::{
    client_handshake, next_chunk, reportable_status, send_error_and_close, server_handshake,
};
pub use header::{ChunkType, MESSAGE_HEADER_SIZE, MessageHeader, MessageType, SECURE_MESSAGE_HEADER_SIZE};
pub use limits::{
    DEFAULT_HELLO_TIMEOUT, MAX_BUFFER_SIZE, MAX_ENDPOINT_URL_LENGTH, MAX_ERROR_REASON_LENGTH,
    MIN_BUFFER_SIZE, NegotiatedLimits, PRE_HANDSHAKE_MAX_CHUNK_SIZE, PROTOCOL_VERSION, TransportLimits,
    negotiate_client, negotiate_server,
};
pub use messages::{
    AcknowledgeMessage, ErrorMessage, HelloMessage, MAX_SERVER_URI_LENGTH, ReverseHelloMessage,
};
pub use url::{DEFAULT_PORT, EndpointAddress, parse_endpoint_url};
