//! OPC UA secure channel (OPC 10000-6 §6.7, OPC 10000-4 §5.5): OpenSecureChannel
//! (Issue / Renew), signing and encryption of chunks, sequence numbers, security token
//! lifetime and renewal, CloseSecureChannel.
//!
//! Port of node-opcua-secure-channel and node-opcua-service-secure-channel. Part of
//! [opcua-rs](https://github.com/Arnooo/opcua-rs). Built on `opcua-rs-transport` (framing,
//! Hello / Acknowledge) and `opcua-rs-crypto` (security policies, PKI).
//!
//! * Server: [`accept`] a TCP connection with a shared [`ServerChannelConfig`], then
//!   [`ServerChannel::split`] it into a [`RequestReceiver`] and a cloneable
//!   [`ResponseSender`].
//! * Client: [`ClientChannel::connect`] with a [`ClientChannelConfig`], then
//!   [`ClientChannel::send`] requests concurrently.
//! * [`chunk`]: the low-level chunk sealing / opening functions.
//!
//! Only `ServiceRequest` / `ServiceResponse` messages are carried: request headers,
//! authentication tokens and sessions are the business of the server and client crates.
//!
//! See `docs/API-secure-channel.md` for the lifecycle, limits and error mapping.
//!
//! ```no_run
//! use std::sync::Arc;
//! use opcua_rs_secure_channel::*;
//! use opcua_rs_types::*;
//! // both crates export a `MessageSecurityMode`: the channel API uses the crypto one
//! use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy};
//!
//! # async fn demo() -> Result<(), ChannelError> {
//! // server
//! let config = Arc::new(ServerChannelConfig {
//!     allowed: vec![(SecurityPolicy::None, MessageSecurityMode::None)],
//!     ..Default::default()
//! });
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:4840").await?;
//! tokio::spawn(async move {
//!     while let Ok((stream, _)) = listener.accept().await {
//!         let config = config.clone();
//!         tokio::spawn(async move {
//!             let Ok(channel) = accept(stream, config).await else { return };
//!             let (mut requests, responses) = channel.split();
//!             while let Some(Ok(req)) = requests.recv().await {
//!                 let fault = ServiceResponse::fault(req.request.request_header(), StatusCode::BAD_SERVICE_UNSUPPORTED);
//!                 let _ = responses.send(req.request_id, fault).await;
//!             }
//!         });
//!     }
//! });
//!
//! // client
//! let channel = ClientChannel::connect(ClientChannelConfig::new(
//!     "opc.tcp://127.0.0.1:4840",
//!     ChannelSecurity::none(),
//! ))
//! .await?;
//! let response = channel
//!     .send(GetEndpointsRequest {
//!         request_header: RequestHeader::new(NodeId::NULL, 1, 10_000),
//!         endpoint_url: "opc.tcp://127.0.0.1:4840".into(),
//!         ..Default::default()
//!     }.into())
//!     .await?;
//! channel.close().await;
//! # Ok(()) }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod channel;
pub mod chunk;
mod client;
mod config;
mod error;
mod sequence;
mod server;

pub use client::ClientChannel;
pub use config::{
    ChannelInfo, ChannelSecurity, ClientChannelConfig, DEFAULT_SESSION_BIND_TIMEOUT, ServerChannelConfig,
};
pub use error::{ChannelError, ChannelResult, fault_to_error};
pub use sequence::{MAX_SEQUENCE_NUMBER, SequenceNumberGenerator, SequenceValidator, WRAP_LIMIT};
pub use server::{
    IncomingRequest, RequestReceiver, ResponseSender, ServerChannel, accept, accept_stream,
    security_mode_from_wire, security_mode_to_wire,
};

/// Re-exports used in the public API.
pub use opcua_rs_crypto::{Certificate, CertificateManager, MessageSecurityMode, PrivateKey, SecurityPolicy};
pub use opcua_rs_transport::{NegotiatedLimits, TransportLimits};
pub use opcua_rs_types::{DecodingOptions, ServiceRequest, ServiceResponse, StatusCode};
