//! OPC UA Local Discovery Server (port of node-opcua-local-discovery-server and
//! node-opcua-server-discovery), as a library and as the program `opcua-rs-lds`.
//!
//! Part of [opcua-rs](https://github.com/Arnooo/opcua-rs), a Rust port of node-opcua.
//!
//! Servers register with a [`DiscoveryServer`] (RegisterServer2 or RegisterServer, over a secure
//! channel, with a trusted certificate whose application URI is the registered ServerUri);
//! clients find them with FindServers and FindServersOnNetwork.
//!
//! ```no_run
//! use opcua_rs_discovery::DiscoveryServer;
//!
//! # async fn f() -> Result<(), opcua_rs_discovery::DiscoveryError> {
//! let lds = DiscoveryServer::builder()
//!     .application_uri("urn:myhost:lds")
//!     .endpoint_url("opc.tcp://0.0.0.0:4840/UADiscovery")
//!     .pki_dir("./pki-lds") // trust the servers by moving their certificates from
//!     .build()?             // pki-lds/rejected to pki-lds/trusted/certs
//!     .start()
//!     .await?;
//! for s in lds.registered_servers() {
//!     println!("{}", s.server_uri);
//! }
//! lds.shutdown().await;
//! # Ok(()) }
//! ```
//!
//! With the Cargo feature `mdns`, the discovery server also announces the registered servers
//! on the local network and finds those of the other machines (`DiscoveryServerBuilder::mdns`).
//!
//! The registration of a server is an option of `opcua-rs-server`
//! ([`ServerBuilder::register_with`](opcua_rs_server::ServerBuilder::register_with)). See
//! `docs/API-discovery.md`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod lds;
#[cfg(feature = "mdns")]
pub mod mdns;
mod network;
mod rate;
mod registry;

pub use lds::{DiscoveryError, DiscoveryServer, DiscoveryServerBuilder, DiscoveryServerHandle};
pub use rate::RateLimit;
pub use registry::RegistryLimits;

/// Re-exports used in the public API.
pub use opcua_rs_server::{MessageSecurityMode, PkiOptions, SecurityPolicy, ServerBuilder, ServerHandle};
pub use opcua_rs_types::RegisteredServer;
