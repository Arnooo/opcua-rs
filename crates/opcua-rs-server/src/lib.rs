//! Async OPC UA server: sessions, services, subscriptions (port of node-opcua server).
//!
//! Part of [opcua-rs](https://github.com/Arnooo/opcua-rs), a Rust port of node-opcua.
//!
//! ```no_run
//! use opcua_rs_server::*;
//! use opcua_rs_address_space::{VariableOptions, VariableValue};
//! use opcua_rs_types::{AccessLevelType, DataTypeId, DataValue, ObjectId};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let server = Server::builder()
//!     .application_name("MyServer")
//!     .application_uri("urn:localhost:MyServer")
//!     .endpoint_url("opc.tcp://0.0.0.0:4840/UA/MyServer")
//!     .security(SecurityPolicy::None, MessageSecurityMode::None)
//!     .security(SecurityPolicy::Basic256Sha256, MessageSecurityMode::SignAndEncrypt)
//!     .pki_dir("./pki")
//!     .users(UserStore::from_hashes([("user1", hash_password("secret")?)]))
//!     .build()?;
//! {
//!     let mut space = server.address_space().write();
//!     let ns = space.register_namespace("urn:my");
//!     space.namespace(ns).add_variable(VariableOptions {
//!         browse_name: "Temperature".into(),
//!         organized_by: Some(ObjectId::ObjectsFolder.into()),
//!         data_type: DataTypeId::Double.into(),
//!         access_level: AccessLevelType::CURRENT_READ,
//!         value: VariableValue::Static(DataValue::new(21.5)),
//!         ..Default::default()
//!     })?;
//! }
//! let handle = server.start().await?;
//! println!("listening on {}", handle.local_addr());
//! tokio::signal::ctrl_c().await?;
//! handle.shutdown().await;
//! # Ok(())
//! # }
//! ```
//!
//! See `docs/API-server.md` for the node-opcua equivalences, the security defaults, the
//! limits and how values, methods and subscriptions work.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod access;
mod audit;
mod auth;
mod config;
mod diagnostics;
mod discovery;
mod endpoints;
mod error;
pub mod files;
pub mod history;
mod identities;
mod live_security;
mod metrics;
pub mod push;
mod registration;
mod server;
mod server_object;
mod services;
mod session;
mod subscription;
mod system_events;

pub use auth::{Authenticator, SessionIdentity, UserIdentity, UserStore, X509Authenticator, X509UserStore};
pub use config::{BuildInfo, ServerConfig, ServerLimits};
pub use discovery::DiscoveryService;
pub use endpoints::{ANONYMOUS_POLICY_ID, TRANSPORT_PROFILE_URI};
pub use error::ServerError;
pub use history::{HistoryManager, HistoryOptions};
pub use metrics::ServerMetrics;
pub use registration::{Registration, RegistrationStatus};
pub use server::{Server, ServerBuilder, ServerHandle};

pub use opcua_rs_address_space::{IdentityCriteria, WellKnownRole};
pub use opcua_rs_crypto::{PkiOptions, hash_password};
pub use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy};
