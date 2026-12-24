//! OPC UA server and client in safe, async Rust — a port of
//! [node-opcua](https://github.com/node-opcua/node-opcua).
//!
//! This crate is the entry point of [opcua-rs](https://github.com/Arnooo/opcua-rs): it
//! re-exports the workspace crates as modules and gathers the items most programs need in
//! [`prelude`]. It plays the role of the `node-opcua` meta package.
//!
//! | Module | Crate | Content |
//! |---|---|---|
//! | [`types`] | `opcua-rs-types` | `NodeId`, `Variant`, `DataValue`, `StatusCode`, generated structures, binary codec |
//! | [`crypto`] | `opcua-rs-crypto` | security policies, certificates, PKI, password hashing |
//! | [`transport`] | `opcua-rs-transport` | OPC UA TCP framing and limits |
//! | [`secure_channel`] | `opcua-rs-secure-channel` | secure channel (client and server side) |
//! | [`address_space`] | `opcua-rs-address-space` | address space, namespaces, standard nodeset (feature `server`) |
//! | [`server`] | `opcua-rs-server` | the server (feature `server`) |
//! | [`client`] | `opcua-rs-client` | the client (feature `client`) |
//!
//! # Features
//!
//! * `server` (default): [`server`] and [`address_space`];
//! * `client` (default): [`client`].
//!
//! A client-only build: `opcua-rs = { ..., default-features = false, features = ["client"] }`.
//!
//! # Quick start: server
//!
#![cfg_attr(feature = "server", doc = "```no_run")]
#![cfg_attr(not(feature = "server"), doc = "```ignore")]
//! use opcua_rs::prelude::*;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let server = Server::builder()
//!         .application_name("MyServer")
//!         .application_uri("urn:localhost:MyServer")
//!         .endpoint_url("opc.tcp://0.0.0.0:4840/UA/MyServer")
//!         .security(SecurityPolicy::None, MessageSecurityMode::None)
//!         .security(SecurityPolicy::Basic256Sha256, MessageSecurityMode::SignAndEncrypt)
//!         .pki_dir("./pki")
//!         .users(UserStore::from_hashes([("user1", hash_password("password1")?)]))
//!         .build()?;
//!
//!     let temperature = {
//!         let mut space = server.address_space().write();
//!         let ns = space.register_namespace("urn:my-server");
//!         let mut n = space.namespace(ns);
//!         let device = n.add_object(ObjectOptions {
//!             browse_name: "MyDevice".into(),
//!             organized_by: Some(ObjectId::ObjectsFolder.into()),
//!             ..Default::default()
//!         })?;
//!         n.add_variable(VariableOptions {
//!             browse_name: "Temperature".into(),
//!             component_of: Some(device),
//!             data_type: DataTypeId::Double.into(),
//!             access_level: AccessLevelType::CURRENT_READ,
//!             value: VariableValue::Static(DataValue::new_now(21.5)),
//!             ..Default::default()
//!         })?
//!     };
//!
//!     let handle = server.start().await?;
//!     println!("listening on {}", handle.endpoint_url());
//!
//!     // update the value: subscribed clients are notified
//!     handle
//!         .address_space()
//!         .write()
//!         .set_value(&temperature, DataValue::new_now(22.0));
//!
//!     tokio::signal::ctrl_c().await?;
//!     handle.shutdown().await;
//!     Ok(())
//! }
//! ```
//!
//! # Quick start: client
//!
#![cfg_attr(feature = "client", doc = "```no_run")]
#![cfg_attr(not(feature = "client"), doc = "```ignore")]
//! use std::time::Duration;
//! use opcua_rs::prelude::*;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let client = Client::builder()
//!         .application_name("MyClient")
//!         .application_uri("urn:localhost:MyClient")
//!         .pki_dir("./pki-client")
//!         .security(SecurityPolicy::Basic256Sha256, MessageSecurityMode::SignAndEncrypt)
//!         .identity(IdentityToken::user_name("user1", "password1"))
//!         .build()?;
//!     let session = client.connect("opc.tcp://localhost:4840/UA/MyServer").await?;
//!
//!     // read
//!     let status = session.server_status().await?;
//!     println!("server state {:?}", status.state);
//!     let ns = session
//!         .read_namespace_array()
//!         .await?
//!         .iter()
//!         .position(|uri| uri == "urn:my-server")
//!         .ok_or("namespace not found")?;
//!     let temperature = session
//!         .translate_browse_path(&format!("/Objects/{ns}:MyDevice.{ns}:Temperature"))
//!         .await?;
//!     println!("temperature = {:?}", session.read_value(&temperature).await?.value);
//!
//!     // subscribe
//!     let sub = session
//!         .create_subscription(SubscriptionOptions {
//!             publishing_interval: Duration::from_millis(100),
//!             ..Default::default()
//!         })
//!         .await?;
//!     let mut items = sub
//!         .monitor(vec![MonitoredItemRequest::value(temperature.clone())])
//!         .await?;
//!     if let Some(change) = items.recv().await {
//!         println!("changed: {:?}", change.value.value);
//!     }
//!     sub.delete().await?;
//!     session.close().await?;
//!     Ok(())
//! }
//! ```
//!
//! # `MessageSecurityMode`: configuration enum vs wire enum
//!
//! Two enums share the name `MessageSecurityMode`:
//!
//! * [`crypto::MessageSecurityMode`] (`None`, `Sign`, `SignAndEncrypt`) is the one used to
//!   **configure** servers and clients (`ServerBuilder::security`, `ClientBuilder::security`,
//!   `Session::security`). It cannot represent the invalid value. This is the one in
//!   [`prelude`], and the one re-exported by [`server`], [`client`] and [`secure_channel`].
//! * [`types::MessageSecurityMode`] is the generated **wire** enumeration (it adds
//!   `Invalid = 0`), found in decoded structures such as `EndpointDescription`.
//!
//! Convert with [`secure_channel::security_mode_from_wire`] and
//! [`secure_channel::security_mode_to_wire`] (or `as_u32` / `from_u32`).
//!
//! # Safety and security
//!
//! No `unsafe` code in any crate; bounded decoders; aws-lc-rs cryptography. See the
//! repository `SECURITY.md` and `docs/API-server.md` for the security defaults.
//!
#![cfg_attr(
    not(feature = "server"),
    doc = " [`server`]: https://github.com/Arnooo/opcua-rs"
)]
#![cfg_attr(
    not(feature = "server"),
    doc = " [`address_space`]: https://github.com/Arnooo/opcua-rs"
)]
#![cfg_attr(
    not(feature = "client"),
    doc = " [`client`]: https://github.com/Arnooo/opcua-rs"
)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Data types and binary codec (`opcua-rs-types`).
pub use opcua_rs_types as types;

/// Security policies, certificates, PKI (`opcua-rs-crypto`).
pub use opcua_rs_crypto as crypto;

/// OPC UA TCP transport (`opcua-rs-transport`).
pub use opcua_rs_transport as transport;

/// Secure channel (`opcua-rs-secure-channel`).
pub use opcua_rs_secure_channel as secure_channel;

/// Address space and standard nodeset (`opcua-rs-address-space`, feature `server`).
#[cfg(feature = "server")]
pub use opcua_rs_address_space as address_space;

/// OPC UA server (`opcua-rs-server`, feature `server`).
#[cfg(feature = "server")]
pub use opcua_rs_server as server;

/// OPC UA client (`opcua-rs-client`, feature `client`).
#[cfg(feature = "client")]
pub use opcua_rs_client as client;

/// Local discovery server (`opcua-rs-discovery`, feature `discovery`).
#[cfg(feature = "discovery")]
pub use opcua_rs_discovery as discovery;

/// The items most programs need: `use opcua_rs::prelude::*;`.
///
/// `MessageSecurityMode` is the configuration enum of [`crate::crypto`], not the wire
/// enumeration of [`crate::types`] (see the [crate documentation](crate)).
pub mod prelude {
    pub use opcua_rs_crypto::{MessageSecurityMode, SecurityPolicy};
    pub use opcua_rs_types::{
        AccessLevelType, AttributeId, DataTypeId, DataValue, DateTime, LocalizedText, NodeId, ObjectId,
        QualifiedName, StatusCode, VariableId, Variant,
    };

    #[cfg(feature = "server")]
    pub use opcua_rs_address_space::{MethodOptions, ObjectOptions, VariableOptions, VariableValue};
    #[cfg(feature = "server")]
    pub use opcua_rs_server::{
        BuildInfo, PkiOptions, Server, ServerBuilder, ServerError, ServerHandle, UserStore, hash_password,
    };

    #[cfg(feature = "client")]
    pub use opcua_rs_client::{
        Client, ClientBuilder, ClientError, DataChange, IdentityToken, MonitoredItemRequest, MonitoredItems,
        ReconnectPolicy, Session, SessionEvent, Subscription, SubscriptionOptions,
    };
}

/// The Rust snippets of the repository README are compiled as doctests, so the quick start
/// shown there cannot drift from the real API.
#[cfg(all(doctest, feature = "server", feature = "client"))]
#[doc = include_str!("../../../README.md")]
pub struct ReadmeDoctests;
