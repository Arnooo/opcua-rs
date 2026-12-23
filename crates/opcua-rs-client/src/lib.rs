//! Async OPC UA client: sessions, services, subscriptions, reconnection (port of
//! node-opcua-client and node-opcua-pseudo-session).
//!
//! Part of [opcua-rs](https://github.com/Arnooo/opcua-rs), a Rust port of node-opcua.
//! See `docs/API-client.md` for the node-opcua → opcua-rs equivalences.
//!
//! * [`Client`] / [`ClientBuilder`]: configuration, PKI, discovery
//!   ([`Client::get_endpoints`]) and session creation ([`Client::connect`]).
//! * [`Session`]: Read, Write, Browse (+ BrowseNext), TranslateBrowsePathsToNodeIds, Call,
//!   raw requests, state events and automatic reconnection.
//! * [`Subscription`]: monitored items delivering [`DataChange`]s through bounded streams.
//! * [`crawler`], [`proxy`]: crawl of the address space, objects addressed by browse names; both
//!   also run on a local address space ([`PseudoSession`]).
//! * [`path`]: relative path parser (`/Objects/Server.ServerStatus.State`).
//!
//! ```no_run
//! use std::time::Duration;
//! use futures::StreamExt;
//! use opcua_rs_client::*;
//!
//! # async fn demo() -> Result<(), ClientError> {
//! let client = Client::builder()
//!     .application_name("MyClient")
//!     .application_uri("urn:localhost:MyClient")
//!     .pki_dir("./pki-client")
//!     .security(SecurityPolicy::Basic256Sha256, MessageSecurityMode::SignAndEncrypt)
//!     .identity(IdentityToken::user_name("user1", "password1"))
//!     .build()?;
//! let session = client.connect("opc.tcp://localhost:4840/UA/Server").await?;
//!
//! let state = session.translate_browse_path("/Objects/Server.ServerStatus.State").await?;
//! println!("state = {:?}", session.read_value(&state).await?.value);
//!
//! let sub = session.create_subscription(SubscriptionOptions {
//!     publishing_interval: Duration::from_millis(100),
//!     ..Default::default()
//! }).await?;
//! let mut items = sub
//!     .monitor(vec![MonitoredItemRequest::value(NodeId::string(1, "Counter"))
//!         .sampling_interval(Duration::from_millis(100))])
//!     .await?;
//! while let Some(change) = items.next().await {
//!     println!("{} = {:?}", change.item, change.value.value);
//! #   break;
//! }
//! sub.delete().await?;
//! session.close().await?;
//! # Ok(()) }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod alarms;
pub mod alias;
mod client;
mod config;
pub mod crawler;
mod discovery;
pub mod endpoint;
mod error;
pub mod events;
mod file;
mod history;
mod history_events;
pub mod identity;
mod management;
pub mod path;
pub mod proxy;
pub mod pseudo_session;
mod push_certificate;
pub mod sequence;
mod session;
mod stream;
mod subscription;
mod types;

pub use client::Client;
pub use config::{ClientBuilder, ClientConfig, IdentityToken, ReconnectPolicy, SecurityChoice};
pub use crawler::{CrawlOptions, CrawlTree, CrawledNode, Crawler};
pub use discovery::ServersOnNetwork;
pub use error::{ClientError, ClientResult};
pub use events::{EventData, EventFilterBuilder, EventItems, EventNotification};
pub use file::{ClientFile, FileMode};
pub use history::{HistoryRange, HistoryValues, ModifiedHistoryValue, ProcessedRead};
pub use proxy::{MethodProxy, NodeProxy, VariableProxy};
pub use pseudo_session::{LocalSession, PseudoSession};
pub use push_certificate::{PushCertificateManagement, TrustListFile};
pub use session::{Session, SessionEvent};
pub use stream::{DataChange, DataChangeStream, MonitoredItemHandle};
pub use subscription::{
    MonitoredItem, MonitoredItemRequest, MonitoredItems, PublishEngineStats, Subscription,
    SubscriptionOptions, SubscriptionStats,
};

pub use types::MAX_DATA_TYPES;

/// Structures known only by the type information of the server (see
/// [`Session::type_dictionary`]).
pub use opcua_rs_address_space::dynamic;

/// Re-exports used in the public API.
pub use opcua_rs_crypto::{Certificate, CertificateManager, PrivateKey};
pub use opcua_rs_secure_channel::{ChannelError, MessageSecurityMode, SecurityPolicy};
pub use opcua_rs_types::{
    AttributeId, BrowseDescription, BrowseDirection, CallMethodResult, DataValue, NodeId, ObjectId,
    ReadValueId, ReferenceDescription, StatusCode, VariableId, Variant, WriteValue,
};
pub use zeroize::Zeroizing;
