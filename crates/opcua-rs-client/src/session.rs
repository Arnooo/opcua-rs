//! [`Session`]: services, keep-alive and reconnection (node-opcua `ClientSession`,
//! `ClientSessionReconnect` and node-opcua-pseudo-session).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy};
use opcua_rs_types::{
    AttributeId, BrowseDescription, BrowseDirection, BrowseNextRequest, BrowsePath, BrowsePathResult,
    BrowseRequest, BrowseResult, BrowseResultMask, ByteString, CallMethodRequest, CallMethodResult,
    CallRequest, CloseSessionRequest, DataValue, DateTime, DecodingOptions, EndpointDescription, NodeId,
    ObjectId, ReadRequest, ReadValueId, ReferenceDescription, ReferenceTypeId, ServerState,
    ServerStatusDataType, ServiceRequest, ServiceResponse, StatusCode, TimestampsToReturn,
    TransferSubscriptionsRequest, VariableId, Variant, ViewDescription, WriteRequest, WriteValue,
};
use parking_lot::{Mutex, RwLock};
use tokio::sync::{Notify, broadcast, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::client::{ClientInner, ConnectedChannel, SessionData, check_response};
use crate::config::server_millis;
use crate::error::{ClientError, ClientResult};
use crate::path::make_browse_path;
use crate::pseudo_session::reference_size;
use crate::subscription::{PublishEngineStats, Subscription, SubscriptionOptions, SubscriptionState};

/// Session state changes, see [`Session::state_events`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum SessionEvent {
    /// A new secure channel is open (during a reconnection, before the session is
    /// reactivated or recreated).
    Connected,
    /// The connection to the server was lost; requests in flight failed.
    ConnectionLost,
    /// Reconnection attempt `n` (1-based) is about to start (after the backoff delay).
    Reconnecting(u32),
    /// The session is usable again.
    Reconnected {
        /// `true` when the old session could not be reactivated and a new one was created.
        session_recreated: bool,
        /// `true` when the subscriptions of a recreated session were all moved with
        /// TransferSubscriptions (`false` when some or all had to be recreated, or the session
        /// was simply reactivated and kept them).
        subscriptions_transferred: bool,
    },
    /// The server reported a status change of a subscription (StatusChangeNotification,
    /// e.g. `BadTimeout` when its lifetime expired), or no message was received for the
    /// subscription within its lifetime (`BadTimeout`).
    SubscriptionStatus {
        /// Subscription id (on the server at the time of the event).
        subscription_id: u32,
        /// The new status.
        status: StatusCode,
    },
    /// The session is closed (by [`Session::close`], or because reconnection gave up).
    Closed,
}

/// Shared state of a session; owned by [`Session`] handles and the background tasks.
#[derive(Debug)]
pub(crate) struct SessionInner {
    pub(crate) client: Arc<ClientInner>,
    pub(crate) url: String,
    conn: RwLock<Option<ConnectedChannel>>,
    data: Mutex<SessionData>,
    connected_tx: watch::Sender<bool>,
    pub(crate) events: broadcast::Sender<SessionEvent>,
    lost: Notify,
    needs_recovery: AtomicBool,
    session_invalid: AtomicBool,
    pub(crate) closed: AtomicBool,
    pub(crate) cancel: CancellationToken,
    pub(crate) subscriptions: Mutex<Vec<Arc<SubscriptionState>>>,
    pub(crate) publish_wake: Notify,
    last_activity: Mutex<Instant>,
    pub(crate) decoding: DecodingOptions,
    pub(crate) client_handles: std::sync::atomic::AtomicU32,
    pub(crate) publish_stats: Mutex<PublishEngineStats>,
    /// Data types of the server, with the session they were read in.
    pub(crate) types:
        tokio::sync::Mutex<Option<(NodeId, Arc<opcua_rs_address_space::dynamic::TypeDictionary>)>>,
}

/// Owner of the background tasks: when the last [`Session`] clone is dropped, they stop.
#[derive(Debug)]
struct SessionHandle {
    inner: Arc<SessionInner>,
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        if !self.inner.closed.swap(true, Ordering::SeqCst) {
            tracing::debug!("session dropped without close(): stopping it");
            self.inner.shutdown_local();
            let inner = self.inner.clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let channel = inner.conn.write().take();
                    if let Some(c) = channel {
                        c.channel.close().await;
                    }
                });
            }
        }
    }
}

/// An activated OPC UA session (node-opcua `ClientSession`). Cheap to clone; all methods
/// take `&self` and may be called concurrently.
///
/// The session survives connection losses: it reconnects with the client's
/// [`ReconnectPolicy`](crate::ReconnectPolicy), reactivates itself on the new channel or,
/// when the server forgot it, creates a new session and transfers (or recreates) its
/// subscriptions and monitored items. Requests in flight when the connection breaks fail
/// with [`ClientError::Channel`]; requests issued during a reconnection wait for it (at
/// most the request timeout) and then fail with `Status(BadNotConnected)`.
///
/// Dropping the last clone (and every [`Subscription`] of the session) stops the
/// background tasks without CloseSession; call [`close`](Self::close) for a clean shutdown.
#[derive(Debug, Clone)]
pub struct Session {
    handle: Arc<SessionHandle>,
}

fn ms(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
}

impl Session {
    pub(crate) fn start(
        client: Arc<ClientInner>,
        url: String,
        c: ConnectedChannel,
        data: SessionData,
    ) -> Session {
        let (connected_tx, _) = watch::channel(true);
        let (events, _) = broadcast::channel(64);
        let inner = Arc::new(SessionInner {
            client,
            url,
            conn: RwLock::new(Some(c)),
            data: Mutex::new(data),
            connected_tx,
            events,
            lost: Notify::new(),
            needs_recovery: AtomicBool::new(false),
            session_invalid: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            cancel: CancellationToken::new(),
            subscriptions: Mutex::new(Vec::new()),
            publish_wake: Notify::new(),
            last_activity: Mutex::new(Instant::now()),
            decoding: DecodingOptions::default(),
            client_handles: std::sync::atomic::AtomicU32::new(1),
            publish_stats: Mutex::new(PublishEngineStats::default()),
            types: tokio::sync::Mutex::new(None),
        });
        tokio::spawn(inner.clone().supervise());
        tokio::spawn(inner.clone().publish_loop());
        Session {
            handle: Arc::new(SessionHandle { inner }),
        }
    }

    pub(crate) fn inner(&self) -> &Arc<SessionInner> {
        &self.handle.inner
    }

    /// Session state changes (connection lost, reconnecting, reconnected, closed...).
    /// Each call returns a new receiver; events sent before are not replayed.
    pub fn state_events(&self) -> broadcast::Receiver<SessionEvent> {
        self.inner().events.subscribe()
    }

    /// Session id (`CreateSession.sessionId`); changes when the session is recreated.
    pub fn session_id(&self) -> NodeId {
        self.inner().data.lock().session_id.clone()
    }

    /// Revised session timeout.
    pub fn session_timeout(&self) -> Duration {
        server_millis(
            self.inner().data.lock().revised_timeout_ms,
            Duration::from_secs(1_000_000_000),
        )
    }

    /// The endpoint of the current connection.
    pub fn endpoint(&self) -> Option<EndpointDescription> {
        self.inner().conn.read().as_ref().map(|c| c.endpoint.clone())
    }

    /// Security of the current connection.
    pub fn security(&self) -> Option<(SecurityPolicy, MessageSecurityMode)> {
        self.inner().conn.read().as_ref().map(|c| (c.policy, c.mode))
    }

    /// `true` while the secure channel is up and the session active.
    pub fn is_connected(&self) -> bool {
        self.inner().is_connected()
    }

    /// State of the publish engine (outstanding Publish requests, server limit).
    pub fn publish_engine_stats(&self) -> PublishEngineStats {
        *self.inner().publish_stats.lock()
    }

    /// `true` once [`close`](Self::close) was called or the reconnection gave up.
    pub fn is_closed(&self) -> bool {
        self.inner().closed.load(Ordering::SeqCst)
    }

    /// Sends any service request (node-opcua-pseudo-session style): the request header
    /// (authentication token, request handle, timestamp, timeout hint) is filled in, a
    /// `ServiceFault` or a bad `serviceResult` becomes [`ClientError::Status`].
    pub async fn send_request(&self, request: ServiceRequest) -> ClientResult<ServiceResponse> {
        self.inner().send(request, true).await
    }

    /// Read service (node-opcua `session.read([{ nodeId, attributeId }])`), timestamps
    /// `Both`, `maxAge` 0. One `DataValue` per node, in order.
    pub async fn read(&self, nodes: &[ReadValueId]) -> ClientResult<Vec<DataValue>> {
        self.read_with(nodes, TimestampsToReturn::Both, 0.0).await
    }

    /// Read service with explicit timestamps to return and max age (ms).
    pub async fn read_with(
        &self,
        nodes: &[ReadValueId],
        timestamps: TimestampsToReturn,
        max_age: f64,
    ) -> ClientResult<Vec<DataValue>> {
        if nodes.is_empty() {
            return Ok(Vec::new());
        }
        let r = self
            .send_request(
                ReadRequest {
                    max_age,
                    timestamps_to_return: timestamps,
                    nodes_to_read: Some(nodes.to_vec()),
                    ..Default::default()
                }
                .into(),
            )
            .await?;
        let ServiceResponse::Read(r) = r else {
            return Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE));
        };
        expect_len(r.results.unwrap_or_default(), nodes.len())
    }

    /// Reads the Value attribute of a node.
    pub async fn read_value(&self, node: &NodeId) -> ClientResult<DataValue> {
        first(self.read(&[ReadValueId::value_of(node.clone())]).await?)
    }

    /// Reads several attributes of a node (node-opcua `session.readAttributes`).
    pub async fn read_attributes(
        &self,
        node: &NodeId,
        attributes: &[AttributeId],
    ) -> ClientResult<Vec<DataValue>> {
        let ids: Vec<ReadValueId> = attributes
            .iter()
            .map(|a| ReadValueId::new(node.clone(), *a))
            .collect();
        self.read(&ids).await
    }

    /// Write service. One status code per value, in order.
    pub async fn write(&self, values: &[WriteValue]) -> ClientResult<Vec<StatusCode>> {
        if values.is_empty() {
            return Ok(Vec::new());
        }
        let r = self
            .send_request(
                WriteRequest {
                    nodes_to_write: Some(values.to_vec()),
                    ..Default::default()
                }
                .into(),
            )
            .await?;
        let ServiceResponse::Write(r) = r else {
            return Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE));
        };
        expect_len(r.results.unwrap_or_default(), values.len())
    }

    /// Writes the Value attribute of a node (node-opcua `session.write({ nodeId,
    /// attributeId: Value, value: { value: variant } })`). Returns the operation result.
    pub async fn write_value(&self, node: &NodeId, value: impl Into<Variant>) -> ClientResult<StatusCode> {
        first(
            self.write(&[WriteValue {
                node_id: node.clone(),
                attribute_id: AttributeId::Value.as_u32(),
                value: DataValue::new(value.into()),
                ..Default::default()
            }])
            .await?,
        )
    }

    /// One Browse request for several nodes, without following continuation points
    /// (`requested_max_references_per_node`: 0 lets the server decide).
    pub async fn browse_raw(
        &self,
        nodes: &[BrowseDescription],
        requested_max_references_per_node: u32,
    ) -> ClientResult<Vec<BrowseResult>> {
        let r = self
            .send_request(
                BrowseRequest {
                    view: ViewDescription::default(),
                    requested_max_references_per_node,
                    nodes_to_browse: Some(nodes.to_vec()),
                    ..Default::default()
                }
                .into(),
            )
            .await?;
        let ServiceResponse::Browse(r) = r else {
            return Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE));
        };
        expect_len(r.results.unwrap_or_default(), nodes.len())
    }

    /// BrowseNext: continues (or, with `release`, releases) continuation points.
    pub async fn browse_next(
        &self,
        continuation_points: &[ByteString],
        release: bool,
    ) -> ClientResult<Vec<BrowseResult>> {
        let r = self
            .send_request(
                BrowseNextRequest {
                    release_continuation_points: release,
                    continuation_points: Some(continuation_points.to_vec()),
                    ..Default::default()
                }
                .into(),
            )
            .await?;
        let ServiceResponse::BrowseNext(r) = r else {
            return Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE));
        };
        if release {
            return Ok(r.results.unwrap_or_default());
        }
        expect_len(r.results.unwrap_or_default(), continuation_points.len())
    }

    /// Browses a node and follows the continuation points (BrowseNext) until all references
    /// are read or [`max_browse_references`](crate::ClientBuilder::max_browse_references)
    /// is reached, or 1 KiB for each of them (the continuation point is then released). A bad result status becomes
    /// [`ClientError::Status`].
    pub async fn browse(&self, node: &BrowseDescription) -> ClientResult<Vec<ReferenceDescription>> {
        let config = &self.inner().client.config;
        let limit = config.max_browse_references;
        let mut room = limit.saturating_mul(MAX_REFERENCE_SIZE);
        let mut result = first(
            self.browse_raw(std::slice::from_ref(node), config.browse_max_references_per_node)
                .await?,
        )?;
        let mut out = Vec::new();
        loop {
            if result.status_code.is_bad() {
                return Err(ClientError::Status(result.status_code));
            }
            let page = result.references.take().unwrap_or_default();
            // a hostile server could send empty pages with a continuation point forever
            let progress = !page.is_empty();
            let size = page.iter().map(reference_size).sum::<usize>();
            room = room.saturating_sub(size);
            out.extend(page);
            let cp = result.continuation_point;
            if cp.as_bytes().is_empty() {
                break;
            }
            if out.len() >= limit || room == 0 || !progress {
                let _ = self.browse_next(std::slice::from_ref(&cp), true).await;
                out.truncate(limit);
                break;
            }
            result = first(self.browse_next(std::slice::from_ref(&cp), false).await?)?;
        }
        Ok(out)
    }

    /// Browses the forward hierarchical references of a node (all node classes, all
    /// result fields).
    pub async fn browse_children(&self, node: &NodeId) -> ClientResult<Vec<ReferenceDescription>> {
        self.browse(&BrowseDescription {
            node_id: node.clone(),
            browse_direction: BrowseDirection::Forward,
            reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
            include_subtypes: true,
            node_class_mask: 0,
            result_mask: BrowseResultMask::All.as_i32().unsigned_abs(),
        })
        .await
    }

    /// TranslateBrowsePathsToNodeIds for several paths.
    pub async fn translate_browse_paths(&self, paths: &[BrowsePath]) -> ClientResult<Vec<BrowsePathResult>> {
        let r = self
            .send_request(
                opcua_rs_types::TranslateBrowsePathsToNodeIdsRequest {
                    browse_paths: Some(paths.to_vec()),
                    ..Default::default()
                }
                .into(),
            )
            .await?;
        let ServiceResponse::TranslateBrowsePathsToNodeIds(r) = r else {
            return Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE));
        };
        expect_len(r.results.unwrap_or_default(), paths.len())
    }

    /// Resolves a relative path from the root folder, e.g.
    /// `"/Objects/Server.ServerStatus.State"` (node-opcua `makeBrowsePath("RootFolder",
    /// path)` + `session.translateBrowsePath`). See [`crate::path`] for the syntax.
    pub async fn translate_browse_path(&self, path: &str) -> ClientResult<NodeId> {
        self.translate_browse_path_from(&ObjectId::RootFolder.into(), path)
            .await
    }

    /// Resolves a relative path from `start`. Errors with the result status (e.g.
    /// `BadNoMatch`) when the path does not resolve to a local node.
    pub async fn translate_browse_path_from(&self, start: &NodeId, path: &str) -> ClientResult<NodeId> {
        let browse_path = make_browse_path(start.clone(), path)?;
        let result = first(self.translate_browse_paths(&[browse_path]).await?)?;
        if result.status_code.is_bad() {
            return Err(ClientError::Status(result.status_code));
        }
        result
            .targets
            .unwrap_or_default()
            .into_iter()
            .find(|t| t.remaining_path_index == u32::MAX && t.target_id.server_index == 0)
            .map(|t| t.target_id.node_id)
            .ok_or(ClientError::Status(StatusCode::BAD_NO_MATCH))
    }

    /// Call service for several methods.
    pub async fn call_raw(&self, methods: &[CallMethodRequest]) -> ClientResult<Vec<CallMethodResult>> {
        let r = self
            .send_request(
                CallRequest {
                    methods_to_call: Some(methods.to_vec()),
                    ..Default::default()
                }
                .into(),
            )
            .await?;
        let ServiceResponse::Call(r) = r else {
            return Err(ClientError::Status(StatusCode::BAD_UNKNOWN_RESPONSE));
        };
        expect_len(r.results.unwrap_or_default(), methods.len())
    }

    /// Calls a method (node-opcua `session.call({ objectId, methodId, inputArguments })`).
    /// The result carries the operation status and the output arguments.
    pub async fn call(
        &self,
        object_id: &NodeId,
        method_id: &NodeId,
        inputs: Vec<Variant>,
    ) -> ClientResult<CallMethodResult> {
        first(
            self.call_raw(&[CallMethodRequest {
                object_id: object_id.clone(),
                method_id: method_id.clone(),
                input_arguments: Some(inputs),
            }])
            .await?,
        )
    }

    /// Reads `Server.NamespaceArray`.
    pub async fn read_namespace_array(&self) -> ClientResult<Vec<String>> {
        let dv = self.read_value(&VariableId::Server_NamespaceArray.into()).await?;
        if dv.status().is_bad() {
            return Err(ClientError::Status(dv.status()));
        }
        match dv.value.as_ref().and_then(Variant::as_array).map(|a| &a.values) {
            Some(opcua_rs_types::ArrayValues::String(v)) => {
                Ok(v.iter().map(|s| s.as_str().to_string()).collect())
            }
            _ => Err(ClientError::Status(StatusCode::BAD_TYPE_MISMATCH)),
        }
    }

    /// Reads `Server.ServerStatus`.
    pub async fn server_status(&self) -> ClientResult<ServerStatusDataType> {
        let dv = self.read_value(&VariableId::Server_ServerStatus.into()).await?;
        if dv.status().is_bad() {
            return Err(ClientError::Status(dv.status()));
        }
        match &dv.value {
            Some(Variant::ExtensionObject(eo)) => Ok(eo.decode_inner(&self.inner().decoding)?),
            _ => Err(ClientError::Status(StatusCode::BAD_TYPE_MISMATCH)),
        }
    }

    /// Creates a subscription (node-opcua `ClientSubscription.create(session, options)`).
    pub async fn create_subscription(&self, options: SubscriptionOptions) -> ClientResult<Subscription> {
        Subscription::create(self.clone(), options).await
    }

    /// Closes the session: CloseSession (deleting the subscriptions), CloseSecureChannel,
    /// background tasks stopped, data change streams ended. Idempotent.
    pub async fn close(&self) -> ClientResult<()> {
        let inner = self.inner();
        if inner.closed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        // taken: a reconnection in progress sees `closed` under the same lock
        let channel = inner.conn.write().take();
        let mut result = Ok(());
        if let Some(c) = channel {
            if c.channel.is_connected() {
                let token = inner.data.lock().authentication_token.clone();
                let mut request: ServiceRequest = CloseSessionRequest {
                    delete_subscriptions: true,
                    ..Default::default()
                }
                .into();
                inner.fill_header(&mut request, token);
                result = match c.channel.send(request).await {
                    Ok(r) => check_response(r).map(|_| ()),
                    Err(e) => Err(e.into()),
                };
            }
            c.channel.close().await;
        }
        inner.shutdown_local();
        result
    }
}

/// Size of the references kept by [`Session::browse`] at most, per reference allowed.
const MAX_REFERENCE_SIZE: usize = 1024;

/// Exactly `n` results expected.
pub(crate) fn expect_len<T>(v: Vec<T>, n: usize) -> ClientResult<Vec<T>> {
    if v.len() == n {
        Ok(v)
    } else {
        Err(ClientError::Status(StatusCode::BAD_UNEXPECTED_ERROR))
    }
}

fn first<T>(v: Vec<T>) -> ClientResult<T> {
    v.into_iter()
        .next()
        .ok_or(ClientError::Status(StatusCode::BAD_UNEXPECTED_ERROR))
}

impl SessionInner {
    pub(crate) fn is_connected(&self) -> bool {
        !self.closed.load(Ordering::SeqCst)
            && *self.connected_tx.borrow()
            && self
                .conn
                .read()
                .as_ref()
                .is_some_and(|c| c.channel.is_connected())
    }

    pub(crate) fn session_id(&self) -> NodeId {
        self.data.lock().session_id.clone()
    }

    pub(crate) fn request_timeout(&self) -> Duration {
        self.client.config.request_timeout
    }

    /// Closes the local state: streams ended, tasks cancelled, `Closed` event.
    fn shutdown_local(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.connected_tx.send_replace(false);
        let subs = std::mem::take(&mut *self.subscriptions.lock());
        for s in subs {
            s.close_streams();
        }
        let _ = self.events.send(SessionEvent::Closed);
        self.cancel.cancel();
    }

    fn fill_header(&self, request: &mut ServiceRequest, token: NodeId) {
        let h = request.request_header_mut();
        h.authentication_token = token;
        h.request_handle = self.client.next_handle();
        h.timestamp = DateTime::now();
        if h.timeout_hint == 0 {
            h.timeout_hint = ms(self.request_timeout());
        }
    }

    /// Asks the supervisor to check the connection (and recover the session when
    /// `session_lost`).
    pub(crate) fn signal_lost(&self, session_lost: bool) {
        if session_lost {
            self.session_invalid.store(true, Ordering::SeqCst);
        }
        self.needs_recovery.store(true, Ordering::SeqCst);
        self.lost.notify_one();
    }

    async fn wait_connected(&self) -> ClientResult<ConnectedChannel> {
        if self
            .conn
            .read()
            .as_ref()
            .is_some_and(|c| !c.channel.is_connected())
        {
            self.signal_lost(false);
        }
        let mut rx = self.connected_tx.subscribe();
        let wait = async {
            loop {
                if self.closed.load(Ordering::SeqCst) {
                    return Err(ClientError::Closed);
                }
                if let Some(c) = self
                    .conn
                    .read()
                    .clone()
                    .filter(|c| *rx.borrow() && c.channel.is_connected())
                {
                    return Ok(c);
                }
                if rx.changed().await.is_err() {
                    return Err(ClientError::Closed);
                }
            }
        };
        tokio::select! {
            r = tokio::time::timeout(self.request_timeout(), wait) => {
                r.unwrap_or(Err(ClientError::Status(StatusCode::BAD_NOT_CONNECTED)))
            }
            _ = self.cancel.cancelled() => Err(ClientError::Closed),
        }
    }

    /// Sends a request on the current channel. With `wait`, waits for a reconnection in
    /// progress (at most the request timeout); otherwise fails with `BadNotConnected`.
    pub(crate) async fn send(
        &self,
        mut request: ServiceRequest,
        wait: bool,
    ) -> ClientResult<ServiceResponse> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(ClientError::Closed);
        }
        let current = self
            .conn
            .read()
            .clone()
            .filter(|c| c.channel.is_connected() && *self.connected_tx.borrow());
        let c = match current {
            Some(c) => c,
            None if wait => self.wait_connected().await?,
            None => return Err(ClientError::Status(StatusCode::BAD_NOT_CONNECTED)),
        };
        let token = self.data.lock().authentication_token.clone();
        self.fill_header(&mut request, token);
        *self.last_activity.lock() = Instant::now();
        let result = tokio::select! {
            r = c.channel.send(request) => r,
            _ = self.cancel.cancelled() => return Err(ClientError::Closed),
        };
        match result {
            Err(e) => {
                let e = ClientError::from(e);
                if e.is_connection_error() {
                    self.signal_lost(false);
                }
                Err(e)
            }
            Ok(response) => {
                let r = check_response(response);
                if let Err(e) = &r {
                    if e.is_session_error() {
                        self.signal_lost(true);
                    } else if e.is_connection_error() {
                        self.signal_lost(false);
                    }
                }
                r
            }
        }
    }

    fn keep_alive_interval(&self) -> Duration {
        self.client.config.keep_alive_interval.unwrap_or_else(|| {
            let timeout = self.data.lock().revised_timeout_ms;
            server_millis(timeout / 3.0, Duration::from_secs(10)).max(Duration::from_millis(500))
        })
    }

    /// Supervisor: keep-alive reads when idle, detection of connection losses, reconnection.
    async fn supervise(self: Arc<Self>) {
        loop {
            let interval = self.keep_alive_interval();
            let mut lost = false;
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = self.lost.notified() => {}
                _ = tokio::time::sleep(interval) => {
                    let idle = self.last_activity.lock().elapsed() >= interval;
                    if idle && self.is_connected() && !self.needs_recovery.load(Ordering::SeqCst) {
                        let request = ReadRequest {
                            nodes_to_read: Some(vec![ReadValueId::value_of(VariableId::Server_ServerStatus_State)]),
                            timestamps_to_return: TimestampsToReturn::Neither,
                            ..Default::default()
                        };
                        match self.send(request.into(), false).await {
                            Ok(ServiceResponse::Read(r)) => {
                                let state = r.results.unwrap_or_default().into_iter().next()
                                    .and_then(|dv| dv.value)
                                    .and_then(|v| i32::try_from(&v).ok());
                                if state.is_some_and(|s| s != ServerState::Running.as_i32()) {
                                    tracing::warn!(?state, "server not running");
                                }
                            }
                            Ok(_) => {}
                            Err(ClientError::Timeout) => {
                                tracing::warn!("keep-alive timed out: considering the connection lost");
                                lost = true;
                                self.needs_recovery.store(true, Ordering::SeqCst);
                            }
                            Err(e) => tracing::debug!(error = %e, "keep-alive failed"),
                        }
                    }
                }
            }
            if self.cancel.is_cancelled() || self.closed.load(Ordering::SeqCst) {
                return;
            }
            let channel_up = self
                .conn
                .read()
                .as_ref()
                .is_some_and(|c| c.channel.is_connected());
            if channel_up && !self.needs_recovery.load(Ordering::SeqCst) {
                continue;
            }
            if channel_up && !lost && !self.session_invalid.load(Ordering::SeqCst) {
                // a request failed with a connection error but the channel looks fine:
                // check it with a keep-alive read before tearing everything down
                self.needs_recovery.store(false, Ordering::SeqCst);
                let probe = ReadRequest {
                    nodes_to_read: Some(vec![ReadValueId::value_of(VariableId::Server_ServerStatus_State)]),
                    ..Default::default()
                };
                match self.send(probe.into(), false).await {
                    Ok(_) => continue,
                    Err(e) => tracing::info!(error = %e, "connection check failed"),
                }
            }
            if !self.recover().await {
                return;
            }
        }
    }

    /// Reconnects with backoff. Returns `false` when giving up (or closed).
    async fn recover(self: &Arc<Self>) -> bool {
        let old = self.conn.write().take();
        self.connected_tx.send_replace(false);
        let _ = self.events.send(SessionEvent::ConnectionLost);
        tracing::info!(url = %self.url, "connection lost, reconnecting");
        if let Some(old) = old {
            old.channel.close().await;
        }
        let policy = self.client.config.reconnect;
        let mut attempt: u32 = 0;
        loop {
            if !policy.allows(attempt) {
                tracing::warn!(attempts = attempt, "reconnection: giving up");
                self.shutdown_local();
                return false;
            }
            let delay = policy.delay(attempt);
            attempt = attempt.saturating_add(1);
            let _ = self.events.send(SessionEvent::Reconnecting(attempt));
            tokio::select! {
                _ = self.cancel.cancelled() => return false,
                _ = tokio::time::sleep(delay) => {}
            }
            let result = tokio::select! {
                // the channel being opened is closed when it is dropped
                _ = self.cancel.cancelled() => return false,
                r = self.reconnect_once() => r,
            };
            match result {
                Ok(_) if self.closed.load(Ordering::SeqCst) => return false,
                Ok(event) => {
                    tracing::info!(?event, attempt, "reconnected");
                    let _ = self.events.send(event);
                    return true;
                }
                Err(ClientError::Closed) => return false,
                Err(e) => tracing::info!(attempt, error = %e, "reconnection attempt failed"),
            }
        }
    }

    async fn reconnect_once(self: &Arc<Self>) -> ClientResult<SessionEvent> {
        let c = self.client.open_channel(&self.url).await?;
        if self.closed.load(Ordering::SeqCst) {
            c.channel.close().await;
            return Err(ClientError::Closed);
        }
        let _ = self.events.send(SessionEvent::Connected);
        let mut data = self.data.lock().clone();
        let mut recreated = true;
        if !self.session_invalid.load(Ordering::SeqCst) {
            match self.client.activate(&c, &mut data).await {
                Ok(()) => recreated = false,
                Err(e) if e.is_connection_error() || matches!(e, ClientError::Timeout) => {
                    c.channel.close().await;
                    return Err(e);
                }
                Err(e) => tracing::info!(error = %e, "the session cannot be reactivated: creating a new one"),
            }
        }
        if recreated {
            data = match self.client.create_and_activate(&c, &self.url).await {
                Ok(d) => d,
                Err(e) => {
                    c.channel.close().await;
                    return Err(e);
                }
            };
        }
        let session_id = data.session_id.clone();
        *self.data.lock() = data;
        let refused = {
            let mut conn = self.conn.write();
            if self.closed.load(Ordering::SeqCst) {
                Some(c)
            } else {
                *conn = Some(c);
                self.connected_tx.send_replace(true);
                None
            }
        };
        if let Some(c) = refused {
            c.channel.close().await;
            return Err(ClientError::Closed);
        }
        self.session_invalid.store(false, Ordering::SeqCst);
        self.needs_recovery.store(false, Ordering::SeqCst);
        *self.last_activity.lock() = Instant::now();
        for s in self.subscriptions.lock().iter() {
            s.touch();
        }
        let transferred = if recreated {
            self.restore_subscriptions(&session_id).await
        } else {
            false
        };
        self.publish_wake.notify_one();
        Ok(SessionEvent::Reconnected {
            session_recreated: recreated,
            subscriptions_transferred: transferred,
        })
    }

    /// After a new session was created: TransferSubscriptions (with initial values), and
    /// recreation of the subscriptions that could not be transferred. Returns `true` when
    /// all were transferred.
    async fn restore_subscriptions(self: &Arc<Self>, session_id: &NodeId) -> bool {
        let subs: Vec<Arc<SubscriptionState>> = self.subscriptions.lock().clone();
        if subs.is_empty() {
            return false;
        }
        let ids: Vec<u32> = subs.iter().map(|s| s.id()).collect();
        let results = match self
            .send(
                TransferSubscriptionsRequest {
                    subscription_ids: Some(ids),
                    send_initial_values: true,
                    ..Default::default()
                }
                .into(),
                false,
            )
            .await
        {
            Ok(ServiceResponse::TransferSubscriptions(r)) => r.results.unwrap_or_default(),
            Ok(_) => Vec::new(),
            Err(e) => {
                tracing::info!(error = %e, "TransferSubscriptions failed: recreating the subscriptions");
                Vec::new()
            }
        };
        let mut all = true;
        for (i, sub) in subs.iter().enumerate() {
            let ok = results.get(i).is_some_and(|r| r.status_code.is_good());
            if ok {
                tracing::info!(subscription_id = sub.id(), "subscription transferred");
                sub.on_transferred(session_id);
            } else {
                all = false;
                if let Err(e) = sub.recreate(self).await {
                    tracing::warn!(error = %e, "cannot recreate the subscription: tried again later");
                }
            }
        }
        all
    }
}
