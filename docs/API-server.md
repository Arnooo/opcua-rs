# `opcua-rs-server` API

Async OPC UA server: endpoints, sessions, the attribute / view / method / subscription
services, built on `opcua-rs-secure-channel` and `opcua-rs-address-space`. Port of
node-opcua-server, -server-configuration and the node-opcua-service-* packages.
Full rustdoc: `cargo doc -p opcua-rs-server --open`. Example:
`cargo run -p opcua-rs-server --example simple_server -- --anonymous`.

## Quick start

```rust
use opcua_rs_server::*;
use opcua_rs_address_space::{VariableOptions, VariableValue};
use opcua_rs_types::{AccessLevelType, DataTypeId, DataValue, ObjectId};

let server = Server::builder()
    .application_name("MyServer")
    .application_uri("urn:myhost:MyServer")          // = certificate SAN URI = namespace 1
    .product_uri("urn:opcua-rs:server")
    .build_info(BuildInfo { manufacturer_name: "ACME".into(), ..Default::default() })
    .endpoint_url("opc.tcp://0.0.0.0:4840/UA/MyServer")
    .advertised_host("myhost")                       // default: bind host, or machine name for 0.0.0.0
    .security(SecurityPolicy::None, MessageSecurityMode::None)
    .security(SecurityPolicy::Basic256Sha256, MessageSecurityMode::SignAndEncrypt)
    .pki_dir("./pki")                                // own certificate created on first start
    .allow_anonymous(false)                          // the default
    .users(UserStore::from_hashes([("user1", hash_password("secret")?)]))
    .limits(ServerLimits { max_sessions: 50, ..Default::default() })
    .build()?;
{
    let mut space = server.address_space().write();  // Arc<parking_lot::RwLock<AddressSpace>>
    let ns = space.register_namespace("urn:my");
    space.namespace(ns).add_variable(VariableOptions {
        browse_name: "Temperature".into(),
        organized_by: Some(ObjectId::ObjectsFolder.into()),
        data_type: DataTypeId::Double.into(),
        access_level: AccessLevelType::CURRENT_READ,
        value: VariableValue::Static(DataValue::new(21.5)),
        ..Default::default()
    })?;
}
let handle = server.start().await?;                  // binds and spawns the acceptor
println!("{} {}", handle.local_addr(), handle.endpoint_url());
// ... handle.metrics(), handle.address_space().write().set_value(..)
handle.shutdown().await;
// or: server.run_until(tokio::signal::ctrl_c()).await?;
```

## node-opcua → opcua-rs

| node-opcua | opcua-rs |
|---|---|
| `new OPCUAServer({ port, resourcePath, buildInfo, ... })` | `Server::builder().endpoint_url("opc.tcp://0.0.0.0:<port>/<path>").build_info(..).build()?` |
| `securityPolicies` / `securityModes` | `.security(policy, mode)` per endpoint (repeatable) |
| `serverCertificateManager: new OPCUACertificateManager({ rootFolder })` | `.pki_dir(dir)` (+ `.pki_options(PkiOptions { .. })`), or `.certificate(cert, key)` |
| `allowAnonymous` (default true in node-opcua) | `.allow_anonymous(bool)` (default **false**) |
| `userManager: { isValidUser(user, password) }` | `.users(UserStore)` or `.users(\|user, password\| -> Result<UserIdentity, StatusCode>)` / any `Authenticator` |
| `userManager.getUserRoles` (admin) | `UserIdentity { name, is_admin }` → `AccessContext` |
| X.509 user tokens | `.x509_users(X509UserStore)` or any `X509Authenticator` |
| `serverCapabilities.maxSessions`, `operationLimits.*` | `.limits(ServerLimits { .. })` (also published in `Server.ServerCapabilities`) |
| `alternateHostname` | `.advertised_host(..)`, `.certificate_dns_names(..)` |
| `await server.initialize(); server.engine.addressSpace` | `server.address_space()` (available right after `build`) |
| `addressSpace.getOwnNamespace()` | `space.namespace(1)` (namespace 1 = application URI) or `space.register_namespace(uri)` |
| `await server.start()` | `let handle = server.start().await?` |
| `server.endpoints[0].endpointDescriptions()` | `server.endpoints()` / `handle.endpoints()` |
| `await server.shutdown(timeout)` | `.shutdown_delay(d)` + `handle.shutdown().await` |
| `server.currentSessionCount`, `server.engine.currentSubscriptionCount` | `handle.metrics().sessions`, `.subscriptions` |

Values, methods and nodes use the address space API (`docs/API-address-space.md`):
`add_variable` with `VariableValue::Static` or `VariableValue::Bound { get, set }`,
`set_value` (≙ `setValueFromSource`), `add_method` / `bind_method` (≙ `bindMethod`).

## Configuration and security defaults

* **No endpoint, no server**: at least one `.security(..)` is required; `None` must be
  listed explicitly. Secure endpoints require a PKI folder (client certificates are
  verified by the `CertificateManager`; unknown ones land in `<pki>/rejected`, move them to
  `<pki>/trusted/certs` or use `PkiOptions { auto_accept_unknown: true }` in development).
* **Own certificate**: with `pki_dir`, `ensure_own_certificate` loads or creates an RSA-2048
  certificate for the application URI, DNS names = advertised host, `localhost` and
  `certificate_dns_names`, IP 127.0.0.1. Never overwritten.
* **Anonymous** is refused unless `allow_anonymous(true)`.
* **Passwords are never accepted in clear on an unencrypted channel** unless
  `allow_plaintext_password(true)`: on the `None` endpoint the UserName token policy carries
  `SecurityPolicyUri = <strongest secure policy configured>` (Basic256Sha256 preferred), so
  clients encrypt the password with the server certificate and the session nonce
  (`opcua_rs_crypto::decrypt_user_secret`); without any secure policy the UserName policy is
  not advertised.
* **Stored passwords** are Argon2id PHC strings (`hash_password`); unknown users are checked
  against a dummy hash (constant response time); Argon2 and RSA run on the blocking pool.
* **Failed logins** are delayed per remote IP (100 ms, doubling, up to 5 s, forgotten after
  10 min) and logged with the user name and address — never the password.
* **CreateSession** (secured channel): the client certificate must be the channel
  certificate, its SAN URI must equal `ClientDescription.ApplicationUri`
  (`BadCertificateUriInvalid`), client nonce ≥ 32 bytes; the server signs
  `clientCertificate ‖ clientNonce`. Server nonces: 32 bytes CSPRNG, new for every
  CreateSession / ActivateSession. Authentication tokens: 32 random bytes (opaque NodeId).
* **ActivateSession** verifies the client signature over `serverCertificate ‖ serverNonce`
  (`BadApplicationSignatureInvalid`), the identity token against the endpoint's token
  policies, and for X.509 tokens the user token signature (`BadUserSignatureInvalid`).
  A session may move to a new channel (re-bind) only with the same user and the same
  client certificate.
* Requests carrying a token of a session bound to another channel →
  `BadSecureChannelIdInvalid`; not activated → `BadSessionNotActivated`.

| Identity outcome | Status |
|---|---|
| anonymous refused / unknown policy id / token type not offered | `BadIdentityTokenInvalid` |
| wrong password, unknown user | `BadUserAccessDenied` |
| password not decryptable (wrong nonce, algorithm) | `BadIdentityTokenInvalid` |
| clear-text password refused | `BadIdentityTokenRejected` |
| X.509 certificate not accepted | `BadIdentityTokenRejected` |

## Limits (`ServerLimits`)

| field | default | when exceeded |
|---|---|---|
| `max_connections` | 200 | `ERR BadTooManySessions`, socket closed |
| `max_sessions` | 100 | CreateSession `BadTooManySessions` |
| `max_subscriptions` / `_per_session` | 1000 / 50 | `BadTooManySubscriptions` |
| `max_monitored_items` / `_per_subscription` | 100 000 / 10 000 | per item `BadTooManyMonitoredItems` |
| `max_event_items_per_subscription` | 1000 | per item `BadTooManyMonitoredItems` |
| `max_monitored_items_per_call` | 1000 | `BadTooManyOperations` |
| `max_pending_publish_per_session` | 20 | oldest Publish answered `BadTooManyPublishRequests` |
| `max_retransmission_queue` | 100 messages / subscription | oldest dropped |
| `max_queue_size` | 1000 | revised queue size |
| `max_notifications_per_publish` | 10 000 | more → `moreNotifications` |
| `max_browse_continuation_points` | 10 / session | `BadNoContinuationPoints` |
| `max_references_per_node` | 1000 | rest via continuation point |
| `max_nodes_per_read` / `write` | 10 000 | `BadTooManyOperations` (empty → `BadNothingToDo`) |
| `max_nodes_per_browse` / `method_call` / `translate_browse_paths` / `register_nodes` | 1000 | `BadTooManyOperations` |
| `max_request_size` | 16 MiB | transport `MaxMessageSize` |
| session timeout | 10 s … 1 h (0 → 1 h) | revised |
| publishing interval | 50 ms … 1 h | revised |
| sampling interval | 50 ms … 1 h (−1 → publishing interval) | revised |
| `max_keep_alive_count` | 12 000 (0 → 10) | revised |
| lifetime | ≥ 3 × keep-alive, ≤ `max_subscription_lifetime` (24 h) | revised |
| `max_requests_in_flight_per_channel` | 64 | back-pressure |
| `max_pending_requests_per_channel` | 100 | channel stops reading |

Plus the transport / decoding limits of the secure channel (`docs/API-secure-channel.md`).

## Services

| Service | Notes |
|---|---|
| GetEndpoints, FindServers | endpoints filtered by `profileUris`; server certificate in every endpoint; FindServers filtered by `serverUris` |
| CreateSession, ActivateSession, CloseSession, Cancel | see security above; CloseSession always deletes the subscriptions (`deleteSubscriptions = false` is not honoured); Cancel answers `cancelCount = 0` |
| Read | `maxAge` < 0 → `BadMaxAgeInvalid`, timestamps, index ranges, data encoding (address space) |
| Write | batch; access with the session identity (`AccessLevel & UserAccessLevel` for non-admins) |
| Browse, BrowseNext | continuation points per session (released by BrowseNext with release, CloseSession, exhaustion) |
| TranslateBrowsePathsToNodeIds, RegisterNodes, UnregisterNodes | RegisterNodes returns the ids unchanged |
| Call | see Methods; `Server.GetMonitoredItems`, `Server.ResendData`, `ConditionRefresh` and the condition methods are bound |
| CreateSubscription, ModifySubscription, SetPublishingMode, DeleteSubscriptions, Publish, Republish | see Subscriptions |
| TransferSubscriptions | from another session of the **same identity** (else `BadUserAccessDenied`); the old session gets `StatusChangeNotification(GoodSubscriptionTransferred)`; `sendInitialValues` re-queues the last values |
| Create/Modify/Delete MonitoredItems, SetMonitoringMode, SetTriggering | see Subscriptions |
| everything else (AddNodes, History*, Query*, RegisterServer...) | `ServiceFault BadServiceUnsupported`, channel and session stay usable |

Diagnostics are not returned (`diagnosticInfos` null). Per-operation results carry the
status codes of the address space.

## How values work

* `VariableValue::Static`: Read returns the stored value; Write and `set_value` replace it
  and notify monitored items immediately (change-driven, `AddressSpace::watch_value`).
* `VariableValue::Bound { get, set }`: the getter is called under the address space read
  lock (keep it fast, never lock the address space in it); monitored items **sample** it at
  their sampling interval. Push values of slow sources with `set_value` from a task.
* `Server.ServerStatus` (+ `CurrentTime`, `State`, `SecondsTillShutdown`,
  `ShutdownReason`), `ServerCapabilities` (from `ServerLimits`) and
  `ServerDiagnostics.ServerDiagnosticsSummary` (live counters) are bound by the server.

## How methods work

`Call` looks up the handler with `method_handler_for` under the read lock (checks object,
method, Executable / UserExecutable), validates the input arguments (`BadArgumentsMissing`,
`BadTooManyArguments`, or `BadInvalidArgument` with per-argument `BadTypeMismatch` in
`inputArgumentResults`), **releases the lock**, then runs the handler on the blocking thread
pool (`spawn_blocking`): handlers may be slow, may block and may lock the address space
(`set_value`). The methods of one request run in order. `MethodContext` carries the object,
the method and the user (`user_is_admin`, `user_name`).

## How subscriptions work

* One tokio task per subscription (no task or timer per monitored item):
  publishing timer, samplers grouped by sampling interval (one deadline per group, all
  items of a group read under one read lock), and the `watch` receivers of change-driven
  items multiplexed in one `FuturesUnordered`.
* Value attribute of a stored variable → change-driven (every change seen is filtered and
  queued; consecutive changes faster than the task wakes up are coalesced). Bound variables
  and other attributes → sampled.
* Filters: `DataChangeFilter` trigger Status / StatusValue / StatusValueTimestamp,
  deadband Absolute (numeric types, ≥ 0) or Percent (needs an `EURange` property, else
  `BadMonitoredItemFilterUnsupported`); deadbands apply per element to arrays.
  An `EventFilter` on a Value → `BadMonitoredItemFilterUnsupported`; a data change filter on another
  attribute → `BadFilterNotAllowed`. EventNotifier: see [Events](#events-alarms-and-audit).
* Queues: `queueSize` (≥ 1, ≤ `max_queue_size`), `discardOldest`, overflow bit
  (InfoType DataValue + Overflow, `0x480`) on the value next to the discarded one.
* Monitoring modes: Disabled clears the queue; Sampling queues without reporting (reported
  with a triggering item, SetTriggering); re-enabling reports the current value.
* Publish requests are queued per session; acknowledgements are processed first (results
  in the response that carries the next message). Keep-alives every `maxKeepAliveCount`
  cycles (first cycle included) carry the next sequence number without consuming it.
  A subscription with data and no queued request is *late* and answers the next request
  immediately. `Republish` serves the retransmission queue (`BadMessageNotAvailable`).
* Lifetime: a cycle without any queued Publish request increments the lifetime counter;
  at `lifetimeCount` the subscription is deleted and a `StatusChangeNotification(BadTimeout)`
  is delivered with the next Publish. Publish without subscription → `BadNoSubscription`;
  queued requests expire with `BadTimeout` after their `timeoutHint`.
* Session close / timeout / shutdown answer the queued Publish requests with
  `BadSessionClosed` / `BadShutdown`.

## Events, alarms and audit

* **Event items**: a MonitoredItem on the EventNotifier attribute of the Server object, or of any
  Object / View with the `SubscribeToEvents` bit, with an `EventFilter`. Results:
  `BadAttributeIdInvalid` (node without EventNotifier), `BadNotSupported` (bit not set),
  `BadUserAccessDenied`, `BadFilterNotAllowed` (missing or other filter), `BadEventFilterInvalid`.
  The `EventFilterResult` is always returned, also with a refused item. ModifyMonitoredItems replaces
  the filter and keeps the queue.
* **Permissions**: the user needs `ReceiveEvents` on the monitored node, and, for each event, on its
  source, its event type and its condition; other events are silently skipped.
* **Queues**: `queueSize` 0 or 1 → 1000 (at most `max_queue_size`). The first event discarded adds an
  `EventQueueOverflowEventType` event, before (`discardOldest`) or after the queue. Each subscription
  buffers at most 4096 events before evaluating them; events lost there also give the overflow
  event. A NotificationMessage carries at most 100 000 event fields.
* **ConditionRefresh / ConditionRefresh2** answer the requesting subscription (or item) only;
  RefreshStart and RefreshEnd ignore the where clause, the conditions do not.
  `BadSubscriptionIdInvalid`, `BadMonitoredItemIdInvalid`, `BadRefreshInProgress`.
* The server binds the condition methods at `build()` and runs `AddressSpace::poll_alarms` every
  200 ms (shelving timers, inputs bound to getters).
* **Audit events** (`.audit_events(true)`, default off, published in `Server.Auditing`):
  AuditCreateSession, AuditActivateSession, AuditSession (close), AuditWriteUpdate (old and new
  value), AuditUpdateMethod, with the result of the service. Only administrators receive them. User
  identity tokens are left null. Written values and method arguments are included: do not enable them
  when these can hold secrets.

## Architecture

* `Server::start` binds a `TcpListener`; the acceptor enforces `max_connections` with a
  semaphore and spawns one task per connection (`opcua_rs_secure_channel::accept`, then a
  request loop). Each request runs in its own task (at most
  `max_requests_in_flight_per_channel` per channel); responses go through the channel's
  `ResponseSender`, in any order.
* The address space is an `Arc<parking_lot::RwLock<AddressSpace>>`; Read / Browse take the
  read lock per batch of 256 operations, Write the write lock; no lock is held across an
  `.await`.
* Sessions live in a `RwLock<HashMap>` keyed by authentication token; a housekeeping task
  (500 ms) closes timed-out sessions and expires Publish requests.
* `tracing` spans `connection{remote}` → `channel{id, policy}` → `subscription{id}`;
  events never contain passwords, nonces, keys or tokens.
* Shutdown: `ServerState = Shutdown` (+ `SecondsTillShutdown`), wait `shutdown_delay`, stop
  accepting, close the sessions, close the channels with `ERR BadShutdown`, wait ≤ 5 s for
  the connection tasks.

## Interoperability

Checked with node-opcua 2.197 `OPCUAClient` against `examples/simple_server` (script
`tests/interop_node/client_check.mjs`): GetEndpoints; None and Basic256Sha256 /
SignAndEncrypt; anonymous and `user1` (password encrypted, also on None); browse, read,
write (incl. type mismatch / read-only), Call `Add` (incl. argument errors), ServerStatus,
CurrentTime, TranslateBrowsePath, `ClientSubscription` + `ClientMonitoredItem` (change-driven,
written and sampled values), keep-alives, wrong password, anonymous refused, and a recursive
crawl from RootFolder (≈1 700 nodes, 11 000 references in both directions with BrowseNext,
45 000 attributes read).

## Limitations (0.1)

* Audit events cover sessions, writes and method calls only. No history, no node management services, no RegisterServer /
  discovery server, no diagnostics infos.
* Roles are admin / non-admin (address space limitation); no RolePermissions.
* `Cancel` cancels nothing; `maxAge` is ignored (values are always current).
* Change-driven monitored items report every change the subscription task observes (they
  do not throttle to the sampling interval); bursts faster than the task wake-up are
  coalesced to the latest value.
