# `opcua-rs-client` API

Async OPC UA client: discovery, sessions, Read / Write / Browse / TranslateBrowsePaths / Call,
subscriptions and automatic reconnection. Port of node-opcua-client and
node-opcua-pseudo-session, built on `opcua-rs-secure-channel`. Full rustdoc:
`cargo doc -p opcua-rs-client --open`; runnable example: `examples/simple_client.rs`.

```rust
use std::time::Duration;
use futures::StreamExt;
use opcua_rs_client::*;

let client = Client::builder()
    .application_name("MyClient")
    .application_uri("urn:host:MyClient")          // written in the generated certificate
    .pki_dir("./pki-client")                       // own cert created if missing
    .security(SecurityPolicy::Basic256Sha256, MessageSecurityMode::SignAndEncrypt) // or .security_auto()
    .identity(IdentityToken::user_name("user1", "password1"))
    .request_timeout(Duration::from_secs(10))
    .session_timeout(Duration::from_secs(60))
    .reconnect(ReconnectPolicy { initial_delay: Duration::from_millis(500), max_delay: Duration::from_secs(20), max_attempts: None })
    .build()?;

let endpoints = client.get_endpoints("opc.tcp://host:4840").await?;
let session = client.connect("opc.tcp://host:4840/UA/Server").await?;

let dv = session.read_value(&NodeId::string(1, "Temperature")).await?;
session.write_value(&NodeId::string(1, "SetPoint"), 21.5f64).await?;      // -> StatusCode
let refs = session.browse_children(&ObjectId::ObjectsFolder.into()).await?;
let state = session.translate_browse_path("/Objects/Server.ServerStatus.State").await?;
let r = session.call(&object_id, &method_id, vec![Variant::Double(1.0)]).await?;  // CallMethodResult

let sub = session.create_subscription(SubscriptionOptions {
    publishing_interval: Duration::from_millis(100), ..Default::default()
}).await?;
let mut items = sub.monitor(vec![
    MonitoredItemRequest::value(NodeId::string(1, "Counter"))
        .sampling_interval(Duration::from_millis(100)).queue_size(10).deadband_absolute(0.5),
]).await?;                                   // items.items: handles + statuses; items is a Stream
while let Some(DataChange { item, value, overflow }) = items.next().await { /* ... */ }

sub.delete().await?;
session.close().await?;
```

## node-opcua → opcua-rs

| node-opcua | opcua-rs |
|---|---|
| `OPCUAClient.create({ applicationName, securityMode, securityPolicy, connectionStrategy, ... })` | `Client::builder()...build()?` |
| `client.getEndpoints()` | `client.get_endpoints(url)` |
| `client.findServers()` | `client.find_servers(url, &[])` |
| `client.connect(url)` + `client.createSession(userIdentity)` | `client.connect(url)` → `Session` (identity from the builder) |
| `{ type: UserTokenType.UserName, userName, password }` | `IdentityToken::user_name(user, password)` (`Zeroizing<String>`) |
| `{ type: UserTokenType.Certificate, certificateData, privateKey }` | `IdentityToken::X509 { cert, key }` |
| `session.read({ nodeId, attributeId })` / `session.read([...])` | `session.read_value(&id)` / `session.read(&[ReadValueId])` / `read_with(.., timestamps, max_age)` |
| `session.readVariableValue(id)` | `session.read_value(&id)` |
| `session.write({ nodeId, attributeId, value })` | `session.write_value(&id, variant)` / `session.write(&[WriteValue])` |
| `session.browse(nodeToBrowse)` (follows continuation points) | `session.browse(&BrowseDescription)` (BrowseNext loop, capped by `max_browse_references`) |
| `session.browse` without auto BrowseNext / `session.browseNext` | `session.browse_raw(&[..], max_refs_per_node)` / `session.browse_next(&[cp], release)` |
| `makeBrowsePath("RootFolder", "/Objects/Server")` + `session.translateBrowsePath` | `session.translate_browse_path("/Objects/Server")`, `translate_browse_path_from(&start, path)`, `path::make_browse_path`, `translate_browse_paths(&[BrowsePath])` |
| `session.call({ objectId, methodId, inputArguments })` | `session.call(&object, &method, inputs)` / `call_raw(&[CallMethodRequest])` |
| `session.registerNodes([..])` / `unregisterNodes` | `session.register_nodes(&[..])` / `unregister_nodes` |
| AddNodes, AddReferences, DeleteNodes, DeleteReferences requests | `session.add_nodes(&[..])`, `add_references`, `delete_nodes`, `delete_references` |
| `subscription.modify(..)`, `setPublishingMode` | `sub.modify(options)`, `sub.set_publishing_mode(bool)` |
| `monitoredItem.modify`, `setMonitoringMode` | `sub.modify_items(&handles, \|i\| i.queue_size = 10)`, `sub.set_monitoring_mode(&handles, mode)` |
| `session.constructExtensionObject`, `extractNamespaceDataType` | `session.type_dictionary()`, `read_dynamic_value`, `write_structure` |
| `session.readNamespaceArray()` | `session.read_namespace_array()` |
| `session.read(Server_ServerStatus)` | `session.server_status()` → `ServerStatusDataType` |
| pseudo-session / `session.performMessageTransaction` | `session.send_request(ServiceRequest)` (header filled, faults → errors) |
| `ClientSubscription.create(session, { requestedPublishingInterval, requestedLifetimeCount, requestedMaxKeepAliveCount, maxNotificationsPerPublish, priority })` | `session.create_subscription(SubscriptionOptions { .. })` |
| `ClientMonitoredItem.create(sub, itemToMonitor, { samplingInterval, queueSize, discardOldest, filter })` / `ClientMonitoredItemGroup.create` | `sub.monitor(vec![MonitoredItemRequest::value(id).sampling_interval(..).queue_size(..)])` |
| `monitoredItem.on("changed", dataValue => ...)` | `items.next().await` → `DataChange { item, value, overflow }` |
| `monitoredItem.terminate()` | `sub.unmonitor(&handles)` |
| `subscription.terminate()` | `sub.delete()` |
| `subscription.on("keepalive")` | `sub.stats().keep_alives`, `sub.since_last_message()` |
| `client.on("connection_lost" / "reconnecting" / "connection_reestablished")`, `session.on("session_restored")` | `session.state_events()`: `ConnectionLost`, `Reconnecting(n)`, `Connected`, `Reconnected { session_recreated, subscriptions_transferred }`, `SubscriptionStatus { .. }`, `Closed` |
| `session.close()` + `client.disconnect()` | `session.close()` |

## Connection and security

`Client::connect` runs (node-opcua `OPCUAClient` + `ClientSession` creation):

1. **GetEndpoints** over an unsecured channel and **endpoint selection**: `opc.tcp` endpoints
   with a supported policy (None, Basic256Sha256, Aes128_Sha256_RsaOaep, Aes256_Sha256_RsaPss)
   and a user token policy for the configured identity. `.security(policy, mode)` needs an
   exact match; `.security_auto()` takes the highest `securityLevel`, then SignAndEncrypt >
   Sign > None, then the strongest policy (None only when there is no client certificate).
   The client always connects to the URL given by the application (not the host name of the
   endpoint URL).
2. **Server certificate verification** with the PKI (`opcua-rs-crypto` `CertificateManager`):
   trust list, chain, validity, key size and algorithms of the policy, key usage `Server`,
   application URI = `endpoint.server.applicationUri`, host name of the URL
   (`.verify_server_host_name(false)` to disable). The certificate is verified whenever it is
   used: secure channel, or encryption / signature of the user token over a None channel.
   Unknown certificates are copied to `rejected/` and the connection fails with
   `Status(BadCertificateUntrusted)`, unless `.trust_server_certificate_on_first_use(true)`
   (default `false`), which moves them to `trusted/certs`. To trust a rejected certificate:
   `client.certificate_manager()?.trust(&cert)`.
3. **OpenSecureChannel** (the endpoint certificate is pinned: the OPN response must carry it).
4. **CreateSession**: 32-byte client nonce, own certificate; the response must carry the
   endpoint certificate, a valid server signature of `clientCertificate || clientNonce`, a
   server nonce of ≥ 32 bytes (secure policies), and a `serverEndpoints` list still offering
   the selected policy and mode (downgrade protection).
5. **ActivateSession**: client signature of `serverCertificate || serverNonce`; identity token
   per its user token policy (policy of the token, else of the endpoint):
   * user name: password encrypted with `encrypt_user_secret` (RSA-OAEP, legacy format with
     the server nonce). A password that would travel in clear (token policy None over a
     channel that is not SignAndEncrypt) is refused with `Config` unless
     `.allow_insecure_password()`. Passwords are `Zeroizing<String>` and redacted in `Debug`.
   * X.509: certificate + signature of `serverCertificate || serverNonce` with the user key.

A secure policy without `pki_dir` is a `Config` error at `build()`. The own certificate is
created in `<pki_dir>/own` (RSA 2048, SAN URI = application URI, DNS = host name and
`localhost`); an existing certificate with another application URI is refused.

### ECC endpoints

`.security(SecurityPolicy::EccNistP256, mode)` (or P-384) uses an ECC certificate of the PKI folder,
created when first needed next to the RSA one. The client asks for the ephemeral key of the server
(`ECDHPolicyUri`), checks its signature with the server certificate and encrypts the password for
it (`EccEncryptedSecret`). Without a key the password is not sent (`ClientError::Config`). With
`security_auto()` the `securityLevel` of the server decides; at equal level RSA is preferred.

## Custom structures

```rust
use opcua_rs_client::dynamic::{DynamicStructure, DynamicValue};
let DynamicValue::Structure(mut p) = session.read_dynamic_value(&node).await? else { return };
if let Some(DynamicValue::Scalar(Variant::Double(x))) = p.get("X") { println!("{x}"); }
p.set("X", DynamicValue::Scalar(Variant::Double(2.0)));
session.write_structure(&node, &p).await?;
```

`session.type_dictionary()` browses the data types from BaseDataType and reads their
`DataTypeDefinition` once per session (`refresh_type_dictionary()` after a model change); see
"Dynamic structures" in `API-address-space.md`. `decode_extension_object` and `decode_variant` work
on values received by subscriptions. Bounds: `MAX_DATA_TYPES` (20 000) types, 10 000 references
per type, the decoding limits, and no endless continuation points. Servers without
`DataTypeDefinition` (before OPC UA 1.04) are not supported.

## Requests and errors

Every request gets the authentication token, a request handle, the current timestamp and a
`timeoutHint` (request timeout, default 30 s). `ClientError`:

| Variant | When |
|---|---|
| `Status(StatusCode)` | ServiceFault, bad `serviceResult`, single-operation helpers (`translate_browse_path` → `BadNoMatch`, `browse` with a bad result), local security checks |
| `Channel(ChannelError)` | connection lost, `ERR` from the server, transport errors (requests in flight when the connection breaks) |
| `Timeout` | no response within `max(request timeout, timeoutHint)` |
| `Closed` | the session was closed (or reconnection gave up) |
| `Config(String)` | invalid configuration, no matching endpoint, password in clear refused |

`err.status_code()`, `err.is_connection_error()`, `err.is_session_error()`. Multi-operation
services (`read`, `write`, `call_raw`, `browse_raw`) return the per-operation results.

## Historical access

`history_read_raw` / `history_stream_raw`, `history_read_modified`, `history_read_at_time`,
`history_read_processed`, `history_update_data`...: see [API-history](API-history.md#client).

## Files and push certificate management

`ClientFile` reads and writes FileType objects; `PushCertificateManagement` and `TrustListFile` manage the
certificate and the trust list of a server. See [API-files](API-files.md). When a server replaces its
certificate, the sessions reconnect if the new one is trusted (`BadCertificateUntrusted` otherwise).

## Reconnection

A supervisor task per session detects connection losses (failed requests, closed channel,
keep-alive read of `ServerStatus.State` when the session is idle, every third of the session
timeout, at most 10 s) and reconnects with exponential backoff + equal jitter:
`delay(n) = min(initial_delay · 2ⁿ, max_delay)`, randomised in `[delay/2, delay]`, `max_attempts`
(`None` = forever, `ReconnectPolicy::disabled()` = never).

Each attempt: GetEndpoints + certificate verification + new secure channel, then

1. **ActivateSession on the new channel** (the session is still alive on the server): same
   session, subscriptions kept; the publish engine resumes and republishes what was missed →
   `Reconnected { session_recreated: false, .. }`;
2. otherwise (`BadSessionIdInvalid`, server restarted, session expired): **new session**, then
   **TransferSubscriptions** with `sendInitialValues = true`; subscriptions that cannot be
   transferred are **recreated** with all their monitored items (same client handles, so the
   same streams) → `Reconnected { session_recreated: true, subscriptions_transferred }`.

Data change streams keep working across reconnections. Requests in flight when the connection
breaks fail with `Channel(..)`; requests issued while reconnecting wait for the reconnection
(at most the request timeout), then fail with `Status(BadNotConnected)`. When `max_attempts`
is exhausted the session is closed (`Closed` event, streams end).

## Publish engine and back-pressure

One task per session keeps `max(2, subscriptions + 1)` Publish requests outstanding (at most
`.max_publish_requests(n)`, default 5, and at most the limit learnt from
`BadTooManyPublishRequests`); `session.publish_engine_stats()` shows the state. Sequence
numbers are acknowledged in the next Publish; gaps (seen on notifications or keep-alives) are
filled with Republish when listed in `availableSequenceNumbers` (missing messages are
delivered before the newer one), otherwise counted as `lost`; duplicates are dropped.
StatusChangeNotifications become `SessionEvent::SubscriptionStatus` (a bad status recreates
the subscription); no message during the revised lifetime also reports `BadTimeout`.

Each `monitor` call has its own bounded stream (`.data_change_queue_size(n)`, default 1024).
The publish loop **never blocks**: when a consumer lags, the oldest value is dropped,
`stream.dropped()` counts it and the oldest value still buffered has `overflow = true`.
Streams end when their items are removed, the subscription deleted or the session closed.
Events have their own streams, see [Events and alarms](#events-and-alarms).

## Events and alarms

```rust
use opcua_rs_client::{events::{field, of_type}, EventFilterBuilder, MonitoredItemRequest};

let filter = EventFilterBuilder::conditions()            // basic fields + state of the conditions
    .select("2:PumpId")                                  // browse path, "ConditionId" is special
    .filter(field("Severity").ge(500u16) & !field("SourceName").like("Test%"));
let mut events = sub.monitor_events(vec![
    MonitoredItemRequest::events(filter.clone()),        // Server object
    MonitoredItemRequest::events_of(tank, filter),       // events notified by a node
]).await?;
events.filter_results;                                   // Option<EventFilterResult> per item
sub.condition_refresh().await?;
while let Some(n) = events.recv().await {                // EventNotification { item, event, overflow }
    let e = n.event;                                     // EventData
    if e.boolean("AckedState.Id") == Some(false) && let Some(id) = e.condition_id() {
        session.acknowledge(&id, &e.event_id(), "seen").await?;
    }
}
```

| node-opcua | opcua-rs |
|---|---|
| `constructEventFilter(fields, whereClause)` | `EventFilterBuilder` (`new`, `basic`, `conditions`, `select`, `select_of`, `filter`, `of_type`) |
| `ofType`, `and`, `or`, `lessThan`... | `events::of_type`, `field(..).lt(..)`, `&`, `\|`, `!`, `between`, `in_list`, `like`, `is_null`, `cast`, `bit_and`, `bit_or` |
| `subscription.monitor({ attributeId: EventNotifier }, { filter })` | `sub.monitor_events(vec![MonitoredItemRequest::events(filter)])` → `EventItems` (a `Stream`) |
| `acknowledgeCondition`, `confirmCondition`, `addCommentCondition` | `session.acknowledge`, `confirm`, `add_comment` |
| `callConditionRefresh(session, subscriptionId)` | `sub.condition_refresh()`, `sub.condition_refresh_item(handle)` |
| (call of the methods) | `session.timed_shelve`, `one_shot_shelve`, `unshelve`, `suppress`, `enable_condition`, `disable_condition`, `respond` |

* A bad operation status is an error: `ClientError::Status(BadConditionBranchAlreadyAcked)`... Some
  servers (node-opcua) only accept the EventId of the **last** event of a condition: a comment or an
  acknowledgement replaces it.
* `EventItems` is bounded by `data_change_queue_size`: a slow consumer loses the oldest events
  (`dropped()`, `overflow`). Events lost by the server are announced by an event with
  `is_queue_overflow()`.
* The stream survives reconnections. Nothing is lost while the subscription is kept; after
  `Reconnected { session_recreated: true, subscriptions_transferred: false }` the items have been
  recreated: call `condition_refresh()` to get the current alarms.
* `monitor` refuses event requests and `monitor_events` value requests (`ClientError::Config`).

## Interoperability

`tests/interop_node.rs` (ignored unless `OPCUA_TEST_SERVER_URL` is set) runs against the
node-opcua sample server of `crates/opcua-rs-client/tests/interop_node/` (see its README):
None, Basic256Sha256 and Aes256_Sha256_RsaPss SignAndEncrypt × anonymous / user name / X.509;
read, write, call, translate, browse with continuation points, subscriptions, idle keep-alive,
publish request limit, untrusted certificate, network cut through a TCP proxy (session
reactivated), session expiry (subscription transferred) and server restart (session and
subscription recreated). Checked with node-opcua 2.197.

## Limitations (0.1)

* No reverse connect, no discovery server registration.
* Reference type names in relative paths resolve against namespace 0 only (others by NodeId,
  `<ns=2;i=4001>`).
* Server certificate verification and PKI writes run on the async thread.
