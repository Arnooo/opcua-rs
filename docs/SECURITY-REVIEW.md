# Security review (pre-0.1)

Scope: the whole workspace at the time of the 0.1 release candidate (types, transport, secure
channel, crypto / PKI, address space, server, client), its dependencies, and a new fuzzing
setup. Method: reading the code paths that handle untrusted input (not only grepping),
fuzzing, targeted regression tests for every fix. This is an internal review, not an
external audit.

## Threat model

| Attacker | Capabilities | Main assets at risk |
|---|---|---|
| **Network attacker** (no credentials) | opens TCP connections, sends arbitrary bytes, Hello / OPN with any policy offered, `None` channels if configured; on a `None` channel can read and modify traffic (MITM) | server availability (CPU, memory, disk, connection and session slots), confidentiality / integrity of secured channels, credentials |
| **Malicious client** (valid certificate and/or user) | everything above plus authenticated services: sessions, subscriptions, monitored items, browse, write, call | other sessions (hijacking), server resources, data the user may not access |
| **Malicious server** (for `opcua-rs-client`) | answers with arbitrary messages and revised parameters, controls GetEndpoints content | client availability (panics, loops, memory), credentials sent by the client, downgrade |
| **Local file system** | whoever can write the PKI folder or the NodeSet2 files | trust decisions (trusted/ is a trust anchor by design), private key confidentiality |

Out of scope: physical access, a compromised host, side channels other than timing of
secret comparisons, denial of service by bandwidth alone.

## What was reviewed

* **Decoding limits** (`opcua-rs-types`): every length prefix is checked against the limit
  and the remaining input before allocation; arrays pre-allocate at most 64 KiB; nesting
  depth limited for Variant / DataValue / ExtensionObject / DiagnosticInfo (extension object
  bodies inherit the depth). New: decoded-memory budget (F-01).
* **Encoding recursion**: `encode` / `byte_len` are not depth-limited. Values reach the
  encoder either decoded (depth ≤ `max_recursion_depth`, so encoding recursion is bounded by
  the same depth) or built by the application (address space values, method results).
  Risk accepted (A-03): no network path builds deeper values than it decoded.
* **Integer arithmetic in size computations**: chunk sizes (`u32::try_from` on sealing,
  header size checked against the negotiated buffer before buffering), symmetric /
  asymmetric padding (`checked_sub` chains, `ExtraPaddingSize` path), assembler sums
  (`saturating_add`), `usize`/`u32`/`i32` casts (clippy `cast_possible_truncation` is on;
  remaining `as` casts are widening). No issue found.
* **Secure channel**: sequence numbers (strict `last + 1`, wrap only after
  `UInt32::MAX − 1024`, shared by OPN/MSG/CLO), token selection and expiry (old token
  accepted only until its lifetime, channel closed when the current token expires), renewal
  checks (same policy, same certificates, same mode, Renew only), policy downgrade
  (policy URI and `(policy, mode)` must be in `allowed`, `None` only if configured, mode
  `None` iff policy `None`), receiver thumbprint, client nonce length, symmetric signature
  verified *before* the padding is inspected (no padding oracle), asymmetric padding and
  signature, channel id checks. Client: server nonce length, pinned server certificate, OPN
  response request id, renewal delay (F-07).
* **Certificate validation**: server side the client certificate is verified by the PKI
  before the RSA work, the CreateSession certificate must be the channel certificate and its
  SAN URI must equal `ClientDescription.ApplicationUri`; client side the endpoint
  certificate is verified (trust list, chain, policy, usage `Server`, application URI, host
  name of the URL) whenever it protects the channel or the user token, is pinned for the OPN,
  must be the one returned by CreateSession, and the CreateSession endpoint list must still
  offer the selected policy and mode. `.security_auto()` never selects `None` when the client
  has a certificate, so stripping secure endpoints from an unsecured GetEndpoints fails.
* **Timing-safe comparisons**: HMAC verification (aws-lc), user secret nonce suffix
  (`verify_slices_are_equal`), Argon2 verification, dummy hash for unknown users. Equality
  checks on certificates, thumbprints and policy URIs compare public data. Session lookup by
  authentication token is a hash map lookup on 32 random bytes (no practical oracle).
* **Nonces and randomness**: aws-lc `RAND_bytes`; channel nonces 32 bytes (length enforced
  both ways), session nonces 32 bytes renewed on every Create/ActivateSession, authentication
  tokens 32 random bytes, session ids random GUIDs, channel ids a counter (public, not an
  authenticator).
* **Session hijacking**: a request is accepted only on the channel the session is bound to
  (`BadSecureChannelIdInvalid`); re-binding requires an activated session, the same client
  certificate (none ↔ none), a valid client signature on secure channels and the same user
  identity. CloseSession only from the bound channel. See A-04 for `None` channels.
* **User tokens**: clear-text passwords refused unless the channel is SignAndEncrypt or
  `allow_plaintext_password`; encrypted secrets checked (algorithm URI, length prefix, nonce);
  X.509 tokens need a signature with the user key and an `X509Authenticator`; client refuses
  to send a password in clear unless `allow_insecure_password`. Zeroization: see A-05.
* **DoS limits**: connections (semaphore, pre-handshake 8 KiB chunks, 10 s Hello+OPN
  deadline against slowloris), chunk / message / chunk count / interleaved partial messages,
  pending and in-flight requests per channel, sessions, subscriptions, monitored items,
  publish requests, continuation points, references per browse, operations per service,
  browse-path elements and fan-out, NodeSet2 loader bounds, failed-login delays. New:
  F-01 to F-04. Remaining: A-01, A-02.
* **Logs**: no passwords, nonces, keys or tokens are logged; client-provided session names
  are stripped of control characters, user names are logged with `Debug` (escaped). New:
  F-08. Remaining: A-10.
* **Panics reachable from the network**: clippy denies `unwrap`/`expect`/`panic`/indexing in
  non-test code; every remaining slicing (`Bytes::slice`, `split_at`) and arithmetic in the
  chunk code was checked by hand. Float-to-`Duration` conversions were the gap (F-05, F-06).
* **PKI file system**: file names are derived from hex thumbprints / SHA-256 of CRLs (no path
  traversal from certificate content); private key written atomically with mode 0600 in a
  0700 folder; reads bounded in size and file count. New: F-04. Symlinks in the trust
  folders are followed (local administrator's choice).
* **`unsafe`**: forbidden by the workspace lints; no occurrence.
* **Supply chain**: `cargo deny check` (advisories, bans, licences, sources) and
  `cargo audit` clean; no `[advisories] ignore` needed. Licence allow-list reduced to the
  licences actually used; `ring` and `openssl-sys` banned in addition to `rsa` and `openssl`.
  Duplicates: `syn` 2/3 (build time only), `rand_core` 0.6/0.10 (small), `windows-link`
  (Windows only); no duplicated heavy runtime dependency.

## Findings

| id | severity | component | description | status |
|---|---|---|---|---|
| F-01 | High | types | **Decoded memory amplification.** An empty `DataValue` is 1 byte on the wire and ~80 bytes in memory (Variant 32, boxed payloads more). A 15 MB request (within `max_message_size` and `max_array_length`) made of Variant arrays of DataValue arrays decoded into ~1.2 GB before any session check, on any channel including `None`; up to 100 such requests could be queued per channel. | Fixed: `DecodingOptions::max_decoded_memory` (default 128 MiB) charges `size_of` × length of every array and 64 bytes per nested value, extension object bodies included (`tests/hostile.rs::decoded_memory_is_bounded`). |
| F-02 | High | server | **Argon2 memory exhaustion.** Every password verification allocates ~19 MiB on the blocking pool (512 threads). A flood of ActivateSession requests with user name tokens (CreateSession needs no credentials; the per-IP throttle only applies after failures are recorded) could run hundreds of verifications at once → several GB. | Fixed: a semaphore sized to the CPU count (2..=16) guards user token decryption and password verification (`tests/sessions.rs::concurrent_password_logins`). |
| F-03 | Medium | server | **Session table exhaustion.** Sessions created but never activated stayed until their requested timeout (≤ 1 h): `max_sessions` CreateSession requests locked every other client out. | Fixed: non-activated sessions expire after ≤ 30 s and the oldest of them is evicted when the table is full; activated sessions are never evicted (`sessions_never_activated_are_evicted_when_full`). |
| F-04 | Medium | crypto | **Unbounded writes to `rejected/`.** Each unknown certificate presented in an OPN (before any proof of key possession) was written with an fsync on the async thread: disk filling and runtime stalls. | Fixed: `PkiOptions::max_rejected_certificates` (default 1000) (`tests/pki.rs::rejected_folder_is_bounded`). |
| F-05 | Medium | client | **Panic on hostile revised values.** NaN / infinite / huge revised publishing intervals and session timeouts from the server reached `Duration::from_secs_f64` (`clamp` keeps NaN) and panicked in session / subscription code. | Fixed: `server_millis()` maps non-finite / negative values to zero and caps large ones (`config.rs` unit test). |
| F-06 | Low | server | A huge node `MinimumSamplingInterval` (nodeset, attribute write) became the revised sampling interval and overflowed `Duration::from_secs_f64` in the subscription task. | Fixed: capped at `max_sampling_interval` (`subscriptions.rs::huge_minimum_sampling_interval_is_capped`). |
| F-07 | Low | secure-channel (client) | A server revising the token lifetime to 0 made the client renew in a tight loop (RSA sign + encrypt per iteration). | Fixed: renewal delay ≥ 1 s (unit test). |
| F-08 | Low | transport | ERR reasons are peer-controlled and logged / returned by `close_reason()`: CR/LF and ANSI escapes could forge log lines. | Fixed: control characters replaced with U+FFFD on decode (unit test). |
| F-09 | Info | supply chain | Licence allow-list contained five unused licences; `ring` (second crypto backend) not banned. | Fixed (`deny.toml`). |
| A-01 | Medium | server | A secure channel without any session keeps its connection slot until its token expires (≤ `max_token_lifetime`, 1 h, renewable): `max_connections` (200) idle unauthenticated connections deny service. Inherent to connection-limited servers; the Hello / first OPN deadline already prevents slowloris before the channel exists. | Fixed (0.2): the server marks a channel as bound while an **activated** session uses it (ActivateSession, CloseSession, timeout, move to another channel; updates serialized) and closes it with ERR `BadTimeout` after `ServerConfig::session_bind_timeout` (default 30 s) otherwise; a session created but not activated does not count. `channel_idle_timeout` (opt-in) closes silent channels (`opcua-rs-server/tests/access.rs::channels_without_session_are_closed`). An attacker can still reconnect: per-IP limits remain a deployment recommendation. |
| A-02 | Medium | server / secure-channel | Worst-case memory per connection: a 16 MiB message being assembled, plus up to `max_pending_requests_per_channel` (100) + `max_requests_in_flight_per_channel` (64) decoded requests of up to `max_decoded_memory` each, times 200 connections. | Fixed (0.2): one `MemoryBudget` for the whole server (`ServerLimits::max_total_request_memory`, default 512 MiB) covers the chunks buffered for incomplete messages, the decoded requests queued and those being processed; the reservation of a request is held until its response is handed to the writer (`access.rs::request_memory_is_shared_by_the_channels_and_released`). Exhaustion refuses requests (`BadOutOfMemory`) instead of growing. Not covered: responses waiting in the writer queues, values stored in the address space and monitored item queues (bounded by their own limits). One client can use the whole budget: a deliberate flood degrades service, not memory. |
| A-03 | Low | types | Encoding (`encode`, `byte_len`) is recursive. Only values decoded under `max_recursion_depth` or built by the application reach it. | Fixed (0.2, types): `encode` and `byte_len` stop at `MAX_ENCODING_DEPTH` (`EncodeDepthGuard`). The server and client send through these encoders only; the values built from client data (additional headers, diagnostics) have a fixed depth. |
| A-04 | Low | server | On a `None` channel the authentication token travels in clear: a passive attacker can re-bind an *anonymous* session to their own channel (same identity: anonymous). Sessions with user credentials need the credentials again; secured sessions need the client certificate and its key. | Accepted (inherent to `None`; documented in SECURITY.md). |
| A-05 | Low | server / secure-channel | Not zeroized: the clear-text password inside the decoded `UserNameIdentityToken` when clear-text passwords are accepted, decrypted OpenSecureChannel bodies (nonces) in some paths, the decoded request buffers. | Fixed for the server (0.2): OPN bodies, nonces, ECDH secrets and decrypted request bodies of SignAndEncrypt channels (secure channel); the server moves the identity token out of the request without copying it, and the password field, encrypted or not, lives in a zeroizing buffer until the authenticator returns. Remaining: individual chunks of multi-chunk requests, request bodies of `None` / Sign channels (already public on the wire), and on the client the encoded ActivateSession request when the password is protected by the channel only. |
| A-06 | Low | server | One `warn` log line per refused connection / failed login: an attacker can flood the logs. | Accepted. Recommendation: rate-limited logging. |
| A-07 | Low | crypto | Certificate verification (and the bounded `rejected/` writes) run on the async threads; CRL `nextUpdate` not enforced, no OCSP / CRL download. | Accepted (documented limitations). |
| A-08 | Low | server | The failed-login throttle is per IP address (10 000 entries): an attacker with many addresses gets no delay. F-02 bounds the global cost. | Accepted. |
| A-09 | Info | client | Server-provided NodeIds (event notification type ids) are logged at debug level with `Display` (string identifiers not escaped). | Accepted (debug level). |

### Additions of 0.2 (sessions, roles, node management)

| id | severity | component | description | status |
|---|---|---|---|---|
| B-01 | High | address-space / server | **Role escalation through node management.** ConfigureAdmin may add references and nodes; attaching or deleting properties of the roles (`Identities`) would have let it grant itself SecurityAdmin. | Fixed before release: the RoleSet, the roles and their properties can only be changed by SecurityAdmin, in both reference directions (`session_access.rs::configure_admin_cannot_touch_the_role_set`). |
| B-02 | Medium | address-space | **Excluded applications.** A role with `ApplicationsExclude` was granted to a client whose application URI was unknown (`None` channel), and a role limited to an endpoint matched its URL only, whatever the security mode. | Fixed: no authenticated URI, no role with an application list; endpoints match URL, mode and policy (`role_claims_need_an_authenticated_application_and_the_whole_endpoint`). |
| B-03 | Medium | server | **Values of the previous user.** When ActivateSession changed the user of a session, the values queued in its monitored items, the messages kept for Republish and its browse continuation points stayed available to the new user; change-driven items never checked the access again. | Fixed: dropped on a change of user or a less protected channel; access checked at every change; samples read with an older context are discarded, also when an activation, a role change and the sampling overlap (`access.rs::another_user_of_the_session_gets_nothing_from_the_previous_one`, `roles_are_granted_and_revoked_at_run_time`). |
| B-04 | Medium | server | **Anonymous subscriptions** could be taken over by any anonymous session with TransferSubscriptions. | Fixed: same application URI and certificate required. On a `None` channel the URI is only claimed: see A-04. |
| B-05 | Low | server | Session and subscription diagnostics reveal the names, applications and activity of the other clients; the standard nodeset and node-opcua give them to everybody. | ConfigureAdmin / SecurityAdmin only by default (`public_session_diagnostics` to change it). User names and certificates: SecurityAdmin over SignAndEncrypt, always. |
| B-07 | Medium | server | **Events of another user.** Events queued, waiting in the subscription or being checked when the user or the roles of a session change must not reach the new user; audit events reveal user names and written values. | By design: permissions and AccessRestrictions checked at delivery and again on a role change, everything dropped on a change of user; audit events for SecurityAdmin over SignAndEncrypt only (`events.rs::events_of_the_previous_user_are_dropped`, `revoked_role_stops_the_events`, `restricted_sources_need_an_encrypted_channel`, `audit_events`). |
| B-06 | Low | client | A hostile server could answer BrowseNext with empty pages and a continuation point forever. | Fixed: the point is released after an empty page. |

Historical access (0.2): requests, responses, stored values, continuation points and the queue of
the recorder are bounded (`HistoryLimits`, see [API-history](API-history.md)); a continuation point
is a cursor tied to the user, roles and channel protection that opened it (B-03 applies:
`history_access.rs`), and the rights are checked again at every page; SQL statements only take bound
parameters. An operator accepting HistoryUpdate (`writable`) opens it to every user unless role
permissions restrict it. Fuzz target `history_read`: 7 min, 1 834 779 executions, 9 396 edges /
25 287 features, then 3 min and 1 292 070 executions with the session access context, no crash.

Discovery (0.2, `opcua-rs-discovery`, [API-discovery](API-discovery.md)):

| id | severity | component | description | status |
|---|---|---|---|---|
| C-01 | High | discovery | **Registration in the name of another server**, to divert its clients. | By design: signed channel, trusted certificate, ServerUri equal to its application URI, for the removals too (`lds.rs::only_authenticated_servers_register_themselves`). A trusted server can still register any URL for itself. |
| C-02 | Medium | client | **Lying discovery server.** Its answers are not authenticated (FindServers needs no security). | `connect_with_discovery` pins the application URI, reconnections included (`old_or_lying_discovery_server`). It makes the client open TCP connections to the hosts it names (at most 10). |
| C-03 | Medium | discovery | **SemaphoreFilePath** is a path chosen by the registering server: existence of files, network paths. | Ignored by default; otherwise only below configured folders, symbolic links resolved, same answer in every other case (`semaphore_files`). |
| C-04 | Medium | discovery | **Exhaustion** by anonymous queries or by registrations. | 1000 registrations of 4 KiB at most (known servers can always renew), token buckets per address (4096 addresses followed, IPv6 by /64), small requests, no session. The largest answer to FindServers is about 4 MB. |
| C-05 | Medium | discovery (`mdns`) | **Forged mDNS packets.** Anything on the local network can announce false servers, fill the cache, withdraw a service, or force ours to change its name and finally stop being announced. | Inherent to mDNS. Off by default; one interface; socket bound to the multicast group (packets from other networks are not received); 500 services, 200 packets/s, 4 KiB per packet; names, hosts, paths and capabilities checked; an answer at most once per second, never unicast (no reflection). FindServers never uses it. |
| C-06 | Low | server | A registering server connects to the configured discovery server only; a hostile one can refuse it or delay the shutdown by 3 s. | Accepted. Answers limited to 1 MiB, 64 endpoints. |
| C-07 | Medium | server | **Event history**: events recorded for everybody, read by users without the right to receive them. | `ReceiveEvents` checked for each event at each read, audit events for SecurityAdmin over an encrypted channel (`event_history.rs::only_receivable_events_are_returned`). Memory, page size and events examined per page are bounded. |

Fuzz target `mdns_packets`: 4 min, 183 983 executions (each one several packets), 2257 edges / 6588 features, no crash.

Client tools (0.2): a crawl of a hostile server is bounded in nodes, references, depth and memory, and
every page must bring a reference (`opcua-rs-client/tests/pseudo_session.rs`). The samples of the
aggregate filters are bounded per item and for the whole server, and forgotten when the user
changes. FindAlias works within a budget and filters its result by the Browse permission. The command
line refuses unknown certificates and unprotected endpoints by default, takes no secret as an argument,
and removes the control, bidirectional and invisible characters of everything it prints. Fuzz target
`decode`: 3 min, 909 349 executions, 10 848 edges / 21 118 features, no crash.

### Files and push certificate management (0.2)

New attack surface: a client with a role can write files chosen by the application, and an administrator can
change the trust anchors and the identity of the server. Nothing is offered unless the application asks for it
([API-files](API-files.md)). Assets: files of the server, trust list, private key, availability (lockout).

| id | severity | component | description | status |
|---|---|---|---|---|
| P-01 | High | server | **Handles and transactions of the previous user.** A session changes its user with ActivateSession: a file handle or staged certificates would have passed to the next user, also when the Open of the previous user ends after the activation. | By design: a `SessionScope` per session and user, ended by a change of user, a less protected channel or the end of the session; what is opened late is refused (`files.rs::a_change_of_user_closes_the_handles`, `push.rs::a_change_of_user_ends_the_transaction`). |
| P-02 | High | server | **Private key in the audit events.** The method events carry the input arguments: with auditing on, the private key given to UpdateCertificate would have been sent to every SecurityAdmin subscriber. | Fixed: arguments after the certificate and its issuers are removed; file content above 4 KiB too (`audit_events_without_private_key`). |
| P-03 | High | server | **Certificate checks skipped.** The checks of a new server certificate ran once for each policy using it: none for the RSA certificate of a server with ECC and `None` endpoints. | Fixed before release: always at least once. |
| P-04 | Medium | address-space | **Recursion on a crafted model.** Resolving a method of a type to the one of the instance through any hierarchical reference could loop for ever on references added by a client (AddReferences). | Fixed before release: components only, one step. |
| P-05 | Medium | server | **Lockout.** A wrong trust list or certificate prevents every administrator from connecting. | `prevent_lockout` (default): the client applying a trust list must be accepted by it; an expired, foreign or unusable server certificate is refused (`trust_list_limits_and_lockout`, `invalid_certificates_and_keys`). |
| P-06 | Medium | server | **Handshake during a change.** A channel verified against the old trust list, or opened with the old certificate, could be registered after the open channels were examined. | Fixed: a channel is closed when the security configuration changed since its handshake started. |
| P-07 | Low | server | A client could hold the write lock of a file, or a transaction, as long as its session. | Handles time out (5 min, 60 s for the trust list), transactions too (10 min). |
| P-08 | Low | crypto | A crash during a replacement: the trust list may keep certificates to remove (additions are written first, CRLs before everything). | Accepted: never fewer revocations, and never a key without its certificate (finished at the next start: `own_certificate_replacement`). |
| P-09 | Low | server | A replaced private key stays in memory until its channels are closed (`apply_delay`), and its file is unlinked, not overwritten on the disk. | Accepted. |

Checked: every method of the ServerConfiguration and of the trust list is refused without SecurityAdmin, and
on `None` and `Sign` channels (`role_and_encryption_are_required_by_every_method` enumerates them from
the address space); role permissions and AccessRestrictions on the nodes repeat the check. No path, file name
or extension comes from a client: certificates and CRLs are named after their hash, FileType objects have the
path given by the application, and FileDirectoryType is not implemented. Handles are random and the handle of
another session looks like an unknown one. Sizes: trust list (encoded, before and after merging), entries
per list, file size, chunk size, rejected list (512 KiB). `AddCertificate`, `RemoveCertificate` and
`ApplyChanges` re-evaluate the open channels and sessions; an unreadable trust list closes them (fail closed).
Private keys: no method returns one, `Debug` hides them, errors name the reason only, buffers are zeroized.
I/O errors, which contain paths, are logged and not sent.

Fuzz target `trust_list` (upload, checks of the result, removals): 5 min, 2 046 595 executions, about 3 400
edges / 8 200 features, no crash.

Deployment: anyone holding SecurityAdmin controls the identity of the server and who may connect. Give the role to
a dedicated identity, preferably with an X.509 token; do not combine with `auto_accept_unknown`.

Other points checked: ephemeral keys are given for the policy of the channel only, signed, used for
one successful activation, and bound to the session; the secret is verified (client signature
first) before it is decrypted; the claims used for roles are authenticated facts; concurrent
ActivateSession requests verified against the same nonce are refused (`BadNonceInvalid`);
NodeManagement and the RoleSet methods are off by default.

Totals (0.1): 2 High, 3 Medium (+2 accepted Medium), 3 Low fixed (+6 accepted Low / Info),
1 Info fixed. Every fix has a regression test; all fixes are in separate commits.

## 0.2 audit: client, protocol and tools

Independent review before 0.2.0 of what changed since 0.1 in the crates types, transport, secure channel,
crypto, client, discovery, command line and code generator, and of the dependencies and workflows. The server,
the address space, the history and the nodesets are audited separately. The statements of the
sections above were checked in the code: the one about `.security_auto()` was wrong (T-01).

| id | severity | component | description | status |
|---|---|---|---|---|
| T-01 | High | client, cli | **Downgrade to None.** GetEndpoints is not protected. With `.security_auto()` and `--policy auto`, the default of the command line, an attacker on the network only had to give the highest `securityLevel` to the endpoint without security, or to hide the others: the session was opened in clear, with the user name and an authentication token that anyone on the path could reuse. | Fixed: with a client certificate, None is never selected (`hostile_network.rs::auto_is_never_downgraded_to_none`, `cli.rs::a_server_without_security_is_refused_by_default`). |
| T-02 | Medium | client | **Downgrade to Sign**, in the same way: CreateSession only had to confirm the selected endpoint, not that nothing better was hidden. | Fixed: the endpoint list received on the secure channel must hold no better endpoint (`auto_is_never_downgraded_to_sign`). |
| T-03 | High | client | **Reconnection to another server.** An attacker able to cut the connection could take the place of the server: with `trust_server_certificate_on_first_use` every reconnection was a "first use" and trusted any new certificate; without it, another trusted server was accepted (its host name being checked, unless `verify_server_host_name(false)`). The client sent it the password. | Fixed: a session keeps the application URI of its server, and first use ends with `Client::connect` (`first_use_does_not_apply_to_reconnections`, `a_session_stays_with_its_server`). A server that changes its certificate must be trusted before, or connected to again. |
| T-04 | Medium | client | **Weaker reconnection.** With `.security_auto()` a session could come back from SignAndEncrypt to Sign, after the application (or `update_certificate`, which sends a private key) had checked its security. | Fixed: a reconnection is at least as protected (`reconnection_keeps_the_encryption`). |
| T-05 | Low | client | On first use, a certificate refused for its host name, its validity or its URI stayed in `trusted/`. | Fixed (`first_use_of_a_refused_certificate`). |
| T-06 | Medium | crypto | **An application acting as a CA.** Self-signed application certificates carry `cA` and `keyCertSign`: with `ignore_missing_crl`, the owner of a trusted one could sign a certificate for any other application, accepted as trusted. Without the option, the missing CRL refused it. `pathLenConstraint` was not checked. | Fixed: an application certificate is not an issuer, path length checked (`pki.rs::application_certificate_is_not_a_ca`, `path_length_is_checked`). |
| T-07 | Low | crypto | The temporary file of a private key was opened if it existed: a link or a readable file left there received the key. Needs write access to `own/private` (mode 0700), for example obtained before it was closed. | Fixed: always a new file (`private_key_is_never_written_to_an_existing_file`). |
| T-08 | Medium | client | **Subscription loop.** Each StatusChangeNotification with a bad status recreated the subscription at once: a hostile server made the client create thousands of subscriptions per second. | Fixed: once per message and per second (`subscriptions_are_not_recreated_in_a_loop`). |
| T-09 | Medium | client | **Streams limited in number only**: 1024 values of up to 16 MB each while the application is late. | Fixed: 64 MiB of encoded values per stream (`waiting_values_are_bounded_in_size`). Arrays of null values take more memory than their encoding. |
| T-10 | Medium | client | `Session::browse` and the data types read from the server (for the custom structures, also by the command line) were limited in number, not in size: several GB. | Fixed: 1 KiB per reference allowed; the types together are limited to `max_decoded_memory` (`browse_is_bounded_in_size`, `data_types_are_bounded_in_size`). |
| T-11 | Medium | address-space, client | **Amplification by the names of a structure.** The field names come from the server and were copied for each element of an array: a 64 KB name and a value of 1 MB made about 20 GB. | Fixed: they count in the decoded memory (`dynamic.rs::field_names_count_in_the_decoded_memory`). |
| T-12 | Low | types | Non-reversible JSON of a matrix without elements: dimensions `[4294967295, 0]` are valid, and wrote billions of empty rows. | Fixed (`json.rs::empty_matrix_is_not_expanded`). |
| T-13 | Low | cli | `decode`: the text of each message was limited, not the whole: a capture of 64 MiB took several GB. | Fixed: 64 MiB of text (`total_text_is_bounded`). |
| T-14 | Medium | codegen | **Code in a model.** `opcua-rs-codegen nodeset` wrote names of the model in comments of the generated Rust module; a line break in a name left the comment, and its author ran code in the build of whoever generated and compiled it. | Fixed (`nodeset.rs::names_are_not_code`). Generated code of a model received from someone else should still be read. |
| T-15 | Low | supply chain | GitHub Actions used movable tags and branches. The workflows have read permissions and no secret. | Fixed: pinned by commit, `persist-credentials: false`, version of cargo-fuzz fixed. The pins must be updated from time to time (Dependabot can do it). |
| T-16 | Info | cli | When no endpoint matched, the error advised `--policy None` without a word about its meaning. | Fixed. |
| T-17 | Low | client | The history helpers are limited by the number of values the caller asks for, not by their size, and the helpers following references or pages (types, arguments, history) have a time limit per request, not for the whole: a hostile server can use as much memory as it sends, and keep a call busy for hours. | Accepted: give a small `limit`, wrap the calls in a `timeout`. |
| T-18 | Low | cli | `pki trust` accepts the first 8 characters of a thumbprint (32 bits): an attacker can make a certificate starting with them, found if the right one is not in `rejected/`. The command shown to the user has the whole thumbprint. | Accepted: compare the whole thumbprint, printed again when it is trusted. |
| T-19 | Info | client | Not zeroized: the private key given to `update_certificate` and the password when only the channel protects it, in the request being sent (see A-05). `Debug` of a decoded `UserNameIdentityToken` shows its password; nothing in the crates logs one, `opcua-rs decode` prints it on purpose. | Accepted. |
| T-20 | Info | client | On an endpoint chosen explicitly without security, the password is encrypted for a verified certificate but the session is not protected: someone on the path can use it (A-04). | Inherent to `None`. |

Checked without finding: points of the ephemeral keys validated by aws-lc (wrong length, not on the curve, zero); a
new ephemeral key for each OpenSecureChannel request, response and user secret; one label and salt per direction,
keys of `Sign` derived for signing only; policy, certificate, thumbprint, request id and nonce length of the
OpenSecureChannel answer; a policy cannot be used with a key of the other family; the signature algorithm sent by the
peer never selects anything, and may be absent for the ECC policies only; ECC secrets verified before being decrypted,
nonces and MACs compared in constant time; signature of the ephemeral key of the server verified before a password
is encrypted for it, no password without it; CreateSession certificate, signature and nonce; discovery: a server
registers its own URI only, mDNS records are bounded and validated, FindServers does not use them; no secret in
logs, errors, `Debug` of the configuration or arguments; text printed by the command line and its errors filtered;
JSON reader bounded in depth, size and memory; permissions and atomicity of the installed keys, never a key with
the certificate of another; revocation applied before any other change of a trust list.

Supply chain: `cargo deny check` and `cargo audit` (also for `fuzz/Cargo.lock`) without advisory; the new direct
dependencies are clap, rpassword, miniz_oxide, and simple-dns, socket2, rusqlite behind features that are off by default.
The archives of the crates hold test keys (`opcua-rs-crypto/tests/fixtures`, made for tests), no other private file.

Not covered: side channels of aws-lc, formal conformance of the ECC policies (checked against
node-opcua only), Windows permissions of the PKI folder, the generated code of the standard types read
line by line, long fuzzing.

Fuzzing, 4 minutes per target, two at a time on the shared VPS, after the fixes of the types and of the command
line (a new corpus from `gen_seeds`; no crash, timeout or memory limit reached):

| target | execs | exec/s | coverage (edges / features) | corpus | crashes |
|---|---|---|---|---|---|
| `json_decode` | 2 157 257 | 8 951 | 24 206 / 36 236 | 2 406 | 0 |
| `ecc_open` | 1 645 751 | 6 828 | 4 472 / 7 354 | 869 | 0 |
| `ecc_secret` | 1 437 317 | 5 963 | 2 930 / 5 321 | 635 | 0 |
| `additional_header` | 2 635 679 | 10 936 | 8 586 / 12 090 | 2 229 | 0 |
| `asymmetric_open` | 2 194 644 | 9 106 | 4 753 / 8 510 | 1 051 | 0 |
| `symmetric_open` | 2 678 096 | 11 112 | 6 122 / 9 940 | 2 328 | 0 |
| `mdns_packets` | 342 216 | 1 419 | 2 445 / 7 236 | 685 | 0 |
| `decode` | 1 422 682 | 5 903 | 11 169 / 22 545 | 3 876 | 0 |
| `transport` | 1 866 949 | 7 746 | 609 / 3 109 | 452 | 0 |

## 0.2 audit: server

Scope: `opcua-rs-server`, `opcua-rs-address-space` and `opcua-rs-history` as they are before 0.2.0, by a
reviewer who did not write them, looking first at the interactions between the features added separately.
Attackers: anonymous client, user with few rights, ConfigureAdmin who is not SecurityAdmin, two users of
one session, client sending valid but hostile requests. Every fix has a test that failed before it
(except where noted), in `opcua-rs-server/tests/hostile.rs` (**h**), `history_access.rs` or
`opcua-rs-address-space/tests/client_changes.rs` (**c**).

"0.1" marks what is also in the published 0.1.

| id | severity | 0.1 | scenario | status |
|---|---|---|---|---|
| S-01 | High | yes | **Response amplification.** Reading 10 000 times the type dictionary of the standard nodeset (343 kB) in one request of about 100 kB makes 3.4 GB of values, and as much to encode them, for any session (anonymous included) whose client announces no maximum size. Same with Browse, TranslateBrowsePaths, and Call (Read of a file, repeated). | Fixed: `max_response_size` (64 MiB), checked while the response is built; the responses count in `max_total_request_memory` until written to the socket (h `responses_are_bounded`, `call_outputs_are_bounded`). |
| S-02 | High | yes | **Memory of the queues.** Within the default limits one client could make the server keep 100 000 items × 1000 values of 80 bytes (8 GB), or two copies of a 343 kB value in each item, without waiting (68 GB). Also: messages kept for Republish, browse continuation points. | Fixed: `max_session_memory` (256 MiB for the server) (h `memory_of_the_sessions_is_bounded`, unit tests of `subscription/item.rs`). One client can still use all of it: the others keep their small values, with shorter queues. |
| S-03 | High | yes | **Limits used up for ever.** CreateMonitoredItems overlapping DeleteSubscriptions, or CreateSubscription overlapping CloseSession, left the items and subscriptions counted: after some hundreds of attempts, `BadTooManyMonitoredItems` for everybody until the restart. | Fixed (h `overlapping_creations_and_deletions_release_the_limits`). |
| S-04 | High | yes | **A client that does not read its socket** blocked the housekeeping task, which waited for room in its channel: no session expired any more, a revoked role stayed (RoleSet changed by the application), the shutdown never ended. A client removed from the trust list kept its channel in the same way. | Fixed (h `a_client_that_does_not_read_does_not_stop_the_housekeeping`, `opcua-rs-secure-channel/tests/end_to_end.rs::a_client_that_does_not_read_is_closed`). |
| S-05 | Medium | no | **History of a deleted node.** ConfigureAdmin deletes a historised variable, adds another one with the same NodeId and the HistoryRead / HistoryWrite levels, then reads, changes or deletes a history declared read only. With `deleteTargetReferences = false`, the recorder, the value getters and the conditions also went to the new node. | Fixed (`the_history_does_not_follow_the_node_id`, c `nothing_is_left_of_a_deleted_node`). |
| S-06 | Medium | no | **Rights of the node management.** A node without the DeleteNode permission was deleted with its parent; an inverse reference changed a node without any right on it; ConfigureAdmin could add mandatory members to standard types that the server instantiates for every session. No path to SecurityAdmin was found. | Fixed (c `a_protected_node_is_not_deleted_with_its_parent`, `inverse_references_need_the_rights_of_both_nodes`, `standard_types_do_not_get_new_members`). |
| S-07 | Medium | no | **Methods of the types.** The handler of a type method ran for the instances without the permissions given to that method: after AddNodes, everybody could call it. TimedShelve, OneShotShelve and Unshelve ignored the permissions of the alarm. | Fixed (c `permissions_of_the_method_of_the_type`, `shelving_needs_the_rights_on_the_alarm`). Children do not inherit the RolePermissions of their parent: use the DefaultRolePermissions of the namespace. |
| S-08 | Medium | no | **Audit flood.** With auditing on, one Call or Write request *without session* raised an event per operation, any number of them, pushing the real events out of the queues and of the event history; the events kept values and identifiers of any size. | Fixed (h `audit_events_are_bounded`): values above 64 KiB are left null. |
| S-09 | Medium | no | **Event filters and aggregates on the runtime threads.** 1000 costly filters × 64 events, or a ConditionRefresh, blocked a thread for 9 s with the subscription locked; compiling 1000 filters held the lock of the address space for 2 s. | Fixed: work done by steps, at most 10 000 units per evaluation instead of 50 000 (h `event_filters_do_not_monopolize_a_thread`). The CPU time itself is still spent: see S-15. |
| S-10 | Medium | yes | **TranslateBrowsePaths**: 1000 paths going up and down through the type definitions held the lock of the address space for 10 s. | Fixed: 5 000 000 references examined per request, then `BadTooManyMatches`; lock released every 16 paths (h `translating_paths_is_bounded`). |
| S-11 | Low | partly | **Values on the wrong channel or for the wrong user**: queued Publish requests answered on the channel the session had left, which may protect less; browse continuation points kept after a downgrade; values of the previous user when SetMonitoringMode overlaps ActivateSession; values queued with more roles sent after a transfer. | Fixed (h `publish_requests_do_not_follow_...`, `browse_continuation_points_do_not_survive_a_downgrade`, `enabling_an_item_during_a_change_of_user`; unit test `rights_kept_by_a_transfer` for the last one, written with the fix). |
| S-12 | Low | yes | SetTriggering without limits (quadratic work, hundreds of MB of links); TransferSubscriptions ignored `max_subscriptions_per_session`. | Fixed (h `triggering_links_are_bounded`, `transferred_subscriptions_count_in_the_limit_of_the_session`). |
| S-13 | Low | no | One AddNodes request could instantiate 1000 times a type of 100 000 nested members. | Fixed: AddNodes refused from 1 000 000 nodes, `set_client_node_limit` (c `clients_add_a_limited_number_of_nodes`, written with the fix). |
| S-14 | Low | no | ConfigureAdmin can still degrade the server: large values in the nodes it adds, deletion of a node with tens of thousands of children (quadratic, with the write lock). | Accepted: node management is off by default and the role is trusted with the availability. |
| S-15 | Medium | yes | **CPU share.** No limit of the CPU time of a client: 64 costly requests at a time per channel (Browse, Read, FindAlias), and event filters if the application raises many events. | Not fixed: needs a scheduler or a quota per session, which is a design change. The requests are bounded and give way to the others, the service becomes slow. Lower `max_requests_in_flight_per_channel`, `max_connections` and `max_event_items_per_subscription` when unknown clients can connect. |
| S-16 | Low | no | A client with HistoryWrite on a variable stored in SQLite can fill the disk: `SqliteHistoryOptions` has no limit by default. The four history slots are shared: one client can delay the others. | Accepted, documented: set `max_values` or `max_age` with `writable`. |
| S-17 | Low | no | Without RolePermissions, every session, anonymous ones included, may acknowledge, disable, suppress or shelve the alarms (as in node-opcua). | Accepted: nothing before the application creates alarms. Give the Call permission on them to the operators. |

Checked without finding: the optional features are off by default and the 0.1 configurations do not become
more permissive (node management, role methods, audit, push management, histories, files, writable
history); the RoleSet cannot be changed by ConfigureAdmin through references, own reference types, subtypes
of RoleType or recursive deletion; file handles and transactions end with their user; the history
continuation points are tied to the user, roles and channel; lock order (address space, then session, then
subscription, then queues), no recursive read lock on the address space; SQL only with bound parameters.

Not covered: the aggregate algorithms (results), the NodeSet2 loader and the snapshots (local files), the
registration client, the cryptography and the codecs (audited separately); no test under real load with
hundreds of clients.

Fuzzing: `server_requests` now runs with every optional feature enabled and up to 8 requests per input.

| target | time | execs | exec/s | coverage (edges / features) | corpus | crashes |
|---|---|---|---|---|---|---|
| `server_requests` | 11 min | 468 459 | 708 | 28 897 / 65 714 | 2 717 | 0 |
| `event_filter` | 5 min | 3 833 271 | 12 325 | 6 778 / 11 154 | 1 346 | 0 |
| `history_read` | 5 min | 2 196 970 | 7 064 | 11 894 / 31 250 | 4 302 | 0 |
| `trust_list` | 5 min | 2 276 801 | 7 320 | 3 471 / 8 408 | 880 | 0 |

The findings above are about quantities and overlapping requests, which this fuzzing does not detect
(one client, one request at a time).

## Fuzzing

Setup: `fuzz/` (cargo-fuzz, libFuzzer + AddressSanitizer, nightly), seeds generated by
`gen_seeds` (node-opcua recorded packets, every service message of the standard dictionary,
sample values, chunks sealed with the targets' fixed keys, OPN requests for the fixed server
certificate, NodeSet2 fixture). Options: `-rss_limit_mb=2048 -timeout=10`. Coverage counts are libFuzzer's (instrumented edges of the whole binary reached / features). Two targets ran
in parallel on a shared 6-core VPS (other builds running), so exec/s are conservative.

| target | time | execs | exec/s | coverage (edges / features) | corpus | crashes |
|---|---|---|---|---|---|---|
| `service_messages` | 15 min + 3 min (after F-01) | 8 820 394 + 1 689 718 | ~9 800 | 15 145 / 32 171 | 5 989 | 0 |
| `builtin_types` | 15 min + 3 min (after F-01) | 10 517 028 + 1 670 310 | ~11 700 | 20 177 / 38 899 | 6 440 | 0 |
| `transport` | 6 min | 1 402 908 | 3 886 | 572 / 3 126 | 387 | 0 |
| `symmetric_open` | 6 min | 4 219 658 | 11 688 | 5 752 / 9 172 | 2 271 | 0 |
| `asymmetric_open` | 6 min | 3 844 801 | 10 650 | 6 113 / 10 629 | 1 463 | 0 |
| `text_parsing` | 6 min | 1 348 849 | 3 736 | 937 / 3 432 | 807 | 0 |
| `nodeset_xml` | 6 min | 112 041 | 310 | 3 675 / 10 264 | 805 | 0 |
| `server_requests` | 6 min | 1 634 915 | 4 528 | 14 977 / 26 566 | 3 209 | 0 |

No crash, timeout or out-of-memory was found. The decoder targets ran before the F-01 fix;
the 16 KiB `max_len` is too small for an amplification payload to exceed 2 GiB, which is why
F-01 was found by review, not by the fuzzer. CI runs every target for 60 s each week
(`.github/workflows/fuzz.yml`).

Session work of 0.2 (short runs, development VPS shared with other builds):

| target | time | execs | exec/s | coverage (edges / features) | corpus | crashes |
|---|---|---|---|---|---|---|
| `additional_header` | 2 min | 1128006 | 9322 | 5380 / 8851 | 1270 | 0 |
| `server_requests` | 2 min | 269317 | 2225 | 16997 / 27489 | 1642 | 0 |

These runs of `server_requests` used the default configuration; see "0.2 audit: server" for the
optional features.

## Remaining risks and recommendations

1. **Resource budgets per deployment** (A-01, A-02): the defaults favour compatibility.
   Small devices should lower `max_connections`, `max_request_size` and
   `max_total_request_memory`, and put a per-IP connection limit in front.
2. **`None` endpoints** give no confidentiality or integrity; enable them only for
   discovery or isolated networks, never with clear-text passwords.
3. **`auto_accept_unknown` / `trust_server_certificate_on_first_use`** are development
   options: they turn the first peer into a trust anchor.
4. **Longer fuzzing** (hours per decoder target, larger `max_len`), and a fuzz target for
   the client response path (subscriptions, publish engine) against a scripted server.
5. **External review** of the secure channel and PKI before a 1.0, and interoperability
   tests with negative cases against other stacks (UA-.NETStandard).
6. Keep `cargo deny` in CI; review `deny.toml` when a dependency adds a licence.
