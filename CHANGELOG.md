# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/) (0.x: minor versions may break the API).

## [0.2.0] — 2026-12-24

First published release. It covers most of node-opcua: see the feature matrix of the
[README](README.md#feature-matrix).

### Added

- **Events, conditions and alarms**: `raise_event`, event types and notifiers, EventFilter with where
  clauses, limit / deviation / rate-of-change / off-normal / discrete alarms, dialogs, acknowledge, confirm,
  shelve, ConditionRefresh; opt-in audit events (`audit_events`); `EventFilterBuilder`,
  `Subscription::monitor_events` and condition helpers in the client.
- **Information model**: instantiation of object and variable types, modelling rules, node management, roles and
  permissions, dynamic structures; new crate `opcua-rs-nodesets` with 37 companion specifications; Rust types
  generated from any nodeset (`opcua-rs-codegen nodeset`).
- **Files and certificates** ([docs/API-files.md](docs/API-files.md)): FileType objects
  (`opcua_rs_server::files`) and `ClientFile`; push certificate management
  (`push_certificate_management`, off by default) and `PushCertificateManagement` in the client;
  `CertificateManager` trust list replacement and signing requests.
- **Discovery** ([docs/API-discovery.md](docs/API-discovery.md)): new crate `opcua-rs-discovery` and program
  `opcua-rs-lds`, `ServerBuilder::register_with`, `find_servers_on_network`, `connect_with_discovery`, mDNS
  behind the feature `mdns`.
- **Client tools**: crawler, object proxies, `PseudoSession` (client session or local address space), alias names
  (Part 17), AggregateFilter on monitored items; new crate `opcua-rs-cli`, command `opcua-rs`
  ([docs/CLI.md](docs/CLI.md)), including a packet decoder.
- **JSON encoding** (`opcua_rs_types::json`): compact, verbose, reversible and non-reversible, for every type.
- **Elliptic-curve policies** in `opcua-rs-crypto` and `opcua-rs-secure-channel`; idle channel timeouts;
  `MemoryBudget` shared by all the decoders of a server; limit on the depth of encoded values.
- In-memory event history (`HistoryManager::install_events`, `Session::history_read_events`).
- **Historical access** ([docs/API-history.md](docs/API-history.md)): new crate
  `opcua-rs-history` (storage trait, bounded memory back end, SQLite back end behind the
  feature `sqlite`, the 37 aggregates of OPC 10000-13); HistoryRead (raw, modified, at time,
  processed, annotations; events through a `HistoryEventSource`) and HistoryUpdate in the server
  (`Server::history()`, feature `history-sqlite`); client helpers (`Session::history_*`).
- Address space: `set_value_observer`, `set_historizing`, `set_access_levels`,
  `check_history_access`.
- **ECC sessions** (ECC_nistP256, ECC_nistP384) in the server and the client: one own certificate per
  key type, `ECDHPolicyUri` / `ECDHKey` additional headers, `EccEncryptedSecret` passwords.
- **Server**: roles (`role_mapping`, `Authenticator::roles`, `UserStore::set_user_roles`, opt-in RoleSet
  methods), AccessRestrictions, opt-in NodeManagement services and `ServerHandle::model_changes`,
  session / security / subscription diagnostics with `EnabledFlag`, opt-in object per session
  (`session_diagnostics_objects`), `channel_timeouts`,
  `ServerLimits::max_total_request_memory`.
- **Client**: node management, `find_servers`, `register_nodes`, `Subscription::{modify,
  set_publishing_mode, modify_items, set_monitoring_mode}`, custom structures (`type_dictionary`,
  `read_dynamic_value`, `write_structure`).

### Changed

- Server: channels without an activated session are closed after 30 s; an anonymous subscription is
  transferred to the same client application only; values queued for the previous user of a session
  are dropped when the user changes.
- Session and subscription diagnostics are readable by administrators only by default.
- Read and session creation cost 5 to 11 % more than in 0.1 (permission checks, memory accounting,
  counters): see [BENCHMARKS.md](BENCHMARKS.md).
- Breaking for struct literals and patterns without `..`: `AccessContext`, `MethodContext`,
  `RoleClaims`, `IncomingRequest`, `identity::TokenContext`, `ServerLimits`, `ServerConfig`.
  `Subscription::options()` returns a value instead of a reference.
- `HistoryRead`, `HistoryUpdate` and event monitored items are implemented: they no longer answer
  `BadServiceUnsupported` / `BadMonitoredItemFilterUnsupported`.
- Also breaking for struct literals without `..`: `DecodingOptions`, `ServerChannelConfig`,
  `MonitoredItemRequest`, `MonitoredItem`, `SubscriptionStats`; `SecurityPolicy` has new variants.
- Minimum supported Rust version: 1.88.

### Security

An independent audit of the whole 0.2 code found and fixed, before this release
([docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md)):

- Client: an attacker on the network could make `security_auto()` choose an endpoint without security, or
  receive the password of a session that reconnects. With a client certificate, `security_auto()` now
  fails on a server that only offers `None`; a session reconnects to the same application only, with at least
  the same protection, and "trust on first use" applies to the first connection only.
- PKI: a trusted application certificate can no longer sign other certificates; `pathLenConstraint` is checked.
- Client, JSON and packet decoder: sizes chosen by a hostile peer are bounded.
- Server: one client could exhaust the memory with large responses or monitored item queues, use up the global
  limits, or freeze the expiry of sessions and the shutdown by not reading its socket. New limits
  `ServerLimits::max_response_size` (64 MiB) and `max_session_memory` (256 MiB); responses above 64 KiB count in
  `max_total_request_memory`. These four problems also exist in the code before 0.2.0: upgrade.
- Server: permissions of type methods and alarms, node management rights, audit events and history of a node id used
  again; event filters and path translations no longer hold a thread or the address space lock for long.

### Known limitations

- No condition branches: only the latest state of an alarm can be acknowledged.
- No CPU quota per client: a hostile client can slow the server down (S-15 of the security review). Do not expose a
  server that accepts anonymous sessions to an untrusted network.
- Alarm methods are open to every session unless RolePermissions are set (S-17).
- `ServerHandle::certificate()` returns the certificate of the start, `current_certificate()` the one in use.

## 0.1.0 — not published

First release: an OPC UA server and client in safe, async Rust, ported from node-opcua.

### Added

- **`opcua-rs`** facade: modules `types`, `crypto`, `transport`, `secure_channel`,
  `address_space`, `server`, `client`; `prelude`; features `server` and `client` (default).
- **`opcua-rs-types`**: built-in types (`NodeId`, `Variant`, `DataValue`, `StatusCode`, ...),
  the structures, enumerations and node ids generated from the OPC UA schemas
  (`opcua-rs-codegen`), bounded binary codec (`DecodingOptions`), extension objects.
- **`opcua-rs-crypto`**: security policies None, Basic256Sha256, Aes128_Sha256_RsaOaep and
  Aes256_Sha256_RsaPss on aws-lc-rs; X.509 certificates, self-signed certificate creation,
  PKI (`CertificateManager`: trusted / rejected / issuers, CA chains, CRLs), user token
  encryption, Argon2id password hashing.
- **`opcua-rs-transport`**: OPC UA TCP framing (Hello / Acknowledge / Error), limits
  negotiation, chunk assembler.
- **`opcua-rs-secure-channel`**: client and server secure channels (OpenSecureChannel, token
  renewal, sign / encrypt, sequence numbers).
- **`opcua-rs-address-space`**: address space with namespace 0, namespace builders
  (objects, variables, methods), bound values, index ranges, NodeSet2 XML loader.
- **`opcua-rs-server`**: endpoints and discovery (GetEndpoints, FindServers), sessions
  (anonymous, user name, X.509), Read, Write, Browse, BrowseNext,
  TranslateBrowsePathsToNodeIds, RegisterNodes, Call, subscriptions and monitored items
  (filters, deadbands, triggering, Republish, TransferSubscriptions), limits, metrics,
  secure defaults.
- **`opcua-rs-client`**: endpoint selection, server certificate verification, sessions,
  services, subscriptions with bounded data-change streams, publish engine adapting to
  server limits, automatic reconnection (session reactivation, recreation, subscription
  transfer).
- Interoperability suite `tests/interop` against node-opcua 2.197.1, both directions, run
  in CI; rustdoc job with `-D warnings`.

[0.2.0]: https://github.com/Arnooo/opcua-rs/releases/tag/v0.2.0
