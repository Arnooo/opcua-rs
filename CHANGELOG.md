# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/) (0.x: minor versions may break the API).

## [0.2.0] — unreleased

### Added

- **Historical access** ([docs/API-history.md](docs/API-history.md)): new crate
  `opcua-rs-history` (storage trait, bounded memory back end, SQLite back end behind the
  feature `sqlite`, the 37 aggregates of OPC 10000-13); HistoryRead (raw, modified, at time,
  processed, annotations; events through a `HistoryEventSource`) and HistoryUpdate in the server
  (`Server::history()`, feature `history-sqlite`); client helpers (`Session::history_*`).
- Address space: `set_value_observer`, `set_historizing`, `set_access_levels`,
  `check_history_access`.

## [0.1.0] — unreleased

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

[0.1.0]: https://github.com/Arnooo/opcua-rs/commits/main
