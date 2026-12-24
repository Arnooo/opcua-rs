# opcua-rs

**OPC UA server and client in safe, async Rust — a port of [node-opcua](https://github.com/node-opcua/node-opcua).**

[![CI](https://github.com/Arnooo/opcua-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/Arnooo/opcua-rs/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

opcua-rs brings the architecture and concepts of node-opcua to Rust, aiming at:

- **Scale** — async I/O on tokio, no garbage collector: many sessions and monitored items per
  server with a small, predictable memory footprint.
- **Security** — no `unsafe` code, bounded decoders that reject hostile messages before
  allocating, constant-time cryptography (aws-lc-rs), audited dependencies, secure defaults.
  See [SECURITY.md](SECURITY.md).
- **Familiarity** — the same building blocks as node-opcua (address space, namespaces,
  sessions, subscriptions), with idiomatic Rust APIs.

## Status

> **0.2.0.** Server and client cover most of node-opcua and interoperate with it in both
> directions (see [Interoperability](#interoperability)). The project is young: APIs may still
> change before 1.0, it has no known production deployment yet, and it is not certified by the
> OPC Foundation.

Main features: secure channels with RSA and elliptic-curve policies; anonymous, user name and X.509
identities; roles and permissions; subscriptions, events and alarms; historical access; companion
specifications; file transfer and remote certificate management; discovery; a client with automatic
reconnection; a command line tool. See [CHANGELOG.md](CHANGELOG.md).

## Feature matrix

✔ supported · *planned* not yet available · — not supported

| Feature | node-opcua | opcua-rs server | opcua-rs client |
|---|---|---|---|
| OPC UA binary encoding, OPC UA TCP (`opc.tcp://`) | ✔ | ✔ | ✔ |
| Security policy None | ✔ | ✔ (explicit opt-in) | ✔ |
| Basic256Sha256, Aes128_Sha256_RsaOaep, Aes256_Sha256_RsaPss (Sign, SignAndEncrypt) | ✔ | ✔ | ✔ |
| Basic128Rsa15, Basic256 (deprecated by the OPC Foundation) | ✔ | — | — |
| ECC_nistP256 / ECC_nistP384 (Sign, SignAndEncrypt, encrypted passwords) | nistP256 (experimental) | ✔ | ✔ |
| PKI: trust list, rejected folder, CA chains, CRLs, self-signed own certificate | ✔ | ✔ | ✔ |
| Identities: anonymous, user name / password (encrypted), X.509 | ✔ | ✔ | ✔ |
| GetEndpoints, FindServers | ✔ | ✔ | ✔ |
| Read, Write (index ranges, timestamps) | ✔ | ✔ | ✔ |
| Browse, BrowseNext, TranslateBrowsePathsToNodeIds | ✔ | ✔ | ✔ (relative path parser) |
| Call (methods with argument validation) | ✔ | ✔ | ✔ |
| RegisterNodes / UnregisterNodes | ✔ | ✔ | ✔ |
| Subscriptions, data-change monitored items, deadbands, keep-alive, Republish | ✔ | ✔ | ✔ |
| TransferSubscriptions | ✔ | ✔ | ✔ (automatic after session loss) |
| Automatic reconnection (session reactivation / recreation) | ✔ | n/a | ✔ |
| Standard nodeset (namespace 0), NodeSet2 XML loader | ✔ | ✔ | n/a |
| Events, event filters, alarms & conditions (acknowledge, confirm, shelve, refresh) | ✔ | ✔ (no condition branches) | ✔ |
| Historical access: raw, modified, at time, 37 aggregates, updates (memory, SQLite) | ✔ (9 aggregates, no update) | ✔ | ✔ |
| Event history | — | ✔ (in memory) | ✔ |
| AggregateFilter on monitored items | — (ignored in 2.197.1) | ✔ | ✔ |
| Node management services (AddNodes, ...) | — (`BadServiceUnsupported` in 2.197.1) | ✔ (opt-in) | ✔ |
| Roles, RolePermissions, AccessRestrictions | ✔ | ✔ | n/a |
| Session, subscription and security diagnostics | ✔ | ✔ (administrators only by default) | n/a |
| Object type instantiation, companion specifications (37 nodesets: DI, Machinery, Robotics, ...) | ✔ | ✔ | n/a |
| Custom structures decoded from the server's type information | ✔ | n/a | ✔ |
| JSON encoding (compact, verbose, reversible, non-reversible) | ✔ | ✔ | ✔ |
| File transfer (FileType) | ✔ | ✔ (no FileDirectoryType) | ✔ |
| Push certificate management (trust list, signing requests, certificate update) | ✔ | ✔ (opt-in, application group) | ✔ |
| Local discovery server, RegisterServer(2), FindServersOnNetwork, mDNS | ✔ | ✔ (mDNS opt-in) | ✔ |
| Alias names (Part 17) | ✔ | ✔ (FindAlias) | ✔ |
| Crawler, object proxies, pseudo session | ✔ | ✔ (local view) | ✔ |
| Command line client, packet decoder | separate packages | n/a | ✔ [`opcua-rs`](docs/CLI.md) |
| Reverse connect | ✔ | *planned* | *planned* |
| PubSub, session-less service calls | separate / partial | — | — |

The node-opcua → opcua-rs equivalences are in [docs/API-server.md](docs/API-server.md) and
[docs/API-client.md](docs/API-client.md).

## Quick start

```toml
[dependencies]
# not on crates.io yet
opcua-rs = { git = "https://github.com/Arnooo/opcua-rs", tag = "v0.2.0" }   # features "server" and "client" (default)
tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal"] }
```

### Server

```rust,no_run
use opcua_rs::prelude::*;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server = Server::builder()
        .application_name("MyServer")
        .application_uri("urn:localhost:MyServer")
        .endpoint_url("opc.tcp://0.0.0.0:4840/UA/MyServer")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .security(SecurityPolicy::Basic256Sha256, MessageSecurityMode::SignAndEncrypt)
        .pki_dir("./pki")
        .users(UserStore::from_hashes([("user1", hash_password("password1")?)]))
        .build()?;

    let temperature = {
        let mut space = server.address_space().write();
        let ns = space.register_namespace("urn:my-server");
        let mut n = space.namespace(ns);
        let device = n.add_object(ObjectOptions {
            browse_name: "MyDevice".into(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            ..Default::default()
        })?;
        n.add_variable(VariableOptions {
            browse_name: "Temperature".into(),
            component_of: Some(device),
            data_type: DataTypeId::Double.into(),
            access_level: AccessLevelType::CURRENT_READ,
            value: VariableValue::Static(DataValue::new_now(21.5)),
            ..Default::default()
        })?
    };

    let handle = server.start().await?;
    println!("listening on {}", handle.endpoint_url());

    // update the value: subscribed clients are notified
    handle
        .address_space()
        .write()
        .set_value(&temperature, DataValue::new_now(22.0));

    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
```

### Client

```rust,no_run
use std::time::Duration;
use opcua_rs::prelude::*;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::builder()
        .application_name("MyClient")
        .application_uri("urn:localhost:MyClient")
        .pki_dir("./pki-client")
        .security(SecurityPolicy::Basic256Sha256, MessageSecurityMode::SignAndEncrypt)
        .identity(IdentityToken::user_name("user1", "password1"))
        .build()?;
    let session = client.connect("opc.tcp://localhost:4840/UA/MyServer").await?;

    // read
    let status = session.server_status().await?;
    println!("server state {:?}", status.state);
    let ns = session
        .read_namespace_array()
        .await?
        .iter()
        .position(|uri| uri == "urn:my-server")
        .ok_or("namespace not found")?;
    let temperature = session
        .translate_browse_path(&format!("/Objects/{ns}:MyDevice.{ns}:Temperature"))
        .await?;
    println!("temperature = {:?}", session.read_value(&temperature).await?.value);

    // subscribe
    let sub = session
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(100),
            ..Default::default()
        })
        .await?;
    let mut items = sub
        .monitor(vec![MonitoredItemRequest::value(temperature.clone())])
        .await?;
    if let Some(change) = items.recv().await {
        println!("changed: {:?}", change.value.value);
    }
    sub.delete().await?;
    session.close().await?;
    Ok(())
}
```

Both snippets are the compiled doctests of the [`opcua-rs`](crates/opcua-rs/src/lib.rs)
facade. Runnable versions:

```sh
cargo run -p opcua-rs --example server -- --accept-any   # demo: trusts any client certificate
cargo run -p opcua-rs --example client
```

Fuller examples (flags documented at the top of each file):
[simple_server.rs](crates/opcua-rs-server/examples/simple_server.rs)
(`cargo run -p opcua-rs-server --example simple_server -- --anonymous --accept-any`) and
[simple_client.rs](crates/opcua-rs-client/examples/simple_client.rs).

> `MessageSecurityMode` in the prelude is the **configuration** enum
> (`opcua_rs::crypto::MessageSecurityMode`); `opcua_rs::types::MessageSecurityMode` is the
> generated wire enumeration found in `EndpointDescription` (convert with
> `opcua_rs::secure_channel::security_mode_from_wire` / `security_mode_to_wire`).

## Security defaults

- **Nothing is open by default**: every endpoint is declared explicitly; security policy
  `None` and anonymous sessions must be enabled explicitly (`.security(None, None)`,
  `.allow_anonymous(true)`).
- **Certificates are verified**: unknown client / server certificates are rejected
  (`BadCertificateUntrusted`) and copied to `<pki>/rejected` until an administrator moves them
  to `<pki>/trusted/certs`. Auto-accept and trust-on-first-use exist for development only and
  are off by default. The client verifies the server host name and application URI.
- **Passwords never travel in clear**: on a `None` endpoint the user name token is encrypted
  with the server certificate; clear-text passwords are refused on both sides unless
  explicitly allowed. Stored passwords are Argon2id hashes; failed logins are delayed per IP;
  secrets are zeroized and never logged.
- **Bounded resources**: decoders check every length before allocating; message, chunk,
  session, subscription, monitored item and browse limits are configurable (`ServerLimits`).
- **No `unsafe`**, aws-lc-rs cryptography, `cargo deny` in CI.

Details: [docs/API-server.md](docs/API-server.md#configuration-and-security-defaults),
[docs/API-client.md](docs/API-client.md#connection-and-security),
[docs/API-crypto.md](docs/API-crypto.md), [SECURITY.md](SECURITY.md).

## Command line

```sh
cargo install --git https://github.com/Arnooo/opcua-rs --tag v0.2.0 opcua-rs-cli
opcua-rs browse opc.tcp://localhost:4840 /Objects
opcua-rs subscribe opc.tcp://localhost:4840 "ns=2;s=Level" -n 10
```

Discovery, browsing, reading, writing, methods, events, history, certificates and a packet decoder:
[docs/CLI.md](docs/CLI.md). `opcua-rs-lds` is a local discovery server: [docs/API-discovery.md](docs/API-discovery.md).

## Interoperability

Tested in CI (job `interop`) against **node-opcua 2.197.1** (pinned in
[tests/interop/package-lock.json](tests/interop/package-lock.json)) on Node.js 22, in both
directions:

| Direction | Coverage |
|---|---|
| node-opcua `OPCUAClient` → opcua-rs `simple_server` | GetEndpoints; None and Basic256Sha256 / SignAndEncrypt × anonymous, `user1`; browse, read, write (incl. type mismatch / read-only), Call (incl. argument errors), ServerStatus, TranslateBrowsePath, subscriptions (changes, writes, sampled getters), keep-alives, wrong password, anonymous refused, recursive crawl of the whole address space |
| opcua-rs client → node-opcua sample server | None, Basic256Sha256 and Aes256_Sha256_RsaPss / SignAndEncrypt × anonymous, user name, X.509; all services above, browse continuation points, publish request limit, untrusted certificate workflow, reconnection after a network cut, after session expiry (TransferSubscriptions) and after a server restart |

Further scenarios ([tests/interop/scenarios](tests/interop/scenarios)), run in CI as well: elliptic-curve
sessions, roles and node management; events and alarms; history and aggregates; discovery; client tools and
command line; files and push certificate management. Where node-opcua does not implement a feature or
deviates from the specification, the scenario says so.

## Running the tests

```sh
cargo test --workspace                                   # unit + integration tests
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

Interoperability suite (needs Node.js ≥ 18; builds nothing itself):

```sh
cargo build --release -p opcua-rs-server --example simple_server
cargo test -p opcua-rs-client --test interop_node --no-run
cd tests/interop
npm ci
npm test                    # both directions; or: npm run test:server / npm run test:client
npm run test:scenarios      # needs the examples: see the build steps of .github/workflows/ci.yml
```

`npm test` starts the servers on free ports with temporary PKIs, prints a summary table and
fails on any error (see [tests/interop/run.mjs](tests/interop/run.mjs)).

Benchmarks:

```sh
cargo bench -p opcua-rs-secure-channel                                   # chunk crypto
cargo test --release -p opcua-rs-server --test throughput -- --ignored --nocapture
```

## Performance

Same machine, same opcua-rs load client against both servers, server pinned to one CPU
(medians of 3 runs — methodology, caveats and how to reproduce in [BENCHMARKS.md](BENCHMARKS.md)):

| Scenario | opcua-rs | node-opcua 2.197.1 |
|---|---|---|
| Read, 1 node per request | 54.2k req/s | 25.0k req/s |
| Read, 100 nodes per request | 1.55M values/s | 0.46M values/s |
| 10 × 1000 monitored items, 100k changes/s | 98.3k notif/s at 25 % CPU, p99 119 ms | 90.3k notif/s at 86 % CPU, p99 279 ms |
| New sessions per second (None / Basic256Sha256 SignAndEncrypt) | 1472 / 225 | 37 / 28 |
| Memory per open session | 39 KiB | 377 KiB |
| Start-up to ready | 26 ms, 17 MiB | 3.4 s, 192 MiB |

Single shared VPS, client and server on the same host: treat the figures as orders of
magnitude (±10 % run to run).

## Crates

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the mapping to node-opcua packages.

| Crate | Role | API notes |
|---|---|---|
| [`opcua-rs`](crates/opcua-rs) | Facade: modules + `prelude`, features `server` / `client` | — |
| [`opcua-rs-types`](crates/opcua-rs-types) | Data types and binary codec (generated from the OPC UA schemas) | [API-types](docs/API-types.md) |
| [`opcua-rs-codegen`](crates/opcua-rs-codegen) | Code generator for `opcua-rs-types` and for the types of any nodeset | [API-nodesets](docs/API-nodesets.md) |
| [`opcua-rs-crypto`](crates/opcua-rs-crypto) | Security policies, certificates, PKI | [API-crypto](docs/API-crypto.md) |
| [`opcua-rs-transport`](crates/opcua-rs-transport) | OPC UA TCP transport | — |
| [`opcua-rs-secure-channel`](crates/opcua-rs-secure-channel) | Secure channel | [API-secure-channel](docs/API-secure-channel.md) |
| [`opcua-rs-address-space`](crates/opcua-rs-address-space) | Address space and standard nodeset | [API-address-space](docs/API-address-space.md) |
| [`opcua-rs-nodesets`](crates/opcua-rs-nodesets) | Companion specifications, one feature each | [API-nodesets](docs/API-nodesets.md) |
| [`opcua-rs-history`](crates/opcua-rs-history) | Historical access: storages, aggregates | [API-history](docs/API-history.md) |
| [`opcua-rs-server`](crates/opcua-rs-server) | Server | [API-server](docs/API-server.md) |
| [`opcua-rs-client`](crates/opcua-rs-client) | Client | [API-client](docs/API-client.md), [API-files](docs/API-files.md) |
| [`opcua-rs-discovery`](crates/opcua-rs-discovery) | Local discovery server (`opcua-rs-lds`), mDNS | [API-discovery](docs/API-discovery.md) |
| [`opcua-rs-cli`](crates/opcua-rs-cli) | Command line client (`opcua-rs`) | [CLI](docs/CLI.md) |

Minimum supported Rust version: 1.88 (1.89 for the optional SQLite history).

## Roadmap

- **Next** — reverse connect, condition branches and the remaining alarm options (delays, latching,
  suppression groups), FileDirectoryType, persistent event history, publication on crates.io.
- **Not planned** — PubSub, Brainpool and Curve25519 policies.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence and credits

MIT — see [LICENSE](LICENSE). opcua-rs is an independent Rust re-implementation inspired by
node-opcua (© Etienne Rossignon, Sterfive SAS), whose architecture it follows. The OPC UA
schemas in `schemas/` are © OPC Foundation, MIT licence.

opcua-rs is not affiliated with or endorsed by the OPC Foundation and is not certified.
"OPC UA" is a trademark of the OPC Foundation.
