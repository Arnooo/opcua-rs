# Discovery

* `opcua-rs-discovery`: a Local Discovery Server, as a library and as the program
  `opcua-rs-lds`. Port of node-opcua-local-discovery-server, -server-discovery and
  -service-discovery.
* `opcua-rs-server`: automatic registration of a server with a discovery server.
* `opcua-rs-client`: FindServers, FindServersOnNetwork, connection through a discovery URL.

Specifications: OPC 10000-4 §5.5, OPC 10000-12 §4, RFC 6762 and 6763 (mDNS, DNS-SD).

## Running a discovery server

```sh
cargo run -p opcua-rs-discovery -- --url opc.tcp://0.0.0.0:4840/UADiscovery --host myhost --pki ./pki-lds
```

`--help` lists the options. By default it listens on `localhost` only. A server that registers
for the first time is refused; its certificate appears in `pki-lds/rejected`. Move it to
`pki-lds/trusted/certs`: the change is noticed within 5 seconds, and the server registers at its
next attempt. `--accept-any` trusts everybody (development only).

```rust
let lds = DiscoveryServer::builder()
    .application_uri("urn:myhost:lds")
    .endpoint_url("opc.tcp://0.0.0.0:4840/UADiscovery")
    .advertised_host("myhost")
    .pki_dir("./pki-lds")
    .registration_lifetime(Duration::from_secs(600))      // default
    .semaphore_dir("/run/opcua")                          // default: none
    .configure_server(|s| s.build_info(info))             // any option of ServerBuilder
    .build()?
    .start()
    .await?;
lds.registered_servers();                                 // Vec<RegisteredServer>
lds.server();                                             // the underlying ServerHandle
lds.shutdown().await;
```

### Services

| Service | Behaviour |
|---|---|
| GetEndpoints | the endpoints of the discovery server (None, Basic256Sha256 Sign and SignAndEncrypt, Aes128_Sha256_RsaOaep, Aes256_Sha256_RsaPss; `security()` replaces them) |
| FindServers | the discovery server, then the registered servers. `ServerUris` filters; `LocaleIds` choose among the ServerNames (same locale, then same language, else the first name) |
| RegisterServer, RegisterServer2 | see below |
| FindServersOnNetwork | one record per DiscoveryUrl and mDNS configuration of the registered servers, plus the servers found with mDNS. RecordIds increase at each creation or change and are kept by a renewal. `ServerCapabilityFilter`: all of them, ignoring the case. At most 1000 records per answer |
| CreateSession and the others | `BadServiceUnsupported` / no session |

A registration is accepted when all of this holds:

| Condition | Otherwise |
|---|---|
| secure channel (Sign or SignAndEncrypt) | `BadSecurityModeInsufficient` |
| certificate in the trust list | the channel is refused (`BadCertificateUntrusted`) |
| `ServerUri` = application URI of this certificate (offline registrations too) | `BadServerUriInvalid` |
| a ServerName, a DiscoveryUrl | `BadServerNameMissing`, `BadDiscoveryUrlMissing` |
| not a client; at most 10 names and 10 URLs, valid `opc.tcp`, `opc.https`, `https`, `opc.wss` or `wss` URLs, no control character, at most 4 KiB of texts | `BadInvalidArgument` |
| fewer than 1000 servers, or already registered | `BadResourceUnavailable` |
| semaphore file below an accepted folder, when folders are configured | `BadSemaphoreFileMissing` |
| rate: 100 registrations at once then 5/s per address | `BadServerTooBusy` |

`IsOnline = false` removes the server; for an unknown server it is accepted and does nothing.
RegisterServer2 answers one status per configuration: `BadNotSupported` when it is not an
`MdnsDiscoveryConfiguration`, `BadInvalidArgument` for a name over 63 bytes or a malformed
capability. The registration itself is kept. Servers without configuration get the
capability `NA`.

Registrations are forgotten 10 minutes after the last renewal, unless they name an existing
semaphore file: they then last as long as the file. Without `semaphore_dir`, the
SemaphoreFilePath is ignored and the registration expires like the others.

FindServers and FindServersOnNetwork are limited to 200 requests at once then 20/s per
address. Bounds: `registry_limits`, `rate_limits`. The registrations are in memory: after a
restart, the servers come back at their next renewal.

## Registering a server

```rust
let server = Server::builder()
    // ... secure endpoint, pki_dir
    .register_with(Registration::new("opc.tcp://localhost:4840").capabilities(["DA", "HD"]))
    .build()?;
let handle = server.start().await?;
handle.registration();         // Some(Pending | Registered(n) | Failed { status, attempts } | Unregistered)
handle.watch_registration();   // tokio::sync::watch::Receiver
```

In the background: at start, every 8 minutes (`interval`, at most 10), and once more with
`IsOnline = false` at shutdown (at most 3 seconds). After a failure it tries again after 1 s,
then twice as long each time up to `interval`, ± 20 %. The server starts and works whatever
the discovery server does. Each registration opens a channel: GetEndpoints, choice of the
strongest secure endpoint usable with a certificate of the server, verification of the certificate of
the discovery server, RegisterServer2, then RegisterServer if it is not supported.

The discovery server must be trusted in the PKI of the server, like any peer. Its certificate must
be for the host of the URL, unless `verify_host_name` is `false` (needed for node-opcua's
discovery server reached as `localhost`: its certificate only has the machine name).

A server without `register_with` can be announced on the network by `mdns::Mdns` alone.

### Writing another discovery server

`opcua_rs_server::DiscoveryService` is the hook used by `opcua-rs-discovery`:
`ServerBuilder::discovery_service(Arc<dyn DiscoveryService>)` hands FindServers,
FindServersOnNetwork, RegisterServer and RegisterServer2 over to it. Without it, the last three
answer `BadServiceUnsupported`.

## Client

```rust
let servers = client.find_servers("opc.tcp://localhost:4840", &[]).await?;
let found = client.find_servers_on_network("opc.tcp://localhost:4840", 0, &["HD"], 100).await?;
let session = client.connect_with_discovery("opc.tcp://localhost:4840", "urn:myhost:MyServer").await?;
```

`connect_with_discovery` tries the `opc.tcp` DiscoveryUrls of the server one after the other
(10 at most). What a discovery server answers is not authenticated: the session, and its automatic
reconnections, only accept endpoints and a certificate of the wanted application URI
(`BadServerUriInvalid`).

## Multicast discovery (feature `mdns`)

Off by default twice: Cargo feature `mdns`, then `--mdns <address>` or
`DiscoveryServerBuilder::mdns(MdnsOptions::new(address))`. The address selects **one** network
interface; no other interface sends or receives anything.

* Announces `_opcua-tcp._tcp.local` services (PTR, SRV, TXT `path` and `caps`, A) for the
  discovery server (`LDS`) and for the registered servers. A server whose URL names `localhost` or
  another address than the one of the interface is not announced.
* Searches the services of the other machines (after 1, 2, 4... seconds, then every 60 s) and
  adds them to FindServersOnNetwork.
* A name used by two machines is changed once by one of them (`name (machine-port)`).

mDNS has no authentication: what it finds is a hint. FindServers never contains it.

The DNS messages are parsed by [`simple-dns`](https://crates.io/crates/simple-dns) (MIT, no
`unsafe`); the protocol is a small engine of ours, because `mdns-sd`, the usual crate, keeps an
unbounded cache and opens every interface at start. Limits: IPv4 only, one
interface, no probing before the first announcement, no unicast answer.

## node-opcua → opcua-rs

| node-opcua | opcua-rs |
|---|---|
| `new OPCUADiscoveryServer({ port, ... })` | `DiscoveryServer::builder()` |
| `automaticallyAcceptUnknownCertificate` | `pki_options(PkiOptions { auto_accept_unknown: true, .. })` |
| `allowUnsecuredRegistration` | not available |
| `discoveryServer.registeredServers`, `registeredServerCount` | `registered_servers()`, `registered_server_count()` |
| `registerServerMethod: LDS`, `discoveryServerEndpointUrl`, `capabilitiesForMDNS` | `register_with(Registration::new(url).capabilities(..))` |
| `registerServerMethod: MDNS` | `mdns::Mdns` |
| events `serverRegistered`, `serverRegistrationFailure`... | `watch_registration()` |
| `findServers(url)`, `findServersOnNetwork(url)` | `client.find_servers`, `client.find_servers_on_network` |

Differences seen with node-opcua 2.197.1: its servers report `serverRegistered` even when the
registration was refused, and only try again 8 minutes later; its discovery server never forgets
a server that disappeared, always uses mDNS on every interface, and gives the current
time as LastCounterResetTime.

## Interoperability

`tests/interop/scenarios/discovery/run.mjs`, in a network namespace that only has a loopback
interface (`unshare -rn`), since node-opcua's discovery server always sends multicast:

| Discovery server | Servers registering | Clients | Checked |
|---|---|---|---|
| `opcua-rs-lds` | node-opcua and opcua-rs | node-opcua and opcua-rs | refused until trusted, FindServers, FindServersOnNetwork, connection through it, unregistration |
| node-opcua `OPCUADiscoveryServer` | the same | the same | the same |
| both, `--mdns 127.0.0.1` | — | opcua-rs | each one finds the other, goodbye |

## Limitations

* No persistence of the registrations, no Global Discovery Server, no PullManagement.
* FindServersOnNetwork without mDNS only knows the registered servers.
* Semaphore files and trust lists are checked every 5 seconds, not watched.
