# opcua-rs

**OPC UA server and client in safe, async Rust — a port of [node-opcua](https://github.com/node-opcua/node-opcua).**

[![CI](https://github.com/Arnooo/opcua-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/Arnooo/opcua-rs/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

> ⚠️ **Status: under construction (0.1 in progress).** APIs will change. Not yet suitable for production.

opcua-rs brings the architecture and concepts of node-opcua to Rust, aiming at:

- **Scale** — async I/O on tokio, zero-copy where possible, no garbage collector: many
  sessions and monitored items per server with a small, predictable memory footprint.
- **Security** — no `unsafe` code, bounded decoders that reject hostile messages before
  allocating, constant-time cryptography (aws-lc-rs), fuzzed parsers, audited dependencies.
  See [SECURITY.md](SECURITY.md).
- **Familiarity** — the same building blocks as node-opcua (address space, namespaces,
  sessions, subscriptions), with idiomatic Rust APIs.

## Crates

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the mapping to node-opcua packages.

| Crate | Role |
|---|---|
| `opcua-rs` | Facade re-exporting everything |
| `opcua-rs-types` | Data types and binary codec |
| `opcua-rs-crypto` | Security policies, certificates, PKI |
| `opcua-rs-transport` | OPC UA TCP transport |
| `opcua-rs-secure-channel` | Secure channel |
| `opcua-rs-address-space` | Address space and standard nodeset |
| `opcua-rs-server` | Server |
| `opcua-rs-client` | Client |

## Roadmap

- **0.1** — binary encoding, secure channel (None, Basic256Sha256, Aes128_Sha256_RsaOaep,
  Aes256_Sha256_RsaPss), sessions, Read / Write / Browse / TranslateBrowsePaths / Call /
  Subscriptions, client library, interoperability tests against node-opcua.
- **Later** — alarms & conditions, historical access, discovery server, companion nodesets,
  JSON encoding, PubSub, ECC security policies.

## Licence and credits

MIT — see [LICENSE](LICENSE). opcua-rs is an independent Rust re-implementation inspired by
node-opcua (© Etienne Rossignon, Sterfive SAS), whose architecture it follows. The OPC UA
schemas in `schemas/` are © OPC Foundation, MIT licence.

opcua-rs is not affiliated with or endorsed by the OPC Foundation and is not certified.
"OPC UA" is a trademark of the OPC Foundation.
