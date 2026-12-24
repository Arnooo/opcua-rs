# opcua-rs fuzz targets

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) / libFuzzer targets for everything that
parses untrusted input. The crate has its own workspace (it needs nightly and is not part of
the main build); `fuzz/target`, `fuzz/corpus` and `fuzz/artifacts` are git-ignored.

| target | what it exercises | oracle besides "no panic / OOM / timeout" |
|---|---|---|
| `service_messages` | `ServiceRequest` / `ServiceResponse::decode_with_type_id`, default `DecodingOptions` | round trip: `byte_len` = encoded size, re-decode, stable re-encode |
| `builtin_types` | `Variant`, `DataValue`, `ExtensionObject`, `DiagnosticInfo`, `NodeId`, `ExpandedNodeId`, `LocalizedText`, `QualifiedName`, Variant arrays; default and tiny limits (first byte) | round trip |
| `transport` | `TcpCodec` framing (split reads), Hello / Acknowledge / Error parsing, limit negotiation, `ChunkAssembler` operation sequences | chunk size ≤ limit, assembler buffered bytes / partial messages ≤ limits |
| `symmetric_open` | `chunk::open_symmetric` (MSG / CLO) for every policy and mode with fixed keys: decryption, HMAC, padding; then request decoding | body inside the chunk |
| `asymmetric_open` | OPN: `AsymmetricSecurityHeader`, sender certificate chain parsing, `open_asymmetric` with the fixed 2048-bit server key (RSA-OAEP, signature, padding) | |
| `json_decode` | OPC UA JSON (Part 6 §5.4): bounded JSON reader, `Variant` / `DataValue` / `ExtensionObject` / `ReadRequest` decoders; default and tiny limits (first byte) | our Compact / Verbose / Reversible output decodes, and one JSON cycle is a fixed point |
| `ecc_open` | ECC OPN (ECC_nistP256 / P384): header, EC sender certificate, ECDSA verification of the signed-only chunk (`open_asymmetric_zeroizing`), then the request body and the ECDH of its client nonce with a fixed server ephemeral key + HKDF keys | body inside the chunk; a valid shared secret always derives keys of the policy lengths |
| `ecc_secret` | `decrypt_ecc_user_secret` (EccEncryptedSecret) with a fixed receiver ephemeral key and the fixed P-256 sender certificate | secret shorter than the input |
| `additional_header` | `ECDHPolicyUri` / `ECDHKey` additional headers of CreateSession / ActivateSession (request and response sides), then the signature check of the ephemeral key with the fixed P-256 certificate; default and tiny limits (first byte) | what is read back from a header rebuilt with the parsed value is the same value |
| `trust_list` | the `TrustListDataType` uploaded by push certificate management: decoding with the limits of the server, certificates, CRLs, chain checks of the resulting trust list, removal of each certificate | the accepted trust list fits in the maximum size |
| `text_parsing` | `NodeId` / `ExpandedNodeId` / `QualifiedName` / `Guid` `FromStr`, `NodeId::resolve`, `parse_relative_path` | `Display` output parses back to the same value |
| `nodeset_xml` | `load_nodeset_xml_with_options` (bounded options) into the standard address space | |
| `event_filter` | `EventFilter`: decoding, `CompiledEventFilter::compile` against the standard event types, evaluation of the where and select clauses on three events; default and tiny limits (first byte) | one status per clause / element, refused exactly when something is invalid, deterministic |
| `mdns_packets` | mDNS packets of the local network (`opcua-rs-discovery`, feature `mdns`): announcements, queries, goodbyes, name conflicts | bounded cache, answers well formed |
| `history_read` | HistoryRead / HistoryUpdate requests decoded and executed by `HistoryManager` against the in-memory back end (first byte: pages read through the continuation points) | one result per node, bounded continuation points and values |
| `decode` | the packet analyser of `opcua-rs decode`: raw, hexadecimal and automatic input formats, every message type, chunk reassembly, services (first byte: format, signature size) | the packets cover the input without overlap, bounded text, no control character printed |
| `server_requests` | a real `opcua-rs-server` on loopback (security None, anonymous session with ConfigureAdmin) with the optional features enabled: node management, events, alarms, audit, histories, a file, aliases; up to 8 decoded requests per input are sent through a real secure channel and dispatched | server-side panics abort the process (libFuzzer panic hook); memory of the sessions within its limit |

## Running

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz
cargo run --manifest-path fuzz/Cargo.toml --bin gen_seeds   # seed corpora
cargo +nightly fuzz run service_messages -- -max_total_time=300 -rss_limit_mb=2048 -timeout=10
```

`gen_seeds` writes `fuzz/corpus/<target>/` from the node-opcua recorded packets of the
integration tests, every service message of the standard dictionary, sample values,
chunks sealed with the fixed keys of the channel targets (ECC policies included), OPN requests
sealed for the fixed server certificate (node-opcua test fixture), ECC OPN requests signed with
the fixed P-256 identity (`crates/opcua-rs-crypto/tests/fixtures/ecc`) and a generated P-384 one,
EccEncryptedSecrets for the fixed receiver key, and the NodeSet2 test fixture.

A crash is written to `fuzz/artifacts/<target>/`; reproduce it with
`cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<file>`, then add a regression test
in the crate concerned before fixing it.

CI (`.github/workflows/fuzz.yml`) builds all targets on nightly and runs each for 60 s every
week and on manual dispatch.
