# `opcua-rs-transport` and `opcua-rs-secure-channel` API

OPC UA TCP transport (UA Connection Protocol, OPC 10000-6 §7.1) and secure channel
(OPC 10000-6 §6.7, OPC 10000-4 §5.5). Ports of node-opcua-transport, node-opcua-chunkmanager,
node-opcua-packet-assembler, node-opcua-secure-channel and node-opcua-service-secure-channel.
Full rustdoc: `cargo doc -p opcua-rs-secure-channel --open`.

The secure channel carries `ServiceRequest` / `ServiceResponse` messages of `opcua-rs-types`.
Request headers (handles, authentication tokens, timestamps), sessions and the application URI
check of CreateSession are the business of the server and client crates.

> `opcua_rs_types::MessageSecurityMode` (wire enum, with `Invalid`) and
> `opcua_rs_crypto::MessageSecurityMode` (re-exported by this crate) have the same name. The
> channel API uses the crypto one; `security_mode_to_wire` / `security_mode_from_wire` convert
> (for `EndpointDescription`s). With both glob imports, import it explicitly:
> `use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy};`.

## Server

```rust
use std::sync::Arc;
use opcua_rs_secure_channel::*;
use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy};

let config = Arc::new(ServerChannelConfig {
    certificate: Some(cert.clone()),           // Arc<Certificate>
    private_key: Some(key.clone()),            // Arc<PrivateKey>
    certificate_manager: Some(pki.clone()),    // Arc<CertificateManager>: verifies client certificates
    allowed: vec![                             // from the server endpoints
        (SecurityPolicy::None, MessageSecurityMode::None),
        (SecurityPolicy::Basic256Sha256, MessageSecurityMode::SignAndEncrypt),
    ],
    ..Default::default()                       // limits, decoding, token lifetime 10 s..1 h, 100 pending, hello 10 s
});
let listener = tokio::net::TcpListener::bind("0.0.0.0:4840").await?;
loop {
    let (stream, _) = listener.accept().await?;
    let config = config.clone();
    tokio::spawn(async move {
        let channel = match accept(stream, config).await {   // HEL/ACK + first OPN
            Ok(c) => c,
            Err(e) => return,                                 // the client already got an ERR
        };
        let info = channel.info();                            // channel_id, policy, mode, remote_certificate, endpoint_url, remote_addr
        let (mut requests, responses) = channel.split();
        while let Some(item) = requests.recv().await {        // None: CLO, disconnect or close()
            let Ok(IncomingRequest { request_id, request }) = item else { break };
            let responses = responses.clone();                // cheap clone, responses in any order
            tokio::spawn(async move {
                let response = handle(request).await;         // ServiceResponse
                let _ = responses.send(request_id, response).await;
            });
        }
    });
}
```

| Item | Description |
|---|---|
| `accept(TcpStream, Arc<ServerChannelConfig>)` | Hello / Acknowledge then the first OpenSecureChannel (Issue), both within `hello_timeout`. |
| `accept_stream(S, Option<SocketAddr>, config)` | Same over any `AsyncRead + AsyncWrite + Send + 'static` stream. |
| `ServerChannel::info() / split()` | `ChannelInfo`; `(RequestReceiver, ResponseSender)`. |
| `RequestReceiver::recv()` | `Some(Ok(IncomingRequest))`, `Some(Err(e))` once on a fatal error (ERR already sent), then `None`. OPN renewals are handled internally. Dropping it closes the channel. |
| `ResponseSender::send(request_id, response)` | Queues a response (`Clone`, concurrent, out of order). Too large for the client limits → replaced by a `ServiceFault(BadResponseTooLarge)`. `Err(Closed)` once closed. |
| `ResponseSender::close(status)` | Good: flush + close; bad: `ERR(status)` + close. Waits ≤ 5 s for the flush. |
| `ResponseSender::info() / is_closed()` | |

`ServerChannelConfig` fields: `limits: TransportLimits`, `decoding: DecodingOptions`,
`certificate`, `private_key`, `certificate_manager`, `allowed`, `min_token_lifetime`,
`max_token_lifetime`, `max_pending_requests`, and (additive) `hello_timeout` (default 10 s).
`revise_lifetime(ms)` is the clamp used for `revisedLifetime` (0 → max).

Checks of the first OpenSecureChannel, in order: message type `OPN` / `F` → policy URI known and
in `allowed` (`BadSecurityPolicyRejected`) → for secure policies: server certificate and key
configured, receiver thumbprint = server certificate (`BadSecurityChecksFailed`), sender
certificate (chain) parsed and verified with `CertificateManager::verify` (policy, usage
`Client`, peer intermediates; untrusted certificates land in `rejected/`) → RSA decryption and
signature (`BadSecurityChecksFailed`) → sequence number → body is an
`OpenSecureChannelRequest` of type Issue (`BadRequestTypeInvalid`) → `(policy, mode)` in
`allowed` and consistent (`BadSecurityModeRejected`) → client nonce of 32 bytes
(`BadNonceInvalid`). The application URI of the client certificate is **not** checked here
(not known before CreateSession): compare `info.remote_certificate.application_uri()` with the
`ClientDescription` in CreateSession.

## Client

```rust
let mut config = ClientChannelConfig::new(
    "opc.tcp://server:4840",
    ChannelSecurity::new(SecurityPolicy::Basic256Sha256, MessageSecurityMode::SignAndEncrypt, cert, key),
);
config.server_certificate = Some(server_cert);   // from GetEndpoints (required for secure policies)
config.certificate_manager = Some(pki);          // verify the server certificate (else: pinned as is)
let channel = ClientChannel::connect(config).await?;   // TCP + HEL/ACK + OPN within connect_timeout
let response = channel.send(request).await?;           // concurrent; Ok(ServiceFault) for faults
let response = channel.send_checked(request).await?;   // ServiceFault -> Err(Status(..))
channel.close().await;                                 // CLO + close
```

| Item | Description |
|---|---|
| `ClientChannel::connect(config)` | Connects, opens the channel and starts the reader, writer and renewal tasks. |
| `ClientChannel::connect_stream(stream, remote_addr, config)` | Same over an existing stream (additive). |
| `send(ServiceRequest)` | Matches the response by request id. Timeout: `max(request_timeout, timeoutHint)` → `Err(Timeout)`. Too large for the server limits → `Err(Status(BadRequestTooLarge))` without sending. |
| `send_checked(ServiceRequest)` / `fault_to_error(resp)` | Turn a `ServiceFault` into `Err(Status(service_result, ..))` (additive). |
| `info()`, `is_connected()`, `close_reason()` (additive), `close()` | The channel closes when the last clone is dropped. |

`ClientChannelConfig` fields: `endpoint_url`, `security: ChannelSecurity { policy, mode,
certificate, private_key }`, `server_certificate`, `certificate_manager`, `limits`, `decoding`,
`requested_lifetime` (default 1 h), `request_timeout` (30 s), `connect_timeout` (10 s), and
(additive) `verify_server_host_name` (default `true`). `ClientChannelConfig::new(url, security)`
fills the defaults; `ChannelSecurity::none()` / `ChannelSecurity::new(..)`.

Before sending the OPN, the client checks that the key matches its certificate and verifies the
server certificate with the `certificate_manager` (policy, usage `Server`, host name of the
endpoint URL). The certificate announced by the server in the OPN response must be byte-equal to
`server_certificate`, and its thumbprint field must be the client certificate's.

## Lifecycle

1. **Hello / Acknowledge** (transport): the client announces its limits; the server answers with
   `min(own, peer)` buffer sizes. Peer buffers < 8192 → `BadConnectionRejected`; endpoint URL >
   4096 bytes → `BadTcpEndpointUrlInvalid`; client rejects an ACK protocol version > 0.
2. **OpenSecureChannel Issue** (asymmetric, single chunk): channel id (server-wide counter),
   token id 1, `revisedLifetime` clamped to `min_token_lifetime..=max_token_lifetime`, 32-byte
   nonces, keys derived with P_SHA256 (client keys = `P(serverNonce, clientNonce)`).
3. **Messages** (symmetric): requests and responses split into chunks of at most the negotiated
   send buffer size, signed (HMAC-SHA256) and for SignAndEncrypt encrypted (AES-CBC) in place.
4. **Renewal**: the client sends OPN Renew at 75 % of the lifetime. It sends with the new token
   immediately and accepts the old one until its lifetime + 25 %. The server keeps sending with
   the old token until it receives a message secured with the new one (or the old one expires),
   then forgets the old token; messages with an expired or unknown token →
   `BadSecureChannelTokenUnknown`. The server closes a channel whose current token expires.
5. **Close**: the client sends CLO (the server closes the socket, no response) or the server
   calls `close(status)`.

Sequence numbers start at 1, increase by one per chunk in each direction (OPN, MSG and CLO
share the counter) and wrap from `UInt32::MAX − 1024` to 1. The receiver accepts any first
number, then only `last + 1`, or a value < 1024 after `last ≥ UInt32::MAX − 1024`; anything
else (replay, gap, reordering) → `BadSequenceNumberInvalid`.

## Architecture and throughput

One reader task and one writer task per channel (`tokio::io::split`), plus a renewal task on
the client. Chunks are read with `TcpCodec` into `BytesMut`, decrypted and verified in place;
single-chunk bodies are handed to the decoder without copy (`Bytes` slices). Outgoing messages
are encoded once into a buffer with 24 bytes of headroom; a single-chunk message is sealed in
place, larger ones are copied chunk by chunk into a reused scratch buffer. The writer batches
queued commands into one 64 KiB buffered flush. No lock is held across an `.await` (client
pending requests: a `parking_lot::Mutex<HashMap>` with short critical sections).

Back-pressure: decoded requests go through a bounded queue of `max_pending_requests`; when it
is full the reader stops reading the socket (TCP flow control does the rest). The writer queue
is bounded too (256 commands).

Benchmark (`cargo bench -p opcua-rs-secure-channel --bench chunk_crypto`, Basic256Sha256, one
core of the development VPS):

| | 8 KiB chunks | 64 KiB chunks |
|---|---|---|
| SignAndEncrypt seal (sign + encrypt) | 171 MiB/s | 176 MiB/s |
| SignAndEncrypt open (decrypt + verify) | 258 MiB/s | 248 MiB/s |
| Sign seal | 274 MiB/s | 285 MiB/s |
| Sign open | 279 MiB/s | 272 MiB/s |

HMAC-SHA256 dominates (no SHA extensions on that CPU).

## Limits

| Limit | Default | Error |
|---|---|---|
| chunk size before Hello | 8192 | `BadTcpMessageTooLarge` (ERR) |
| chunk size (`receive_buffer_size`) | 64 KiB (8192..=16 MiB) | `BadTcpMessageTooLarge` (ERR), checked on the header before buffering |
| message size | `min(limits.max_message_size, decoding.max_message_size)` = 16 MiB | `BadTcpMessageTooLarge` (ERR) |
| chunks per message | 4096 | `BadTcpMessageTooLarge` (ERR) |
| interleaved partial messages | 16 (buffered bytes ≤ max message size) | `BadTcpNotEnoughResources` |
| Hello + first OPN | 10 s (`hello_timeout`) | `BadTimeout` (ERR) |
| endpoint URL / ERR reason | 4096 bytes | `BadTcpEndpointUrlInvalid` / truncated |
| policy URI / sender certificate in OPN | 1 KiB / 512 KiB, thumbprint 20 bytes | `BadEncodingLimitsExceeded` / `BadSecurityChecksFailed` |
| decoded requests | `DecodingOptions` | `ServiceFault` with the decoding status when the request header is readable, else ERR |
| pending requests (server) | 100 | back-pressure |

Sending: a message larger than the peer's `MaxMessageSize` (or, if the peer said 0, the own
`max_message_size`) or needing more chunks than the peer's `MaxChunkCount` is refused
(`BadRequestTooLarge` on the client, `ServiceFault(BadResponseTooLarge)` on the server).

## Error mapping

`ChannelError` (`thiserror`): `Status(StatusCode, String)`, `Io(std::io::Error)`, `Closed`,
`Timeout`; `status_code()` gives `BadCommunicationError` for `Io`, `BadSecureChannelClosed` for
`Closed`, `BadTimeout` for `Timeout`. `From<TransportError>`, `From<EncodingError>` and
`From<CryptoError>` (via `status_code_name()`).

| Situation | Status | Server sends |
|---|---|---|
| unknown message / chunk type, unexpected message, OPN/CLO service inside MSG | `BadTcpMessageTypeInvalid` | ERR, close |
| chunk / message too large, too many chunks | `BadTcpMessageTooLarge` | ERR, close |
| wrong SecureChannelId | `BadTcpSecureChannelUnknown` | ERR, close |
| policy not allowed / unknown | `BadSecurityPolicyRejected` | ERR, close |
| mode not allowed / changed | `BadSecurityModeRejected` | ERR, close |
| bad signature, decryption, padding, thumbprint, certificate changed on renewal | `BadSecurityChecksFailed` | ERR, close |
| client certificate rejected by the PKI | `BadCertificateUntrusted`, `BadCertificateTimeInvalid`, ... | ERR, close |
| bad nonce length | `BadNonceInvalid` | ERR, close |
| Renew on a new channel / Issue on an open one | `BadRequestTypeInvalid` | ERR, close |
| replayed / missing sequence number | `BadSequenceNumberInvalid` | ERR, close |
| unknown or expired token, token expired without renewal | `BadSecureChannelTokenUnknown` | ERR, close |
| Hello / OPN not received in time | `BadTimeout` | ERR, close |
| undecodable request with a readable header | decoding status (`BadDecodingError`, `BadEncodingLimitsExceeded`, `BadServiceUnsupported`) | ServiceFault, channel stays open |
| response too large for the client | `BadResponseTooLarge` | ServiceFault |

On the client, an `ERR` from the server becomes `Status(code, reason)` for every pending request
and `close_reason()`; an abort chunk fails only the request concerned.

## Transport crate (`opcua-rs-transport`)

* `MessageHeader { message_type, chunk_type, message_size }`, `MessageType` (`HEL ACK ERR RHE
  MSG OPN CLO`), `ChunkType` (`F C A`; connection messages must be `F`).
* `TcpCodec` (`tokio_util::codec::Decoder<Item = Chunk>` / `Encoder<Bytes>`): `Chunk { header,
  data: BytesMut }` holds the whole chunk; `set_max_chunk_size` after negotiation.
* `HelloMessage`, `AcknowledgeMessage`, `ErrorMessage` (also the body of abort chunks),
  `ReverseHelloMessage` (decoded, not used).
* `TransportLimits { receive_buffer_size, send_buffer_size, max_message_size, max_chunk_count }`
  (64 KiB / 64 KiB / 16 MiB / 4096), `negotiate_server`, `negotiate_client`, `NegotiatedLimits`.
* `server_handshake` / `client_handshake` (with timeout, ERR on failure), `next_chunk`,
  `send_error_and_close`.
* `ChunkAssembler` with `AssemblerLimits`: per request id reassembly, `push(request_id,
  chunk_type, body)`, `abort(request_id)`.
* `parse_endpoint_url("opc.tcp://host:port/path")` → `EndpointAddress { host, port }`.
* `TransportError` (`Status`, `Io`, `Closed`, `Timeout`) with `status_code()`.

## Low-level chunk API (`opcua_rs_secure_channel::chunk`)

For tests, fuzzing and benchmarks: `seal_symmetric` / `open_symmetric`, `seal_asymmetric` /
`open_asymmetric`, `AsymmetricSecurityHeader`, `AsymmetricSizes` (plain / cipher block,
signature size, `ExtraPaddingSize` when the receiver key is larger than 2048 bits),
`symmetric_max_body_size`, `symmetric_chunk_size`, `symmetric_padding`. OpenSecureChannel
messages are signed and encrypted in both Sign and SignAndEncrypt modes, as required by the
specification.

## Interoperability

Checked against node-opcua 2.197 (`examples/echo_server.rs`, `examples/interop_client.rs`):
the Rust client against a node-opcua server (None, Basic256Sha256 SignAndEncrypt, including
renewal with 4 s tokens) and node-opcua `OPCUAClient` against the Rust echo server (None,
Basic256Sha256 Sign and SignAndEncrypt, Aes128_Sha256_RsaOaep and Aes256_Sha256_RsaPss
SignAndEncrypt, including renewals over 45 s with 20 s tokens): GetEndpoints and FindServers.

## Limitations (0.1)

* OpenSecureChannel messages must fit in one chunk (always the case for certificates below
  ~6 KiB with 8 KiB buffers).
* Reverse connect (RHE) and the ECC policies are not implemented.
* Certificate verification runs on the async thread (it may write to `rejected/`).
* The decrypted OpenSecureChannel bodies (nonces) are not zeroized everywhere.
