# node-opcua sample server for the client interop tests

`sample_server.mjs` is a node-opcua server modelled on node-opcua's `sample_server.js`
tutorial, used by `../interop_node.rs` and `../../examples/simple_client.rs`:

| Node | Content |
|---|---|
| `ns=1;s=MyDevice` | object under `Objects` |
| `ns=1;s=Counter` | UInt32, incremented every 100 ms |
| `ns=1;s=Writable` | Double, read / write |
| `ns=1;s=Static` | Double 42, read only, never changes (idle subscriptions) |
| `ns=1;s=Add` | method of `MyDevice`: `Add(Double a, Double b) -> Double` |
| `ns=1;s=ManyNodes` | folder with 50 variables `Node0..Node49` (browse continuation points) |

Endpoints `None/None`, `Basic256Sha256/SignAndEncrypt`, `Aes256_Sha256_RsaPss/SignAndEncrypt`;
anonymous, `user1/password1`, `user2/password2` and X.509 user certificates. **Test only**:
unknown client and user certificates are trusted automatically.

## Run

Needs Node.js ≥ 18. `node_modules`, the lock file and the server PKI are not committed.

```sh
cd crates/opcua-rs-client/tests/interop_node      # or a copy elsewhere
npm install                                        # node-opcua 2.x
PORT=4842 MAX_PUBLISH_REQUESTS=4 node sample_server.mjs
# prints "READY opc.tcp://<host>:4842/UA/Server"
```

Environment: `PORT` (default 4842), `PKI_DIR` (default `./pki-server`; user certificates go
to `<PKI_DIR>-users`), `MAX_PUBLISH_REQUESTS` (queued Publish requests per session, node-opcua
default 100).

Then, from the repository root:

```sh
OPCUA_TEST_SERVER_URL=opc.tcp://localhost:4842/UA/Server \
OPCUA_TEST_SERVER_MAX_PUBLISH=4 \
OPCUA_TEST_SERVER_RESTART_CMD="node $PWD/crates/opcua-rs-client/tests/interop_node/sample_server.mjs" \
OPCUA_TEST_RESTART_PORT=4843 \
cargo test -p opcua-rs-client --test interop_node -- --ignored --test-threads=1

cargo run -p opcua-rs-client --example simple_client -- \
    opc.tcp://localhost:4842/UA/Server Basic256Sha256 SignAndEncrypt user1 password1
```

* `OPCUA_TEST_SERVER_URL` enables the tests (they are skipped without it).
* `OPCUA_TEST_SERVER_MAX_PUBLISH` must match the server `MAX_PUBLISH_REQUESTS` (optional:
  checks that the client adapts to `BadTooManyPublishRequests`).
* `OPCUA_TEST_SERVER_RESTART_CMD` (optional) is a command starting the sample server; the
  server restart test runs it with `PORT=$OPCUA_TEST_RESTART_PORT` (default 4843), kills it
  during an active subscription and starts it again. ESM imports are resolved from the
  script's folder, so the script must sit next to a `node_modules` with node-opcua.
