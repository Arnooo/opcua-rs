// Moved to tests/interop/client_check.mjs (the committed interop suite); this path is
// kept working. node-opcua is resolved from tests/interop/node_modules:
//
//   (cd tests/interop && npm ci)
//   node crates/opcua-rs-server/tests/interop_node/client_check.mjs <url> <user1 password>
import "../../../../tests/interop/client_check.mjs";
