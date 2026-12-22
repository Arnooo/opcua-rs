// Moved to tests/interop/sample_server.mjs (the committed interop suite); this path is
// kept working. node-opcua is resolved from tests/interop/node_modules:
//
//   (cd tests/interop && npm ci)
//   PORT=4842 node crates/opcua-rs-client/tests/interop_node/sample_server.mjs
import "../../../../tests/interop/sample_server.mjs";
