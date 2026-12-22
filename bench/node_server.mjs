// node-opcua benchmark server: the same namespace as `opcua-rs-bench`'s `bench_server`.
//
//   node node_server.mjs [--port 4851] [--vars 1000] [--update-ms 100] [--pki ./pki-node]
//
// * application URI `urn:opcua-rs:bench-server` = namespace 1;
// * folder `Objects/Bench` with `ns=1;s=V0` ... `ns=1;s=V<vars-1>` (Double, read only,
//   minimumSamplingInterval 0 so that samplingInterval 0 monitored items are change driven);
// * every `--update-ms` (0 = never) all variables get the same new value with a source
//   timestamp of "now" (`setValueFromSource`), like the Rust server's `set_value`;
// * endpoints None/None and Basic256Sha256/SignAndEncrypt, anonymous allowed, unknown client
//   certificates accepted (benchmark only!);
// * limits raised to the same values as the Rust bench server (sessions, connections,
//   subscriptions, monitored items) so that the limits are not what is measured.
//
// Prints "READY <endpoint url> pid=<pid>" once listening. SIGINT / SIGTERM: shutdown.

import path from "node:path";
import {
    OPCUAServer,
    OPCUACertificateManager,
    DataType,
    StatusCodes,
    MessageSecurityMode,
    SecurityPolicy,
} from "node-opcua";

function arg(name, def) {
    const i = process.argv.indexOf(name);
    return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : def;
}

const port = Number(arg("--port", 4851));
const nvars = Number(arg("--vars", 1000));
const updateMs = Number(arg("--update-ms", 100));
const pkiDir = path.resolve(arg("--pki", "pki-node"));
const maxSessions = Number(arg("--max-sessions", 5000));

const serverCertificateManager = new OPCUACertificateManager({
    automaticallyAcceptUnknownCertificate: true,
    rootFolder: pkiDir,
});
await serverCertificateManager.initialize();

const server = new OPCUAServer({
    port,
    resourcePath: "/UA/Bench",
    serverInfo: { applicationUri: "urn:opcua-rs:bench-server" },
    buildInfo: { productName: "node-opcua bench server", buildNumber: "1", buildDate: new Date() },
    serverCertificateManager,
    securityPolicies: [SecurityPolicy.None, SecurityPolicy.Basic256Sha256],
    securityModes: [MessageSecurityMode.None, MessageSecurityMode.SignAndEncrypt],
    allowAnonymous: true,
    maxConnectionsPerEndpoint: maxSessions,
    serverCapabilities: {
        maxSessions,
        maxSubscriptions: 100000,
        maxSubscriptionsPerSession: 100,
        maxMonitoredItems: 1000000,
        maxMonitoredItemsPerSubscription: 100000,
        operationLimits: {
            maxNodesPerRead: 10000,
            maxMonitoredItemsPerCall: 10000,
        },
    },
});
await server.initialize();

const addressSpace = server.engine.addressSpace;
const namespace = addressSpace.getOwnNamespace();
const folder = namespace.addFolder(addressSpace.rootFolder.objects, { browseName: "Bench" });
const vars = [];
for (let i = 0; i < nvars; i++) {
    const v = namespace.addVariable({
        organizedBy: folder,
        nodeId: `s=V${i}`,
        browseName: `V${i}`,
        dataType: "Double",
        minimumSamplingInterval: 0,
    });
    v.setValueFromSource({ dataType: DataType.Double, value: i }, StatusCodes.Good, new Date());
    vars.push(v);
}

let k = 0;
let timer;
if (updateMs > 0) {
    timer = setInterval(() => {
        k += 1;
        const now = new Date();
        for (const v of vars) {
            v.setValueFromSource({ dataType: DataType.Double, value: k }, StatusCodes.Good, now);
        }
    }, updateMs);
}

await server.start();
console.log(`READY ${server.getEndpointUrl()} pid=${process.pid}`);

async function stop() {
    if (timer) clearInterval(timer);
    await server.shutdown(0);
    process.exit(0);
}
process.on("SIGINT", stop);
process.on("SIGTERM", stop);
