// node-opcua sample server used by the opcua-rs-client interop tests.
//
// Based on node-opcua's `sample_server.js` tutorial:
//   * namespace 1 with an object `MyDevice`:
//       - `ns=1;s=Counter`  (UInt32, incremented every 100 ms)
//       - `ns=1;s=Writable` (Double, read / write)
//       - `ns=1;s=Static`   (Double, never changes: used for idle subscriptions)
//       - `ns=1;s=Add`      (method: Double a, Double b -> Double sum)
//   * a folder `ns=1;s=ManyNodes` with 50 variables (browse continuation points)
//   * users user1/password1 and user2/password2, anonymous allowed, X.509 user certificates
//   * endpoints None/None, Basic256Sha256/SignAndEncrypt, Aes256_Sha256_RsaPss/SignAndEncrypt
//   * PKIs that automatically trust unknown client and user certificates (test only!)
//
// Environment: PORT (default 4842), PKI_DIR (default ./pki-server),
// MAX_PUBLISH_REQUESTS (queued Publish requests per session, node-opcua default 100).
// Prints "READY <endpoint url>" once listening.

import path from "node:path";
import {
    OPCUAServer,
    ServerSession,
    OPCUACertificateManager,
    Variant,
    DataType,
    StatusCodes,
    MessageSecurityMode,
    SecurityPolicy,
} from "node-opcua";

const port = Number(process.env.PORT || 4842);
const pkiDir = process.env.PKI_DIR || path.resolve("pki-server");

// maximum number of queued Publish requests per session (node-opcua default 100)
if (process.env.MAX_PUBLISH_REQUESTS) {
    ServerSession.maxPublishRequestInQueue = Number(process.env.MAX_PUBLISH_REQUESTS);
}

const users = new Map([
    ["user1", "password1"],
    ["user2", "password2"],
]);

const serverCertificateManager = new OPCUACertificateManager({
    automaticallyAcceptUnknownCertificate: true,
    rootFolder: pkiDir,
});
await serverCertificateManager.initialize();
// X.509 user identity tokens: unknown user certificates are accepted too (test only!)
const userCertificateManager = new OPCUACertificateManager({
    automaticallyAcceptUnknownCertificate: true,
    rootFolder: `${pkiDir}-users`,
});
await userCertificateManager.initialize();

const server = new OPCUAServer({
    port,
    resourcePath: "/UA/Server",
    buildInfo: {
        productName: "opcua-rs interop sample server",
        buildNumber: "1",
        buildDate: new Date(),
    },
    serverCertificateManager,
    userCertificateManager,
    securityPolicies: [SecurityPolicy.None, SecurityPolicy.Basic256Sha256, SecurityPolicy.Aes256_Sha256_RsaPss],
    securityModes: [MessageSecurityMode.None, MessageSecurityMode.SignAndEncrypt],
    allowAnonymous: true,
    userManager: {
        isValidUser: (userName, password) => users.get(userName) === password,
    },
});

await server.initialize();

const addressSpace = server.engine.addressSpace;
const namespace = addressSpace.getOwnNamespace();

const device = namespace.addObject({
    organizedBy: addressSpace.rootFolder.objects,
    browseName: "MyDevice",
    nodeId: "s=MyDevice",
});

let counter = 0;
const counterVar = namespace.addVariable({
    componentOf: device,
    nodeId: "s=Counter",
    browseName: "Counter",
    dataType: "UInt32",
    minimumSamplingInterval: 50,
    value: new Variant({ dataType: DataType.UInt32, value: 0 }),
});
setInterval(() => {
    counter += 1;
    counterVar.setValueFromSource(new Variant({ dataType: DataType.UInt32, value: counter }));
}, 100);

let writable = 0;
namespace.addVariable({
    componentOf: device,
    nodeId: "s=Writable",
    browseName: "Writable",
    dataType: "Double",
    minimumSamplingInterval: 100,
    accessLevel: "CurrentRead | CurrentWrite",
    userAccessLevel: "CurrentRead | CurrentWrite",
    value: {
        get: () => new Variant({ dataType: DataType.Double, value: writable }),
        set: (variant) => {
            writable = Number(variant.value);
            return StatusCodes.Good;
        },
    },
});

namespace.addVariable({
    componentOf: device,
    nodeId: "s=Static",
    browseName: "Static",
    dataType: "Double",
    accessLevel: "CurrentRead",
    userAccessLevel: "CurrentRead",
    value: new Variant({ dataType: DataType.Double, value: 42 }),
});

const add = namespace.addMethod(device, {
    nodeId: "s=Add",
    browseName: "Add",
    inputArguments: [
        { name: "a", dataType: DataType.Double },
        { name: "b", dataType: DataType.Double },
    ],
    outputArguments: [{ name: "sum", dataType: DataType.Double }],
});
add.bindMethod((inputArguments, _context, callback) => {
    const a = inputArguments[0].value;
    const b = inputArguments[1].value;
    callback(null, {
        statusCode: StatusCodes.Good,
        outputArguments: [{ dataType: DataType.Double, value: a + b }],
    });
});

const many = namespace.addFolder(addressSpace.rootFolder.objects, {
    browseName: "ManyNodes",
    nodeId: "s=ManyNodes",
});
for (let i = 0; i < 50; i++) {
    namespace.addVariable({
        organizedBy: many,
        nodeId: `s=Node${i}`,
        browseName: `Node${i}`,
        dataType: "Int32",
        value: new Variant({ dataType: DataType.Int32, value: i }),
    });
}

await server.start();
console.log(`READY ${server.getEndpointUrl()}`);

const shutdown = async () => {
    await server.shutdown(0);
    process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
