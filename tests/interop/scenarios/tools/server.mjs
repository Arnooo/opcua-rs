// node-opcua server with the device of `crates/opcua-rs/examples/tools_server.rs`.
// Environment: PORT, PKI_DIR. Prints "READY <endpoint url>" once listening.

import {
    DataType,
    MessageSecurityMode,
    OPCUACertificateManager,
    OPCUAServer,
    SecurityPolicy,
    StatusCodes,
    Variant,
    VariantArrayType,
} from "node-opcua";
import { AliasNameDataType } from "node-opcua-types";

const serverCertificateManager = new OPCUACertificateManager({
    automaticallyAcceptUnknownCertificate: true,
    rootFolder: process.env.PKI_DIR,
});
await serverCertificateManager.initialize();
const server = new OPCUAServer({
    port: Number(process.env.PORT),
    hostname: "127.0.0.1",
    resourcePath: "/UA/Tools",
    securityPolicies: [SecurityPolicy.None, SecurityPolicy.Basic256Sha256],
    securityModes: [MessageSecurityMode.None, MessageSecurityMode.SignAndEncrypt],
    allowAnonymous: true,
    serverCertificateManager,
});
await server.initialize();
const { addressSpace } = server.engine;
const namespace = addressSpace.registerNamespace("urn:opcua-rs:tools");
const device = namespace.addObject({ nodeId: "s=Device", browseName: "Device", organizedBy: addressSpace.rootFolder.objects });
const setPoint = namespace.addVariable({
    nodeId: "s=SetPoint", browseName: "SetPoint", componentOf: device, dataType: "Double",
    value: { dataType: DataType.Double, value: 1 },
});
const ramp = namespace.addVariable({
    nodeId: "s=Ramp", browseName: "Ramp", componentOf: device, dataType: "Double",
    accessLevel: "CurrentRead", value: { dataType: DataType.Double, value: 1 },
});
addressSpace.installHistoricalDataNode(ramp, { maxOnlineValues: 10_000 });
const double = (name) => ({ name, dataType: DataType.Double });
const add = namespace.addMethod(device, {
    nodeId: "s=Add", browseName: "Add",
    inputArguments: [double("a"), double("b")], outputArguments: [double("sum")],
});
add.bindMethod(async ([a, b], _context) => ({
    statusCode: StatusCodes.Good,
    outputArguments: [{ dataType: DataType.Double, value: a.value + b.value }],
}));

// alias names: node-opcua only has the nodes, FindAlias must be implemented
const alias = { aliasName: { namespaceIndex: namespace.index, name: "TAG-1" }, referencedNodes: [setPoint.nodeId] };
const findAlias = async ([pattern], _context) => {
    const expression = pattern.value.replace(/\\(.)|[.*+?^${}()|]|%|_/g,
        (m, escaped) => (escaped ? `\\${escaped}` : m === "%" ? ".*" : m === "_" ? "." : `\\${m}`));
    const found = [alias].filter((a) => new RegExp(`^${expression}$`).test(a.aliasName.name));
    return {
        statusCode: StatusCodes.Good,
        outputArguments: [new Variant({
            arrayType: VariantArrayType.Array,
            dataType: DataType.ExtensionObject,
            value: found.map((a) => new AliasNameDataType(a)),
        })],
    };
};
// Aliases is left without implementation: the client must fall back to TagVariables
for (const id of ["i=23485", "i=23494"]) addressSpace.findNode(id)?.bindMethod(findAlias);

await server.start();
let n = 0;
const timer = setInterval(() => {
    n++;
    ramp.setValueFromSource({ dataType: DataType.Double, value: n });
    if (n % 10 === 0) {
        addressSpace.rootFolder.objects.server.raiseEvent("BaseEventType", {
            message: { dataType: DataType.LocalizedText, value: "tick" },
            severity: { dataType: DataType.UInt16, value: 500 },
        });
    }
}, 50);
console.log(`READY opc.tcp://127.0.0.1:${process.env.PORT}/UA/Tools`);
process.on("SIGTERM", async () => {
    clearInterval(timer);
    await server.shutdown();
    process.exit(0);
});
