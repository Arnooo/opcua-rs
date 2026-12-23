// node-opcua server for `crates/opcua-rs-client/tests/interop_model.rs`: ECC_nistP256
// endpoints, users with roles, a custom structure, diagnostics.
//
// Environment: PORT, PKI_DIR, MODEL_PASSWORD. Prints "READY <url>" once listening.
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
const opcua = createRequire(import.meta.url)("node-opcua");
const {
    OPCUAServer, OPCUACertificateManager, SecurityPolicy, MessageSecurityMode, DataType, WellKnownRoles,
    makeRoles, makePermissionFlag, nodesets,
} = opcua;

const password = process.env.MODEL_PASSWORD;
const manager = (name) => new OPCUACertificateManager({
    automaticallyAcceptUnknownCertificate: true,
    rootFolder: path.join(process.env.PKI_DIR || path.resolve("pki-server"), name),
});
const roles = { user1: "AuthenticatedUser", operator: "AuthenticatedUser;Operator", admin: "AuthenticatedUser;SecurityAdmin;ConfigureAdmin" };

const server = new OPCUAServer({
    port: Number(process.env.PORT),
    resourcePath: "/UA/Model",
    alternateHostname: ["localhost"],
    serverCertificateManager: manager("server"),
    userCertificateManager: manager("users"),
    serverInfo: { applicationUri: "urn:node-opcua:model-server" },
    securityPolicies: [SecurityPolicy.None, SecurityPolicy.Basic256Sha256, SecurityPolicy.ECC_nistP256],
    securityModes: [MessageSecurityMode.None, MessageSecurityMode.Sign, MessageSecurityMode.SignAndEncrypt],
    nodeset_filename: [nodesets.standard, fileURLToPath(new URL("point.NodeSet2.xml", import.meta.url))],
    allowAnonymous: true,
    userManager: {
        isValidUser: (name, pw) => Object.hasOwn(roles, name) && pw === password,
        getUserRoles: (name) => makeRoles(roles[name] || "Anonymous"),
    },
});
await server.initialize();
const addressSpace = server.engine.addressSpace;
const namespace = addressSpace.getOwnNamespace();
const point = addressSpace.findDataType("Point", addressSpace.getNamespaceIndex("urn:opcua-rs:point"));
namespace.addVariable({
    nodeId: "s=Origin", browseName: "Origin", organizedBy: addressSpace.rootFolder.objects, dataType: point.nodeId,
    value: { dataType: DataType.ExtensionObject, value: addressSpace.constructExtensionObject(point, { x: 1, y: 2, label: "server" }) },
    accessLevel: "CurrentRead | CurrentWrite", userAccessLevel: "CurrentRead | CurrentWrite",
});
const restricted = namespace.addVariable({
    nodeId: "s=OperatorOnly", browseName: "OperatorOnly", organizedBy: addressSpace.rootFolder.objects,
    dataType: "Double", value: { dataType: DataType.Double, value: 1.5 },
});
restricted.setRolePermissions([
    { roleId: WellKnownRoles.Operator, permissions: makePermissionFlag("Browse | Read") },
    { roleId: WellKnownRoles.AuthenticatedUser, permissions: makePermissionFlag("Browse") },
]);
await server.start();
console.log(`READY opc.tcp://localhost:${process.env.PORT}/UA/Model`);
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, async () => { await server.shutdown(100); process.exit(0); });
