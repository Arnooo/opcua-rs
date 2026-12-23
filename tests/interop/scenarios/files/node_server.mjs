// node-opcua server for the files interop scenario: Objects/Recipe (FileType) and push certificate
// management, for the opcua-rs example `files_client`.
//
//   FILES_PASSWORD=... node node_server.mjs <port> <folder>
//
// Prints "READY <endpoint url>" once listening.

import { writeFileSync } from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const {
    OPCUACertificateManager, OPCUAServer, SecurityPolicy, MessageSecurityMode, WellKnownRoles, makeRoles,
} = require("node-opcua");
const { installFileType } = require("node-opcua-file-transfer");
const { installPushCertificateManagementOnServer } = require("node-opcua-server-configuration");

const [port, dir] = process.argv.slice(2);
const manager = async (name) => {
    const m = new OPCUACertificateManager({
        automaticallyAcceptUnknownCertificate: true,
        rootFolder: path.join(dir, name),
    });
    await m.initialize();
    return m;
};

const server = new OPCUAServer({
    port: Number(port),
    host: "127.0.0.1",
    resourcePath: "/UA/Files",
    serverCertificateManager: await manager("pki"),
    userCertificateManager: await manager("user-pki"),
    securityPolicies: [SecurityPolicy.Basic256Sha256],
    securityModes: [MessageSecurityMode.Sign, MessageSecurityMode.SignAndEncrypt],
    allowAnonymous: false,
    userManager: {
        isValidUser: (user, password) => ["admin", "operator"].includes(user) && password === process.env.FILES_PASSWORD,
        getUserRoles: (user) =>
            makeRoles(user === "admin"
                ? [WellKnownRoles.AuthenticatedUser, WellKnownRoles.SecurityAdmin, WellKnownRoles.ConfigureAdmin]
                : [WellKnownRoles.AuthenticatedUser]),
    },
});
await server.initialize();

const addressSpace = server.engine.addressSpace;
const ns = addressSpace.registerNamespace("urn:opcua-rs:files");
const filename = path.join(dir, "recipe.bin");
writeFileSync(filename, "");
const file = addressSpace.findObjectType("FileType").instantiate({
    nodeId: `ns=${ns.index};s=Recipe`,
    browseName: { name: "Recipe", namespaceIndex: ns.index },
    organizedBy: addressSpace.rootFolder.objects,
    namespace: ns,
});
installFileType(file, { filename });
await installPushCertificateManagementOnServer(server);

await server.start();
console.log(`READY opc.tcp://127.0.0.1:${port}/UA/Files`);
