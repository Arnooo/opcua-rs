// node-opcua server that registers with a discovery server.
import { OPCUACertificateManager, OPCUAServer, RegisterServerMethod } from "node-opcua";

const serverCertificateManager = new OPCUACertificateManager({
    rootFolder: process.env.PKI_DIR,
    automaticallyAcceptUnknownCertificate: true,
});
await serverCertificateManager.initialize();
const server = new OPCUAServer({
    port: Number(process.env.PORT),
    hostname: "localhost",
    resourcePath: "/UA/Node",
    serverInfo: { applicationUri: "urn:localhost:node-server", applicationName: { text: "node server" } },
    serverCertificateManager,
    registerServerMethod: RegisterServerMethod.LDS,
    discoveryServerEndpointUrl: process.env.LDS_URL,
    capabilitiesForMDNS: ["DA", "HE"],
});
server.on("serverRegistered", () => console.log("STATE registered"));
server.on("serverUnregistered", () => console.log("STATE unregistered"));
server.on("serverRegistrationFailure", () => console.log("STATE failed"));
await server.initialize();
await server.start();
console.log(`READY opc.tcp://localhost:${process.env.PORT}/UA/Node`);
process.stdin.on("end", async () => {
    await server.shutdown();
    process.exit(0);
}).resume();
