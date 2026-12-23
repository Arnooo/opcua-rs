// node-opcua local discovery server. It always uses mDNS: run it in a network namespace.
import { OPCUACertificateManager } from "node-opcua";
import { OPCUADiscoveryServer } from "node-opcua-server-discovery";

const serverCertificateManager = new OPCUACertificateManager({
    rootFolder: process.env.PKI_DIR,
    automaticallyAcceptUnknownCertificate: process.env.ACCEPT_ANY === "1",
});
await serverCertificateManager.initialize();
const lds = new OPCUADiscoveryServer({
    port: Number(process.env.PORT),
    hostname: "localhost",
    alternateHostname: ["127.0.0.1"],
    serverCertificateManager,
    serverInfo: { applicationUri: "urn:localhost:node-lds" },
});
lds.on("onRegisterServer", (s, first) => console.log(`REGISTERED ${s.serverUri} ${first}`));
lds.on("onUnregisterServer", (s, forced) => console.log(`UNREGISTERED ${s.serverUri} ${forced}`));
lds.on("onRegistrationRefused", (s, i) => console.log(`REFUSED ${s.serverUri} ${i.statusCode.name}`));
await lds.start();
console.log(`READY opc.tcp://localhost:${process.env.PORT}`);
process.stdin.on("end", async () => {
    await lds.shutdown();
    process.exit(0);
}).resume();
