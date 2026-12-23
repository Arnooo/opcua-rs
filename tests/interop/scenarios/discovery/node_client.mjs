// FindServers and FindServersOnNetwork with node-opcua; same lines as the example find_servers.
import { ApplicationType, findServers, findServersOnNetwork } from "node-opcua";

const url = process.argv[2];
const { servers } = await findServers(url);
for (const s of servers) {
    console.log("SERVER", s.applicationUri, JSON.stringify(s.applicationName.text),
        ApplicationType[s.applicationType], (s.discoveryUrls ?? []).join(","));
}
for (const s of await findServersOnNetwork(url)) {
    console.log("NETWORK", s.recordId, JSON.stringify(s.serverName), s.discoveryUrl,
        (s.serverCapabilities ?? []).join(","));
}
process.exit(0);
