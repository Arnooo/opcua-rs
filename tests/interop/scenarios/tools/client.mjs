// node-opcua client on the tools server: object proxies, FindAlias, AggregateFilter.
// Environment: URL, PKI_DIR. Prints PASS / FAIL lines; exit code 1 when a check fails.

import {
    AggregateFunction,
    AttributeIds,
    ClientSubscription,
    DataType,
    MessageSecurityMode,
    OPCUACertificateManager,
    OPCUAClient,
    SecurityPolicy,
    TimestampsToReturn,
    resolveNodeId,
} from "node-opcua";
// not re-exported by the meta package
import { UAProxyManager } from "node-opcua-client-proxy";
import { AggregateFilter } from "node-opcua-types";

let failed = false;
function check(name, ok, detail) {
    console.log(`${ok ? "PASS" : "FAIL"} ${name}: ${detail}`);
    failed ||= !ok;
}

const clientCertificateManager = new OPCUACertificateManager({
    automaticallyAcceptUnknownCertificate: true,
    rootFolder: process.env.PKI_DIR,
});
await clientCertificateManager.initialize();
const client = OPCUAClient.create({
    endpointMustExist: false,
    securityMode: MessageSecurityMode.None,
    securityPolicy: SecurityPolicy.None,
    clientCertificateManager,
    connectionStrategy: { maxRetry: 1 },
});
await client.connect(process.env.URL);
const session = await client.createSession();
const ns = (await session.readNamespaceArray()).indexOf("urn:opcua-rs:tools");

// client-proxy on our address space
const proxies = new UAProxyManager(session);
await proxies.start();
const device = await proxies.getObject(`ns=${ns};s=Device`);
const { output } = await device.add({ a: 1, b: 2.5 });
check("node proxy method", output.sum === 3.5, JSON.stringify(output));
await proxies.stop();

// FindAlias
async function findAlias(objectId, methodId, pattern) {
    const r = await session.call({
        objectId, methodId,
        inputArguments: [{ dataType: DataType.String, value: pattern }, { dataType: DataType.NodeId, value: resolveNodeId("i=23469") }],
    });
    return { status: r.statusCode, aliases: r.outputArguments?.[0]?.value ?? [] };
}
for (const [objectId, methodId] of [["i=23479", "i=23485"], ["i=23470", "i=23476"]]) {
    const { status, aliases } = await findAlias(objectId, methodId, "TAG-_");
    check(`FindAlias on ${objectId}`,
        aliases.length === 1 && aliases[0].aliasName.name === "TAG-1"
            && aliases[0].referencedNodes[0].toString().includes("SetPoint"),
        `${status.name} ${aliases.map((a) => a.aliasName.toString())}`);
}
check("FindAlias invalid pattern", (await findAlias("i=23479", "i=23485", "[")).status.name === "BadInvalidArgument", "[");

// AggregateFilter
const subscription = ClientSubscription.create(session, { requestedPublishingInterval: 100, publishingEnabled: true });
const start = new Date(Math.floor(Date.now() / 1000) * 1000 - 60_000);
const item = await subscription.monitor(
    { nodeId: `ns=${ns};s=Ramp`, attributeId: AttributeIds.Value },
    {
        samplingInterval: 50, queueSize: 10, discardOldest: true,
        filter: new AggregateFilter({
            startTime: start,
            aggregateType: `i=${AggregateFunction.Average}`,
            processingInterval: 500,
            aggregateConfiguration: { useServerCapabilitiesDefaults: true },
        }),
    },
    TimestampsToReturn.Both,
);
const result = item.filterResult ?? item.result?.filterResult;
console.log(`INFO filter result: ${result?.constructor?.name} ${result?.revisedProcessingInterval}`);
const values = await new Promise((resolve, reject) => {
    const received = [];
    const timer = setTimeout(() => reject(new Error(`timeout after ${received.length} values`)), 15_000);
    item.on("changed", (v) => {
        received.push(v);
        if (received.length === 4) { clearTimeout(timer); resolve(received); }
    });
});
const times = values.map((v) => v.sourceTimestamp.getTime());
check("AggregateFilter intervals", times.slice(1).every((t, i) => t - times[i] === 500)
    && (times[0] - start.getTime()) % 500 === 0, times.map((t) => t - start.getTime()));
const averages = values.map((v) => v.value.value);
check("AggregateFilter values", averages.slice(2).every((v, i) => v - averages[i + 1] > 5 && v - averages[i + 1] < 15), averages);

await subscription.terminate();
await session.close();
await client.disconnect();
process.exit(failed ? 1 : 0);
