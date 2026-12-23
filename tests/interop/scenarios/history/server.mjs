// node-opcua server with the dataset of `crates/opcua-rs-server/examples/history_server.rs`.
// Environment: PORT, PKI_DIR. Prints "READY <endpoint url>" once listening.

import {
    AggregateFunction,
    DataType,
    DataValue,
    MessageSecurityMode,
    OPCUACertificateManager,
    OPCUAServer,
    SecurityPolicy,
    StatusCodes,
    addAggregateSupport,
    installAggregateConfigurationOptions,
} from "node-opcua";

const START = Date.UTC(2024, 0, 1, 12);
const { Good, Bad, BadNoData, Uncertain } = StatusCodes;

const serverCertificateManager = new OPCUACertificateManager({
    automaticallyAcceptUnknownCertificate: true,
    rootFolder: process.env.PKI_DIR,
});
await serverCertificateManager.initialize();
const server = new OPCUAServer({
    port: Number(process.env.PORT),
    hostname: "127.0.0.1",
    resourcePath: "/UA/History",
    securityPolicies: [SecurityPolicy.None],
    securityModes: [MessageSecurityMode.None],
    allowAnonymous: true,
    serverCertificateManager,
});
await server.initialize();
const { addressSpace } = server.engine;
addAggregateSupport(addressSpace);
const namespace = addressSpace.registerNamespace("urn:opcua-rs:history");

const supported = ["Interpolative", "Average", "Minimum", "Maximum", "Count", "DurationGood", "DurationBad",
    "PercentGood", "PercentBad"].map((n) => AggregateFunction[n]);

function add(name, values, options) {
    const v = namespace.addVariable({
        nodeId: `s=${name}`,
        browseName: name,
        dataType: "Double",
        organizedBy: addressSpace.rootFolder.objects,
    });
    addressSpace.installHistoricalDataNode(v, { maxOnlineValues: 10_000 });
    installAggregateConfigurationOptions(v, {
        percentDataBad: 100,
        percentDataGood: 100,
        stepped: false,
        useSlopedExtrapolation: false,
        ...options,
    }, supported);
    for (const [ms, value, statusCode] of values) {
        const t = new Date(START + ms);
        v._historyPush(new DataValue({
            sourceTimestamp: t,
            serverTimestamp: t,
            statusCode,
            value: value === null ? { dataType: DataType.Null } : { dataType: DataType.Double, value },
        }));
    }
}

const clean = [];
for (let i = 0; i < 2500; i++) clean.push([i * 1000, 100 * Math.sin(i / 50) + (i % 7), Good]);
add("Clean", clean, { treatUncertainAsBad: true });
add("Historian1", [
    [0, null, BadNoData], [10_000, 10, Good], [20_000, 20, Good], [30_000, 30, Good], [40_000, 40, Bad],
    [50_000, 50, Good], [60_000, 60, Good], [70_000, 70, Uncertain], [80_000, 80, Good], [90_000, 90, Good],
], { treatUncertainAsBad: false });

await server.start();
console.log(`READY opc.tcp://127.0.0.1:${process.env.PORT}/UA/History`);
process.on("SIGTERM", async () => {
    await server.shutdown();
    process.exit(0);
});
