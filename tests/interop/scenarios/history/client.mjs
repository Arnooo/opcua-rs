// node-opcua client printing the same lines as
// `crates/opcua-rs-client/examples/history_client.rs`. Environment: URL, PKI_DIR.

import {
    AggregateFunction,
    DataType,
    DataValue,
    HistoryReadRequest,
    HistoryUpdateRequest,
    MessageSecurityMode,
    OPCUACertificateManager,
    OPCUAClient,
    ReadAtTimeDetails,
    ReadRawModifiedDetails,
    SecurityPolicy,
    TimestampsToReturn,
} from "node-opcua";
// not re-exported by the meta package
import { DeleteRawModifiedDetails, PerformUpdateType, UpdateDataDetails } from "node-opcua-types";

const START = Date.UTC(2024, 0, 1, 12);
const at = (ms) => new Date(START + ms);
const statusName = (s) => s.name.split("#")[0];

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
const ns = (await session.readNamespaceArray()).indexOf("urn:opcua-rs:history");
const clean = `ns=${ns};s=Clean`;
const historian = `ns=${ns};s=Historian1`;

function show(scenario, values) {
    values.forEach((v, i) => {
        const x = v.value?.value;
        const value = x === null || x === undefined ? "-" : typeof x === "number" ? x.toFixed(6) : String(x);
        console.log([scenario, i, v.sourceTimestamp?.getTime(), value,
            `${statusName(v.statusCode)}#${v.statusCode.value & 0x1f}`].join("\t"));
    });
    console.log(`${scenario}\tcount\t${values.length}`);
}

function showError(scenario, e) {
    const m = /\b((Bad|Uncertain)\w+)/.exec(e.message);
    console.log(`${scenario}\terror\t${m ? m[1] : e.message}`);
}

/** HistoryRead of one node, following the continuation points. */
async function readAll(nodeId, historyReadDetails) {
    const values = [];
    let continuationPoint;
    do {
        const response = await session.historyRead(new HistoryReadRequest({
            historyReadDetails,
            nodesToRead: [{ nodeId, continuationPoint }],
            releaseContinuationPoints: false,
            timestampsToReturn: TimestampsToReturn.Both,
        }));
        const r = response.results[0];
        if (r.statusCode.isBad()) throw new Error(r.statusCode.toString());
        values.push(...(r.historyData?.dataValues ?? []));
        continuationPoint = r.continuationPoint;
    } while (continuationPoint?.length > 0);
    return values;
}

async function scenario(name, f) {
    try {
        show(name, await f());
    } catch (e) {
        showError(name, e);
    }
}

const raw = (o) => new ReadRawModifiedDetails({ isReadModified: false, returnBounds: false, numValuesPerNode: 0, ...o });
await scenario("raw-paged", () => readAll(clean, raw({ startTime: at(0), endTime: at(2_500_000), numValuesPerNode: 1000 })));
await scenario("raw-backwards", () => readAll(clean, raw({ startTime: at(100_000), endTime: at(50_000) })));
await scenario("raw-last-10", () => readAll(clean, raw({ endTime: at(2_000_000), numValuesPerNode: 10 })));
await scenario("raw-bounds", async () => {
    // the high level helper this time
    const r = await session.readHistoryValue(clean, at(10_500), at(20_500), { returnBounds: true });
    if (r.statusCode.isBad()) throw new Error(r.statusCode.toString());
    return r.historyData.dataValues;
});
await scenario("at-time", () => readAll(clean, new ReadAtTimeDetails({
    reqTimes: [at(10_000), at(10_500), at(12_250), at(3_000_000)],
    useSimpleBounds: false,
})));

const aggregates = ["Interpolative", "Average", "Minimum", "Maximum", "Count", "DurationGood", "DurationBad",
    "PercentGood", "PercentBad", "TimeAverage", "Total2", "Range", "Delta", "StandardDeviationSample",
    "VariancePopulation"];
for (const [label, nodeId, interval, end] of [
    ["clean", clean, 60_000, 2_500_000],
    ["historian1", historian, 16_000, 100_000],
]) {
    for (const name of aggregates) {
        await scenario(`${label}-${name}`, async () => {
            const r = await session.readAggregateValue({ nodeId }, at(0), at(end), AggregateFunction[name], interval);
            if (r.statusCode.isBad()) throw new Error(r.statusCode.toString());
            return r.historyData.dataValues;
        });
    }
}

async function update(name, detail) {
    try {
        const response = await session.performMessageTransaction(new HistoryUpdateRequest({ historyUpdateDetails: [detail] }));
        const r = response.results[0];
        if (r.statusCode.isBad()) throw new Error(r.statusCode.toString());
        const results = r.operationResults?.length ? r.operationResults : [r.statusCode];
        console.log(`${name}\t${results.map(statusName).join(",")}`);
    } catch (e) {
        showError(name, e);
    }
}
const data = (performInsertReplace, values) => new UpdateDataDetails({
    nodeId: clean,
    performInsertReplace,
    updateValues: values.map(([ms, value]) => new DataValue({
        sourceTimestamp: at(ms), value: { dataType: DataType.Double, value },
    })),
});
await update("update-insert", data(PerformUpdateType.Insert, [[9_000_000, 1], [9_001_000, 2]]));
await update("update-insert-again", data(PerformUpdateType.Insert, [[9_000_000, 1]]));
await update("update-replace", data(PerformUpdateType.Replace, [[9_000_000, 10], [9_005_000, 5]]));
await scenario("update-result", () => readAll(clean, raw({ startTime: at(9_000_000), endTime: at(9_010_000) })));
await update("update-delete", new DeleteRawModifiedDetails({
    nodeId: clean, isDeleteModified: false, startTime: at(9_000_000), endTime: at(9_010_000),
}));

await session.close();
await client.disconnect();
process.exit(0);
