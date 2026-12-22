// node-opcua counterpart of `cargo bench -p opcua-rs-types --bench codec` (same messages).
//
//   node codec.mjs [--samples 10] [--sample-ms 300] [--filter ReadRequest]
//
// For each case: warm-up (1 s), then `samples` timed batches of about `sample-ms`;
// prints the median and min/max time per operation.
//   * encode: `obj.encode(stream)` on a pre-allocated BinaryStream (length reset to 0),
//   * decode: `new T().decode(new BinaryStream(bytes))`,
//   * byte_len: `obj.binaryStoreSize()`.

import {
    BinaryStream,
    ReadRequest,
    ReadResponse,
    PublishResponse,
    DataChangeNotification,
    MonitoredItemNotification,
    NotificationMessage,
    ResponseHeader,
    RequestHeader,
    DataValue,
    Variant,
    DataType,
    VariantArrayType,
    StatusCodes,
    TimestampsToReturn,
    AttributeIds,
    NodeId,
    NodeIdType,
    coerceNodeId,
    encodeNodeId,
    encodeVariant,
    decodeVariant,
} from "node-opcua";

function arg(name, def) {
    const i = process.argv.indexOf(name);
    return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : def;
}
const samples = Number(arg("--samples", 10));
const sampleMs = Number(arg("--sample-ms", 300));
const filter = arg("--filter", "");

function measure(name, fn) {
    if (filter && !name.includes(filter)) return;
    // calibrate the batch size, warm up for ~1 s
    let n = 1;
    for (;;) {
        const t0 = process.hrtime.bigint();
        for (let i = 0; i < n; i++) fn();
        const dt = Number(process.hrtime.bigint() - t0) / 1e6;
        if (dt > 50) {
            n = Math.max(1, Math.round((n * sampleMs) / dt));
            break;
        }
        n *= 2;
    }
    const warmEnd = Date.now() + 1000;
    while (Date.now() < warmEnd) fn();
    const per = [];
    for (let s = 0; s < samples; s++) {
        const t0 = process.hrtime.bigint();
        for (let i = 0; i < n; i++) fn();
        per.push(Number(process.hrtime.bigint() - t0) / n);
    }
    per.sort((a, b) => a - b);
    const med = per[Math.floor(per.length / 2)];
    const fmt = (ns) => (ns >= 1e6 ? `${(ns / 1e6).toFixed(3)} ms` : ns >= 1e3 ? `${(ns / 1e3).toFixed(3)} µs` : `${ns.toFixed(1)} ns`);
    console.log(`${name.padEnd(48)} median ${fmt(med).padStart(12)}   [${fmt(per[0])} .. ${fmt(per[per.length - 1])}]`);
}

function requestHeader() {
    return new RequestHeader({
        authenticationToken: new NodeId(NodeIdType.BYTESTRING, Buffer.alloc(32, 0x42), 0),
        timestamp: new Date(),
        requestHandle: 1234,
        timeoutHint: 10000,
    });
}

function readRequest(n) {
    return new ReadRequest({
        requestHeader: requestHeader(),
        maxAge: 0,
        timestampsToReturn: TimestampsToReturn.Both,
        nodesToRead: Array.from({ length: n }, (_, i) => ({
            nodeId: coerceNodeId(`ns=1;s=V${i}`),
            attributeId: AttributeIds.Value,
        })),
    });
}

function readResponse(n) {
    const now = new Date();
    return new ReadResponse({
        responseHeader: new ResponseHeader({ requestHandle: 1234, serviceResult: StatusCodes.Good, timestamp: now }),
        results: Array.from(
            { length: n },
            (_, i) =>
                new DataValue({
                    value: new Variant({ dataType: DataType.Double, value: i * 1.5 }),
                    statusCode: StatusCodes.Good,
                    sourceTimestamp: now,
                    serverTimestamp: now,
                })
        ),
    });
}

function publishResponse(n) {
    const now = new Date();
    return new PublishResponse({
        responseHeader: new ResponseHeader({ requestHandle: 7, serviceResult: StatusCodes.Good, timestamp: now }),
        subscriptionId: 1,
        availableSequenceNumbers: [1],
        moreNotifications: false,
        notificationMessage: new NotificationMessage({
            sequenceNumber: 1,
            publishTime: now,
            notificationData: [
                new DataChangeNotification({
                    monitoredItems: Array.from(
                        { length: n },
                        (_, i) =>
                            new MonitoredItemNotification({
                                clientHandle: i,
                                value: new DataValue({
                                    value: new Variant({ dataType: DataType.Double, value: i }),
                                    statusCode: StatusCodes.Good,
                                    sourceTimestamp: now,
                                }),
                            })
                    ),
                }),
            ],
        }),
        results: [],
    });
}

function benchMessage(name, param, obj, Ctor) {
    const size = obj.binaryStoreSize();
    const stream = new BinaryStream(size + 64);
    obj.encode(stream);
    const bytes = Buffer.from(stream.buffer.subarray(0, stream.length));
    measure(`${name}/encode/${param} (${size} B)`, () => {
        stream.length = 0;
        obj.encode(stream);
    });
    measure(`${name}/byte_len/${param}`, () => obj.binaryStoreSize());
    measure(`${name}/decode/${param}`, () => {
        const o = new Ctor();
        o.decode(new BinaryStream(bytes));
        return o;
    });
}

for (const n of [1, 100]) {
    benchMessage("ReadRequest", n, readRequest(n), ReadRequest);
    benchMessage("ReadResponse", n, readResponse(n), ReadResponse);
}
benchMessage("PublishResponse", 1000, publishResponse(1000), PublishResponse);

{
    const v = new Variant({
        dataType: DataType.Double,
        arrayType: VariantArrayType.Array,
        value: new Float64Array(Array.from({ length: 1000 }, (_, i) => i)),
    });
    const stream = new BinaryStream(16 * 1024);
    encodeVariant(v, stream);
    const bytes = Buffer.from(stream.buffer.subarray(0, stream.length));
    measure(`VariantDoubleArray/encode/1000 (${bytes.length} B)`, () => {
        stream.length = 0;
        encodeVariant(v, stream);
    });
    measure("VariantDoubleArray/decode/1000", () => decodeVariant(new BinaryStream(bytes)));
}

for (const s of ["i=2258", "ns=1;s=Demo.Static.Scalar.Double", "ns=2;g=72962B91-FA75-4AE6-8D28-B404DC7DAF63"]) {
    measure(`NodeId/parse/${s}`, () => coerceNodeId(s));
}
{
    const id = coerceNodeId("ns=1;s=Demo.Static.Scalar.Double");
    measure("NodeId/to_string/ns=1;s=Demo.Static.Scalar.Double", () => id.toString());
    const stream = new BinaryStream(64);
    measure("NodeId/encode/ns=1;s=Demo.Static.Scalar.Double", () => {
        stream.length = 0;
        encodeNodeId(id, stream);
    });
}
