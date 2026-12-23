// node-opcua client checks against the opcua-rs example `alarms_server`.
//
//   node node_client.mjs opc.tcp://127.0.0.1:4850/UA/Alarms
//
// Prints PASS / FAIL per step; exit code 1 when a step failed.

import {
    AttributeIds,
    ContentFilter,
    ContentFilterElement,
    DataType,
    ElementOperand,
    FilterOperator,
    LiteralOperand,
    MessageSecurityMode,
    OPCUAClient,
    SecurityPolicy,
    SimpleAttributeOperand,
    StatusCodes,
    TimestampsToReturn,
    acknowledgeAllConditions,
    callConditionRefresh,
    constructEventFilter,
    findActiveConditions,
    installAlarmMonitoring,
    ofType,
    resolveNodeId,
    uninstallAlarmMonitoring,
} from "node-opcua";

const url = process.argv[2];
let failed = 0;
function check(name, ok, details) {
    if (ok) console.log(`PASS ${name}`);
    else {
        failed += 1;
        console.log(`FAIL ${name}: ${details}`);
    }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(f, timeout = 5000) {
    const end = Date.now() + timeout;
    while (Date.now() < end) {
        const v = f();
        if (v) return v;
        await sleep(20);
    }
    return undefined;
}

const client = OPCUAClient.create({
    endpointMustExist: false,
    securityMode: MessageSecurityMode.None,
    securityPolicy: SecurityPolicy.None,
    connectionStrategy: { maxRetry: 5, initialDelay: 200 },
});
await client.connect(url);
const session = await client.createSession();
const ns = (await session.readNamespaceArray()).indexOf("urn:opcua-rs:tank");
const id = (name) => `ns=${ns};s=${name}`;
const alarm = id("Tank.LevelAlarm");

const setLevel = (value) =>
    session.write({
        nodeId: id("Tank.Level"),
        attributeId: AttributeIds.Value,
        value: { value: { dataType: DataType.Double, value } },
    });
const call = (objectId, methodId, inputArguments = []) => session.call({ objectId, methodId, inputArguments });
const emit = (message, severity) =>
    call(id("Tank"), id("Tank.Emit"), [
        { dataType: DataType.String, value: message },
        { dataType: DataType.UInt16, value: severity },
    ]);

const newSubscription = () =>
    session.createSubscription2({
        requestedPublishingInterval: 50,
        requestedLifetimeCount: 1000,
        requestedMaxKeepAliveCount: 20,
        maxNotificationsPerPublish: 1000,
        publishingEnabled: true,
        priority: 1,
    });
const subscription = await newSubscription();

/** Monitors events; returns { item, events } where events are { fieldName: value }. */
async function monitor(nodeId, fields, where, sub = subscription) {
    const events = [];
    const item = await sub.monitor(
        { nodeId, attributeId: AttributeIds.EventNotifier },
        { samplingInterval: 0, queueSize: 100, discardOldest: true, filter: constructEventFilter(fields, where) },
        TimestampsToReturn.Both
    );
    item.on("changed", (values) => {
        events.push(Object.fromEntries(fields.map((f, i) => [f, values[i].value])));
    });
    return { item, events };
}

// ---- where clauses
const severity = () =>
    new SimpleAttributeOperand({
        typeDefinitionId: "i=2041",
        browsePath: [{ name: "Severity" }],
        attributeId: AttributeIds.Value,
    });
const message = () =>
    new SimpleAttributeOperand({
        typeDefinitionId: "i=2041",
        browsePath: [{ name: "Message" }],
        attributeId: AttributeIds.Value,
    });
const lit = (dataType, value) => new LiteralOperand({ value: { dataType, value } });
const u16 = (v) => lit(DataType.UInt16, v);
const el = (index) => new ElementOperand({ index });
const elements = (...list) =>
    new ContentFilter({
        elements: list.map(
            ([op, ...filterOperands]) => new ContentFilterElement({ filterOperator: FilterOperator[op], filterOperands })
        ),
    });
const base = ["Message", "Severity", "SourceName", "EventType", `${ns}:Counter`];
const filters = [
    ["no filter", undefined, "alpha beta gamma"],
    ["GreaterThanOrEqual", elements(["GreaterThanOrEqual", severity(), u16(500)]), "beta gamma"],
    ["Between with Int32 literals", elements(["Between", severity(), lit(DataType.Int32, 50), lit(DataType.Int32, 600)]), "alpha beta"],
    ["InList", elements(["InList", severity(), u16(100), u16(900)]), "alpha gamma"],
    ["Like", elements(["Like", message(), lit(DataType.String, "%[mt]a%")]), "beta gamma"],
    [
        "And, Not, element operands",
        elements(["And", el(1), el(2)], ["GreaterThan", severity(), u16(200)], ["Not", el(3)], ["Equals", severity(), u16(900)]),
        "beta",
    ],
    ["OfType ConditionType", ofType("ConditionType"), ""],
];
const monitored = [];
for (const [name, where, expected] of filters) {
    const m = await monitor(id("Tank"), base, where);
    const status = m.item.statusCode;
    check(`create item: ${name}`, status.isGood(), status.toString());
    monitored.push([name, m, expected]);
}
for (const [m, s] of [["alpha", 100], ["beta", 600], ["gamma", 900]]) {
    const r = await emit(m, s);
    check(`emit ${m}`, r.statusCode.isGood(), r.statusCode.toString());
}
await until(() => monitored[0][1].events.length === 3);
await sleep(300);
for (const [name, m, expected] of monitored) {
    const got = m.events.map((e) => e.Message.text).join(" ");
    check(`where clause: ${name}`, got === expected, `got "${got}"`);
}
const custom = monitored[0][1].events.map((e) => e[`${ns}:Counter`]).join(" ");
check("custom field", custom === "1 2 3", custom);
for (const [, m] of monitored) await m.item.terminate();

// ---- invalid filter
const bad = await subscription.monitor(
    { nodeId: "i=2253", attributeId: AttributeIds.EventNotifier },
    { samplingInterval: 0, queueSize: 10, filter: constructEventFilter(["Message"], elements(["Not", el(0)])) },
    TimestampsToReturn.Both
).then((i) => i.statusCode, (e) => e.message);
check("cyclic where clause refused", /BadEventFilterInvalid/.test(String(bad)), String(bad));

// ---- limit alarm lifecycle
const fields = [
    "EventId", "EventType", "Message", "Severity", "ConditionId", "ConditionName", "Retain",
    "ActiveState", "ActiveState.Id", "AckedState.Id", "ConfirmedState.Id", "LimitState.CurrentState",
    "ShelvingState.CurrentState", "Comment",
];
const { events } = await monitor("i=2253", fields, ofType("AlarmConditionType"));
const wait = async (f) => {
    const i = await until(() => events.findIndex((e) => String(e.ConditionId) === alarm && f(e)) + 1);
    return i ? events.splice(0, i).at(-1) : undefined;
};
await setLevel(85);
const high = await wait((e) => e["ActiveState.Id"]);
check("alarm active", high && !high["AckedState.Id"] && high.Retain, JSON.stringify(high));
check("limit state High", high?.["LimitState.CurrentState"].text === "High", high?.["LimitState.CurrentState"]);
await setLevel(95);
const highHigh = await wait((e) => e["LimitState.CurrentState"].text === "HighHigh");
check("limit state HighHigh, severity", highHigh?.Severity === 900, highHigh?.Severity);

const ack = (eventId, comment) => session.acknowledgeCondition(alarm, eventId, comment);
let s = await ack(Buffer.from("unknown"), "?");
check("acknowledge: unknown EventId", s === StatusCodes.BadEventIdUnknown, s.toString());
s = await ack(highHigh.EventId, "seen by node-opcua");
check("acknowledge", s.isGood(), s.toString());
const acked = await wait((e) => e["AckedState.Id"]);
check("acked event", acked?.Comment.text === "seen by node-opcua" && !acked["ConfirmedState.Id"], JSON.stringify(acked));
s = await ack(highHigh.EventId, "again");
check("acknowledge: already acknowledged", s === StatusCodes.BadConditionBranchAlreadyAcked, s.toString());
s = await session.addCommentCondition(alarm, acked.EventId, "a comment");
check("add comment", s.isGood(), s.toString());
check("comment event", !!(await wait((e) => e.Comment.text === "a comment")), "no event");
s = await session.confirmCondition(alarm, acked.EventId, "done");
check("confirm", s.isGood(), s.toString());
check("confirmed event", !!(await wait((e) => e["ConfirmedState.Id"])), "no event");

// ---- shelving, enable / disable
const state = (await session.translateBrowsePath({
    startingNode: alarm,
    relativePath: { elements: [{ referenceTypeId: "i=33", isInverse: false, includeSubtypes: true, targetName: "ShelvingState" }] },
})).targets[0].targetId;
let r = await call(state, "i=2949", [{ dataType: DataType.Double, value: 60000 }]);
check("timed shelve", r.statusCode.isGood(), r.statusCode.toString());
check("shelved event", !!(await wait((e) => e["ShelvingState.CurrentState"].text === "Timed Shelved")), "no event");
r = await call(state, "i=2947");
check("unshelve", r.statusCode.isGood(), r.statusCode.toString());
check("unshelved event", !!(await wait((e) => e["ShelvingState.CurrentState"].text === "Unshelved")), "no event");
r = await call(alarm, "i=9027");
check("enable: already enabled", r.statusCode === StatusCodes.BadConditionAlreadyEnabled, r.statusCode.toString());

// ---- refresh: only the requesting subscription
events.length = 0;
const other = await newSubscription();
const fresh = await monitor("i=2253", ["EventType", "ConditionId"], undefined, other);
s = await callConditionRefresh(session, other.subscriptionId);
check("condition refresh", s.isGood(), s.toString());
await until(() => fresh.events.some((e) => e.EventType.toString() === "ns=0;i=2788"));
const types = fresh.events.map((e) => e.EventType.toString());
check(
    "refresh events",
    types[0] === "ns=0;i=2787" && types.at(-1) === "ns=0;i=2788" && fresh.events.some((e) => String(e.ConditionId) === alarm),
    types.join(" ")
);
check("refresh is private", events.length === 0, JSON.stringify(events));
await other.terminate();

// ---- node-opcua alarm tools
const active = await findActiveConditions(session);
check("findActiveConditions", active.some((c) => String(c.conditionId.value) === alarm), `${active.length} conditions`);
await acknowledgeAllConditions(session, "acknowledged by the tool");
const list = await installAlarmMonitoring(session);
const known = () => [...list.alarms()];
await until(() => known().filter((a) => a.fields.ackedState.id.value).length === 2);
const found = known().map((a) => `${a.conditionId} acked=${a.fields.ackedState.id.value}`);
check("installAlarmMonitoring", found.length === 2 && found.every((a) => a.endsWith("acked=true")), found.join(", "));
await uninstallAlarmMonitoring(session);

await setLevel(50);
const normal = await wait((e) => e["ActiveState.Id"] === false);
check("alarm inactive", normal?.Retain === false && resolveNodeId(alarm).toString() === String(normal.ConditionId), JSON.stringify(normal));

await subscription.terminate();
await session.close();
await client.disconnect();
console.log(failed === 0 ? "ALL PASSED" : `${failed} FAILED`);
process.exit(failed === 0 ? 0 : 1);
