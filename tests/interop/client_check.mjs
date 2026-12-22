// node-opcua OPCUAClient driving the opcua-rs `simple_server` example.
//
//   node client_check.mjs <url> <user1 password> [--no-anonymous]
//
// Prints one line per check: "PASS <name> -- <details>" / "FAIL <name> -- <error>", then a
// summary; exit code 1 when a scenario fails. The server must run with `--accept-any`
// (or trust the client certificate of the client PKI) and, unless --no-anonymous is given,
// with `--anonymous`. The client PKI is `$PKI_CLIENT_DIR`, default `./pki-client` next to
// this script.
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
const opcua = createRequire(import.meta.url)("node-opcua");

const {
    OPCUAClient, MessageSecurityMode, SecurityPolicy, AttributeIds, DataType, ClientSubscription,
    ClientMonitoredItem, TimestampsToReturn, UserTokenType, OPCUACertificateManager, StatusCodes,
    BrowseDirection, NodeClass, makeBrowsePath, resolveNodeId,
} = opcua;

const here = path.dirname(fileURLToPath(import.meta.url));
const url = process.argv[2] || "opc.tcp://localhost:4840/UA/SimpleServer";
const password = process.argv[3] || process.env.OPCUA_USER1_PASSWORD || "";
const anonymousAllowed = !process.argv.includes("--no-anonymous");
const NS_URI = "urn:opcua-rs:simple-server";

const results = [];
function record(name, ok, details) {
    results.push({ name, ok, details });
    console.log(`${ok ? "PASS" : "FAIL"} ${name} -- ${details ?? ""}`);
}

const certificateManager = new OPCUACertificateManager({
    automaticallyAcceptUnknownCertificate: true,
    rootFolder: process.env.PKI_CLIENT_DIR || path.join(here, "pki-client"),
});

function makeClient(securityPolicy, securityMode) {
    return OPCUAClient.create({
        applicationName: "node-opcua interop client",
        clientCertificateManager: certificateManager,
        securityPolicy,
        securityMode,
        endpointMustExist: false,
        connectionStrategy: { maxRetry: 0, initialDelay: 100 },
        requestedSessionTimeout: 60000,
    });
}

async function withSession(securityPolicy, securityMode, identity, fn) {
    const client = makeClient(securityPolicy, securityMode);
    await client.connect(url);
    try {
        const session = await client.createSession(identity);
        try {
            return await fn(session, client);
        } finally {
            await session.close();
        }
    } finally {
        await client.disconnect();
    }
}

const user1 = { type: UserTokenType.UserName, userName: "user1", password };
const anonymous = { type: UserTokenType.Anonymous };

async function findDevice(session) {
    const ns = (await session.readNamespaceArray()).indexOf(NS_URI);
    if (ns < 0) throw new Error("namespace not found");
    const objects = await session.browse("ns=0;i=85");
    const device = objects.references.find((r) => r.browseName.name === "MyDevice" && r.browseName.namespaceIndex === ns);
    if (!device) throw new Error("MyDevice not found under Objects");
    const children = await session.browse(device.nodeId);
    const byName = Object.fromEntries(children.references.map((r) => [r.browseName.name, r.nodeId]));
    for (const n of ["Counter", "SetPoint", "Tags", "Uptime", "Add"]) if (!byName[n]) throw new Error(`${n} not found`);
    return { ns, device: device.nodeId, ...byName };
}

async function basicChecks(label, session) {
    const d = await findDevice(session);
    record(`${label}: browse Objects -> MyDevice`, true, `ns=${d.ns}`);

    const values = await session.read([
        { nodeId: d.Counter, attributeId: AttributeIds.Value },
        { nodeId: d.SetPoint, attributeId: AttributeIds.Value },
        { nodeId: d.Tags, attributeId: AttributeIds.Value },
    ]);
    const ok = values.every((v) => v.statusCode.isGood());
    record(`${label}: read variables`, ok,
        `Counter=${values[0].value.value} SetPoint=${values[1].value.value} Tags=${JSON.stringify(values[2].value.value)}`);

    const sp = 10 + Math.round(Math.random() * 100);
    const ws = await session.write({
        nodeId: d.SetPoint, attributeId: AttributeIds.Value,
        value: { value: { dataType: DataType.Double, value: sp } },
    });
    const back = await session.read({ nodeId: d.SetPoint, attributeId: AttributeIds.Value });
    record(`${label}: write SetPoint`, ws.isGood() && back.value.value === sp, `${ws.name} read back ${back.value.value}`);
    const bad = await session.write({
        nodeId: d.SetPoint, attributeId: AttributeIds.Value,
        value: { value: { dataType: DataType.String, value: "x" } },
    });
    record(`${label}: write wrong type`, bad.name === "BadTypeMismatch", bad.name);
    const ro = await session.write({
        nodeId: d.Counter, attributeId: AttributeIds.Value,
        value: { value: { dataType: DataType.UInt32, value: 1 } },
    });
    record(`${label}: write read-only`, ro.name === "BadNotWritable" || ro.name === "BadUserAccessDenied", ro.name);

    const call = await session.call({
        objectId: d.device, methodId: d.Add,
        inputArguments: [{ dataType: DataType.Double, value: 2.5 }, { dataType: DataType.Double, value: 4 }],
    });
    record(`${label}: call Add(2.5, 4)`, call.statusCode.isGood() && call.outputArguments[0].value === 6.5,
        `${call.statusCode.name} -> ${call.outputArguments?.[0]?.value}`);
    const callBad = await session.call({
        objectId: d.device, methodId: d.Add,
        inputArguments: [{ dataType: DataType.Double, value: 2.5 }, { dataType: DataType.String, value: "x" }],
    });
    record(`${label}: call Add with a String`, callBad.statusCode.name === "BadInvalidArgument",
        `${callBad.statusCode.name} [${(callBad.inputArgumentResults || []).map((s) => s.name)}]`);
    const callMissing = await session.call({
        objectId: d.device, methodId: d.Add, inputArguments: [{ dataType: DataType.Double, value: 1 }],
    });
    record(`${label}: call Add with 1 argument`, callMissing.statusCode.name === "BadArgumentsMissing",
        callMissing.statusCode.name);

    const status = await session.read({ nodeId: "ns=0;i=2256", attributeId: AttributeIds.Value });
    const st = status.value.value;
    record(`${label}: read ServerStatus`, status.statusCode.isGood() && st && st.state !== undefined,
        `state=${st?.state} currentTime=${st?.currentTime?.toISOString?.()} product=${st?.buildInfo?.productName}`);
    const t = await session.read({ nodeId: "ns=0;i=2258", attributeId: AttributeIds.Value });
    record(`${label}: read CurrentTime`, t.statusCode.isGood() && Math.abs(t.value.value - Date.now()) < 5000,
        t.value.value?.toISOString?.());

    const tr = await session.translateBrowsePath(makeBrowsePath("RootFolder", `/Objects/${d.ns}:MyDevice.${d.ns}:Counter`));
    record(`${label}: translateBrowsePath`, tr.statusCode.isGood() && tr.targets[0].targetId.toString() === d.Counter.toString(),
        `${tr.statusCode.name} ${tr.targets?.[0]?.targetId?.toString()}`);
    return d;
}

async function subscriptionCheck(label, session, d) {
    const sub = ClientSubscription.create(session, {
        requestedPublishingInterval: 200,
        requestedLifetimeCount: 100,
        requestedMaxKeepAliveCount: 10,
        maxNotificationsPerPublish: 100,
        publishingEnabled: true,
        priority: 10,
    });
    await new Promise((resolve, reject) => {
        sub.once("started", resolve);
        sub.once("internal_error", reject);
    });
    const values = [];
    const item = ClientMonitoredItem.create(sub, { nodeId: d.Counter, attributeId: AttributeIds.Value },
        { samplingInterval: 100, discardOldest: true, queueSize: 10 }, TimestampsToReturn.Both);
    item.on("changed", (dv) => values.push(dv.value.value));
    const setPoint = [];
    const item2 = ClientMonitoredItem.create(sub, { nodeId: d.SetPoint, attributeId: AttributeIds.Value },
        { samplingInterval: 0, discardOldest: true, queueSize: 10 }, TimestampsToReturn.Both);
    item2.on("changed", (dv) => setPoint.push(dv.value.value));
    const uptime = [];
    const item3 = ClientMonitoredItem.create(sub, { nodeId: d.Uptime, attributeId: AttributeIds.Value },
        { samplingInterval: 250, discardOldest: true, queueSize: 1 }, TimestampsToReturn.Both);
    item3.on("changed", (dv) => uptime.push(dv.value.value));
    let keepAlives = 0;
    sub.on("keepalive", () => keepAlives++);
    await new Promise((r) => setTimeout(r, 500));
    for (const v of [1.5, 2.5, 3.5]) {
        await session.write({ nodeId: d.SetPoint, attributeId: AttributeIds.Value, value: { value: { dataType: DataType.Double, value: v } } });
        await new Promise((r) => setTimeout(r, 300));
    }
    const t0 = Date.now();
    while (values.length < 6 && Date.now() - t0 < 10000) await new Promise((r) => setTimeout(r, 200));
    const increasing = values.every((v, i) => i === 0 || v > values[i - 1]);
    record(`${label}: subscription Counter >= 5 changes`, values.length >= 6 && increasing, `[${values.join(",")}]`);
    record(`${label}: subscription SetPoint writes`, setPoint.slice(-3).join(",") === "1.5,2.5,3.5", `[${setPoint.join(",")}]`);
    record(`${label}: subscription bound getter (sampled)`, uptime.length >= 3, `${uptime.length} samples`);
    await sub.terminate();
    return keepAlives;
}

async function keepAliveCheck(label, session) {
    const sub = ClientSubscription.create(session, {
        requestedPublishingInterval: 100, requestedLifetimeCount: 60, requestedMaxKeepAliveCount: 3,
        maxNotificationsPerPublish: 10, publishingEnabled: true, priority: 1,
    });
    let keepAlives = 0;
    sub.on("keepalive", () => keepAlives++);
    await new Promise((resolve) => sub.once("started", resolve));
    await new Promise((r) => setTimeout(r, 1500));
    await sub.terminate();
    record(`${label}: keep-alive on idle subscription`, keepAlives >= 2, `${keepAlives} keep-alives in 1.5 s`);
}

async function crawl(label, session) {
    const seen = new Set();
    const queue = [resolveNodeId("RootFolder")];
    seen.add(queue[0].toString());
    let references = 0, browseNext = 0;
    const variables = [];
    session.requestedMaxReferencesPerNode = 20;
    while (queue.length && seen.size < 1500) {
        const batch = queue.splice(0, 50);
        const res = await session.browse(batch.map((nodeId) => ({
            nodeId, browseDirection: BrowseDirection.Forward, referenceTypeId: "HierarchicalReferences",
            includeSubtypes: true, nodeClassMask: 0, resultMask: 63,
        })));
        for (let r of res) {
            if (!r.statusCode.isGood()) throw new Error(`browse: ${r.statusCode.name}`);
            let refs = [...(r.references || [])];
            while (r.continuationPoint && r.continuationPoint.length) {
                const [n] = await session.browseNext([r.continuationPoint], false);
                browseNext++;
                if (!n.statusCode.isGood()) throw new Error(`browseNext: ${n.statusCode.name}`);
                refs.push(...(n.references || []));
                r = n;
            }
            for (const ref of refs) {
                references++;
                const id = ref.nodeId.toString();
                if (seen.has(id)) continue;
                seen.add(id);
                queue.push(ref.nodeId);
                if (ref.nodeClass === NodeClass.Variable) variables.push(ref.nodeId);
            }
        }
    }
    // read the value and a few attributes of every variable found
    let bad = 0, read = 0;
    const statuses = {};
    for (let i = 0; i < variables.length; i += 100) {
        const nodes = variables.slice(i, i + 100).flatMap((nodeId) => [
            { nodeId, attributeId: AttributeIds.Value },
            { nodeId, attributeId: AttributeIds.DataType },
            { nodeId, attributeId: AttributeIds.BrowseName },
        ]);
        const dvs = await session.read(nodes);
        for (const dv of dvs) {
            read++;
            if (!dv.statusCode.isGood()) {
                bad++;
                statuses[dv.statusCode.name] = (statuses[dv.statusCode.name] || 0) + 1;
            }
        }
    }
    record(`${label}: recursive browse from RootFolder`, seen.size > 300,
        `${seen.size} nodes, ${references} references, ${browseNext} BrowseNext, ${read} attributes read (${bad} not good: ${JSON.stringify(statuses)})`);

    // every reference (both directions, all types) and every attribute of every node found
    const all = [...seen].map((s) => resolveNodeId(s));
    let refsBoth = 0;
    for (let i = 0; i < all.length; i += 100) {
        const res = await session.browse(all.slice(i, i + 100).map((nodeId) => ({
            nodeId, browseDirection: BrowseDirection.Both, includeSubtypes: true, nodeClassMask: 0, resultMask: 63,
        })));
        for (let r of res) {
            if (!r.statusCode.isGood()) throw new Error(`browse both: ${r.statusCode.name}`);
            refsBoth += (r.references || []).length;
            while (r.continuationPoint && r.continuationPoint.length) {
                [r] = await session.browseNext([r.continuationPoint], false);
                refsBoth += (r.references || []).length;
            }
        }
    }
    const attrStatus = {};
    let attrs = 0;
    for (let i = 0; i < all.length; i += 20) {
        const nodes = all.slice(i, i + 20).flatMap((nodeId) =>
            Array.from({ length: 27 }, (_, k) => ({ nodeId, attributeId: k + 1 })));
        const dvs = await session.read(nodes);
        for (const dv of dvs) {
            attrs++;
            attrStatus[dv.statusCode.name] = (attrStatus[dv.statusCode.name] || 0) + 1;
        }
    }
    record(`${label}: all references and attributes of the crawled nodes`, attrs === all.length * 27,
        `${refsBoth} references (both directions), ${attrs} attributes: ${JSON.stringify(attrStatus)}`);
}

async function scenario(name, fn) {
    try {
        await fn();
    } catch (e) {
        record(name, false, e.message);
    }
}

async function expectFailure(name, securityPolicy, securityMode, identity, expected) {
    const client = makeClient(securityPolicy, securityMode);
    try {
        await client.connect(url);
        try {
            const s = await client.createSession(identity);
            await s.close();
            record(name, false, "session was accepted");
        } catch (e) {
            record(name, expected.test(e.message), e.message.split("\n")[0]);
        }
    } finally {
        await client.disconnect();
    }
}

(async () => {
    await scenario("GetEndpoints", async () => {
        const client = makeClient(SecurityPolicy.None, MessageSecurityMode.None);
        await client.connect(url);
        const eps = await client.getEndpoints();
        await client.disconnect();
        const desc = eps.map((e) => `${e.securityPolicyUri.split("#")[1]}/${MessageSecurityMode[e.securityMode]}` +
            `[${e.userIdentityTokens.map((t) => `${t.policyId}${t.securityPolicyUri ? "(" + t.securityPolicyUri.split("#")[1] + ")" : ""}`).join(",")}]`);
        record("GetEndpoints", eps.length === 2 && eps.every((e) => e.serverCertificate?.length > 0), desc.join(" "));
    });

    const matrix = [
        ["None", SecurityPolicy.None, MessageSecurityMode.None],
        ["Basic256Sha256/SignAndEncrypt", SecurityPolicy.Basic256Sha256, MessageSecurityMode.SignAndEncrypt],
    ];
    for (const [sec, policy, mode] of matrix) {
        const idents = anonymousAllowed ? [["anonymous", anonymous], ["user1", user1]] : [["user1", user1]];
        for (const [who, identity] of idents) {
            const label = `${sec} ${who}`;
            await scenario(label, () => withSession(policy, mode, identity, async (session) => {
                record(`${label}: session`, true, "");
                const d = await basicChecks(label, session);
                await subscriptionCheck(label, session, d);
                await keepAliveCheck(label, session);
                if (who === "user1" && policy === SecurityPolicy.None) await crawl(label, session);
            }));
        }
        await scenario(`${sec} wrong password`, () => expectFailure(`${sec} wrong password`, policy, mode,
            { type: UserTokenType.UserName, userName: "user1", password: "wrong" }, /BadUserAccessDenied/));
        if (!anonymousAllowed) {
            await scenario(`${sec} anonymous refused`, () => expectFailure(`${sec} anonymous refused`, policy, mode,
                // node-opcua refuses locally when no anonymous token policy is advertised
                anonymous, /BadIdentityToken|Cannot find ANONYMOUS user token policy/));
        }
    }
    const failed = results.filter((r) => !r.ok);
    console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
    process.exit(failed.length ? 1 : 0);
})().catch((e) => {
    console.error("FAILED", e);
    process.exit(1);
});
