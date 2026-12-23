// node-opcua client -> opcua-rs `model_server` example: ECC channels and user tokens, node
// management, roles, access restrictions, diagnostics, custom structures.
//
//   node client_model.mjs <url> <password>
//
// One line per check, "PASS <name> -- <details>" / "FAIL ...", exit code 1 on failure.
import path from "node:path";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const opcua = require("node-opcua");
// structures that the main package does not export
const { IdentityMappingRuleType, VariableAttributes } = createRequire(require.resolve("node-opcua"))("node-opcua-types");
const {
    OPCUAClient, OPCUACertificateManager, MessageSecurityMode, SecurityPolicy, UserTokenType, AttributeIds,
    DataType, AddNodesRequest, AddReferencesRequest, DeleteNodesRequest, DeleteReferencesRequest, NodeClass,
    resolveNodeId, makeBrowsePath, StatusCodes, ExtensionObject, Variant,
} = opcua;

const [url, password] = process.argv.slice(2);
const results = [];
function check(name, ok, details = "") {
    results.push(ok);
    console.log(`${ok ? "PASS" : "FAIL"} ${name} -- ${details}`);
}

const certificateManager = new OPCUACertificateManager({
    automaticallyAcceptUnknownCertificate: true,
    rootFolder: process.env.PKI_CLIENT_DIR || path.resolve("pki-client"),
});
const user = (userName) => ({ type: UserTokenType.UserName, userName, password });
const anonymous = { type: UserTokenType.Anonymous };
const { None: NONE, Sign: SIGN, SignAndEncrypt: ENCRYPT } = MessageSecurityMode;

async function withSession(policy, mode, identity, fn) {
    const client = OPCUAClient.create({
        applicationName: "node-opcua model client",
        clientCertificateManager: certificateManager,
        securityPolicy: policy,
        securityMode: mode,
        endpointMustExist: false,
        connectionStrategy: { maxRetry: 0, initialDelay: 100 },
    });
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

async function scenario(name, fn) {
    try {
        await fn();
    } catch (e) {
        check(`${name}: exception`, false, e.message.split("\n")[0]);
    }
}

const status = async (session, nodeId, attributeId = AttributeIds.Value) =>
    (await session.read({ nodeId, attributeId })).statusCode.name;
const transact = (session, request) => new Promise((resolve, reject) =>
    session.performMessageTransaction(request, (err, r) => (err ? reject(err) : resolve(r))));

for (const mode of [SIGN, ENCRYPT]) {
    const label = `ECC_nistP256/${MessageSecurityMode[mode]}`;
    for (const [who, identity] of [["anonymous", anonymous], ["user name", user("user1")]]) {
        await scenario(`${label} ${who}`, () => withSession(SecurityPolicy.ECC_nistP256, mode, identity, async (s) => {
            check(`${label} ${who}: read ServerStatus`, (await status(s, "i=2256")) === "Good");
        }));
    }
    await scenario(`${label} wrong password`, async () => {
        const bad = { ...user("user1"), password: "wrong" };
        let error = "accepted";
        try {
            await withSession(SecurityPolicy.ECC_nistP256, mode, bad, async () => {});
        } catch (e) {
            error = e.message.split("\n")[0];
        }
        check(`${label} wrong password: refused`, /BadUserAccessDenied/.test(error), error);
    });
}

const ns = await withSession(SecurityPolicy.None, NONE, anonymous, async (s) =>
    (await s.readNamespaceArray()).indexOf("urn:opcua-rs:model"));

await scenario("roles", async () => {
    const node = `ns=${ns};s=OperatorOnly`;
    for (const [who, identity, expected] of [["anonymous", anonymous, "BadUserAccessDenied"],
        ["user1", user("user1"), "BadUserAccessDenied"], ["operator", user("operator"), "Good"]]) {
        await withSession(SecurityPolicy.Basic256Sha256, ENCRYPT, identity, async (s) => {
            const got = await status(s, node);
            check(`roles: ${who} reads OperatorOnly`, got === expected, got);
            const t = await s.translateBrowsePath(makeBrowsePath("ObjectsFolder", `/${ns}:OperatorOnly`));
            const path = expected === "Good" ? "Good" : "BadNoMatch";
            check(`roles: ${who} translates its browse path`, t.statusCode.name === path, t.statusCode.name);
        });
    }
    await withSession(SecurityPolicy.Basic256Sha256, ENCRYPT, user("operator"), async (s) => {
        const r = await s.read({ nodeId: node, attributeId: AttributeIds.UserRolePermissions });
        check("roles: operator UserRolePermissions", r.value.value?.length === 1, r.value.value?.[0]?.roleId?.toString());
    });
    // AddIdentity by the administrator applies to a session already open
    await withSession(SecurityPolicy.Basic256Sha256, ENCRYPT, user("user1"), (s) =>
        withSession(SecurityPolicy.Basic256Sha256, ENCRYPT, user("admin"), async (admin) => {
            const call = (session, methodId) => session.call({
                objectId: resolveNodeId("WellKnownRole_Operator"), methodId,
                inputArguments: [new Variant({
                    dataType: DataType.ExtensionObject,
                    value: new IdentityMappingRuleType({ criteria: "user1", criteriaType: 1 }),
                })],
            });
            const [add, remove] = [resolveNodeId("RoleType_AddIdentity"), resolveNodeId("RoleType_RemoveIdentity")];
            const refused = (await call(s, add)).statusCode.name;
            check("roles: AddIdentity by user1", refused === "BadUserAccessDenied", refused);
            const added = (await call(admin, add)).statusCode.name;
            const after = await status(s, node);
            check("roles: AddIdentity by admin", added === "Good" && after === "Good", `${added}, user1 reads ${after}`);
            const removed = (await call(admin, remove)).statusCode.name;
            const last = await status(s, node);
            check("roles: RemoveIdentity", removed === "Good" && last === "BadUserAccessDenied", `${removed}, user1 reads ${last}`);
        }));
});

await scenario("access restrictions", async () => {
    for (const [label, policy, mode, expected] of [["None", SecurityPolicy.None, NONE, "BadSecurityModeInsufficient"],
        ["ECC Sign", SecurityPolicy.ECC_nistP256, SIGN, "BadSecurityModeInsufficient"],
        ["SignAndEncrypt", SecurityPolicy.Basic256Sha256, ENCRYPT, "Good"]]) {
        const got = await withSession(policy, mode, anonymous, (s) => status(s, `ns=${ns};s=EncryptedOnly`));
        check(`access restrictions: EncryptedOnly over ${label}`, got === expected, got);
    }
});

await scenario("node management", async () => {
    const newId = `ns=${ns};s=Tank`;
    const add = () => new AddNodesRequest({
        nodesToAdd: [{
            parentNodeId: resolveNodeId("ObjectsFolder"), referenceTypeId: resolveNodeId("Organizes"),
            requestedNewNodeId: resolveNodeId(newId), browseName: { namespaceIndex: ns, name: "Tank" },
            nodeClass: NodeClass.Variable, typeDefinition: resolveNodeId("BaseDataVariableType"),
            nodeAttributes: new VariableAttributes({
                specifiedAttributes: 0x3fffff, displayName: "Tank", description: "level",
                value: { dataType: DataType.Double, value: 12.5 }, dataType: resolveNodeId("Double"), valueRank: -1,
                accessLevel: 3, userAccessLevel: 3, minimumSamplingInterval: 0, historizing: false,
            }),
        }],
    });
    await withSession(SecurityPolicy.Basic256Sha256, ENCRYPT, user("user1"), async (s) => {
        const r = (await transact(s, add())).results[0].statusCode.name;
        check("node management: AddNodes by user1", r === "BadUserAccessDenied", r);
    });
    await withSession(SecurityPolicy.Basic256Sha256, ENCRYPT, user("engineer"), async (s) => {
        const added = (await transact(s, add())).results[0];
        const v = await s.read({ nodeId: newId, attributeId: AttributeIds.Value });
        check("node management: AddNodes by engineer", added.statusCode.name === "Good" && v.value.value === 12.5,
            `${added.statusCode.name} ${added.addedNodeId} value ${v.value.value}`);
        const reference = {
            sourceNodeId: resolveNodeId("Server"), referenceTypeId: resolveNodeId("Organizes"), isForward: true,
            targetNodeId: resolveNodeId(newId),
        };
        const refs = (await transact(s, new AddReferencesRequest({
            referencesToAdd: [{ ...reference, targetServerUri: null, targetNodeClass: NodeClass.Variable }],
        }))).results[0].name;
        check("node management: AddReferences", refs === "Good", refs);
        const del = (await transact(s, new DeleteReferencesRequest({
            referencesToDelete: [{ ...reference, deleteBidirectional: true }],
        }))).results[0].name;
        check("node management: DeleteReferences", del === "Good", del);
        const gone = (await transact(s, new DeleteNodesRequest({
            nodesToDelete: [{ nodeId: resolveNodeId(newId), deleteTargetReferences: true }],
        }))).results[0].name;
        const after = await status(s, newId);
        check("node management: DeleteNodes", gone === "Good" && after === "BadNodeIdUnknown", `${gone}, then ${after}`);
        const ns0 = (await transact(s, new DeleteNodesRequest({
            nodesToDelete: [{ nodeId: resolveNodeId("Server"), deleteTargetReferences: true }],
        }))).results[0].name;
        check("node management: Server cannot be deleted", ns0 === "BadUserAccessDenied", ns0);
    });
});

await scenario("diagnostics", async () => {
    const [array, security, subs] = ["i=3707", "i=3708", "i=2290"];
    await withSession(SecurityPolicy.Basic256Sha256, ENCRYPT, user("user1"), async (s) => {
        const got = [await status(s, array), await status(s, security), await status(s, subs)];
        check("diagnostics: refused to user1", got.every((g) => g === "BadUserAccessDenied"), got.join(", "));
    });
    await withSession(SecurityPolicy.None, NONE, user("admin"), async (s) => {
        const got = await status(s, security);
        check("diagnostics: security array over None", got === "BadSecurityModeInsufficient", got);
    });
    await withSession(SecurityPolicy.Basic256Sha256, ENCRYPT, user("admin"), async (s) => {
        await status(s, "i=2258");
        const d = (await s.read({ nodeId: array, attributeId: AttributeIds.Value })).value.value;
        const mine = d?.find((x) => x.sessionId.toString() === s.sessionId.toString());
        check("diagnostics: SessionDiagnosticsArray", mine?.clientDescription?.applicationName?.text === "node-opcua model client"
            && mine.readCount.totalCount >= 1, `${d?.length} session(s), readCount ${mine?.readCount?.totalCount}`);
        const sec = (await s.read({ nodeId: security, attributeId: AttributeIds.Value })).value.value;
        const me = sec?.find((x) => x.sessionId.toString() === s.sessionId.toString());
        check("diagnostics: SessionSecurityDiagnosticsArray", me?.clientUserIdOfSession === "admin"
            && me.securityMode === ENCRYPT && me.clientCertificate.length > 0, `${me?.clientUserIdOfSession} ${me?.authenticationMechanism}`);
        await s.createSubscription2({ requestedPublishingInterval: 100, publishingEnabled: true });
        const sd = (await s.read({ nodeId: subs, attributeId: AttributeIds.Value })).value.value;
        check("diagnostics: SubscriptionDiagnosticsArray", sd?.length === 1 && sd[0].sessionId.toString() === s.sessionId.toString(),
            `${sd?.length} subscription(s)`);
        // the object of the session, browsed from its NodeId
        const children = (await s.browse(s.sessionId)).references.map((r) => r.browseName.name).sort();
        check("diagnostics: session object", children.join() === "SessionDiagnostics,SessionSecurityDiagnostics,SubscriptionDiagnosticsArray",
            children.join());
    });
});

await scenario("custom structures", async () => {
    await withSession(SecurityPolicy.None, NONE, anonymous, async (s) => {
        const node = `ns=${ns};s=Origin`;
        const p = await s.constructExtensionObject(resolveNodeId(`ns=${ns};i=1`), { x: 1.5, y: -2, label: "node" });
        const w = await s.write({
            nodeId: node, attributeId: AttributeIds.Value,
            value: { value: { dataType: DataType.ExtensionObject, value: p } },
        });
        const v = (await s.read({ nodeId: node, attributeId: AttributeIds.Value })).value.value;
        check("custom structures: write and read Point", w === StatusCodes.Good && v instanceof ExtensionObject
            && v.x === 1.5 && v.y === -2 && v.label === "node", `${w.name} x=${v?.x} y=${v?.y} label=${v?.label}`);
    });
});

const passed = results.filter(Boolean).length;
console.log(`${passed}/${results.length} checks passed`);
process.exit(passed === results.length ? 0 : 1);
