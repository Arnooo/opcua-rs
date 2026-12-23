// node-opcua client (node-opcua-file-transfer, node-opcua-server-configuration) -> opcua-rs example
// `files_server`.
//
//   FILES_PASSWORD=... node node_client.mjs <url> <folder>
//
// One line per check, "PASS <name> -- <details>" / "FAIL ...", exit code 1 on failure.

import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const {
    OPCUAClient, OPCUACertificateManager, MessageSecurityMode, SecurityPolicy, UserTokenType, StatusCodes,
} = require("node-opcua");
const { ClientFile, OpenFileMode, readOPCUAFile } = require("node-opcua-file-transfer");
const { ClientPushCertificateManagement, TrustListMasks } = require("node-opcua-server-configuration");
const { convertPEMtoDER, makeSHA1Thumbprint } = require("node-opcua-crypto");

const [url, dir] = process.argv.slice(2);
const results = [];
function check(name, ok, details = "") {
    results.push(ok);
    console.log(`${ok ? "PASS" : "FAIL"} ${name} -- ${details}`);
}

const certificateManager = new OPCUACertificateManager({
    automaticallyAcceptUnknownCertificate: true,
    rootFolder: path.join(dir, "client-pki"),
});
await certificateManager.initialize();
const ca = convertPEMtoDER(readFileSync(path.join(dir, "ca.pem"), "utf8"));
const crl = readFileSync(path.join(dir, "ca.crl"));
await certificateManager.addIssuer(ca);
await certificateManager.addRevocationList(crl);

const { Sign: SIGN, SignAndEncrypt: ENCRYPT } = MessageSecurityMode;
async function connect(userName, securityMode = ENCRYPT) {
    const client = OPCUAClient.create({
        applicationName: "node-opcua files client",
        clientCertificateManager: certificateManager,
        securityPolicy: SecurityPolicy.Basic256Sha256,
        securityMode,
        endpointMustExist: false,
        connectionStrategy: { maxRetry: 3, initialDelay: 200, maxDelay: 1000 },
    });
    await client.connect(url);
    const session = await client.createSession({
        type: UserTokenType.UserName,
        userName,
        password: process.env.FILES_PASSWORD,
    });
    return { client, session, close: async () => { await session.close(); await client.disconnect(); } };
}

async function scenario(name, fn) {
    try {
        await fn();
    } catch (e) {
        check(`${name}: exception`, false, e.message.split("\n")[0]);
    }
}
const failure = async (promise) => {
    try {
        await promise;
        return "accepted";
    } catch (e) {
        return e.message.split("\n")[0];
    }
};

let { client, session, close } = await connect("admin");
const namespaces = await session.readNamespaceArray();
const node = (name) => `ns=${namespaces.indexOf("urn:opcua-rs:files")};s=${name}`;

for (const useGlobalMethod of [false, true]) {
    const label = `file${useGlobalMethod ? " (methods of the type)" : ""}`;
    await scenario(label, async () => {
        ClientFile.useGlobalMethod = useGlobalMethod;
        const file = new ClientFile(session, node("Recipe"));
        const data = randomBytes(25_000);
        await file.open(OpenFileMode.WriteEraseExisting);
        await file.write(data.subarray(0, 20_000));
        await file.write(data.subarray(20_000));
        const locked = await failure(new ClientFile(session, node("Recipe")).open(OpenFileMode.Read));
        check(`${label}: locked by the writer`, locked.includes("BadNotReadable"), locked);
        await file.close();
        check(`${label}: size`, (await file.size())[1] === 25_000, String(await file.size()));
        await file.open(OpenFileMode.Read);
        await file.setPosition(5_000);
        const part = await file.read(1_000);
        check(`${label}: setPosition, read`, part.equals(data.subarray(5_000, 6_000)), `${part.length} bytes`);
        check(`${label}: getPosition`, (await file.getPosition())[1] === 6_000, String(await file.getPosition()));
        check(`${label}: openCount`, (await file.openCount()) === 1);
        const refused = await failure(file.write(Buffer.from("x")));
        check(`${label}: write refused`, refused.includes("BadInvalidState"), refused);
        await file.close();
        const content = await readOPCUAFile(new ClientFile(session, node("Recipe")));
        check(`${label}: readOPCUAFile`, content.equals(data), `${content.length} bytes`);
        const bad = await failure(new ClientFile(session, node("Report")).open(OpenFileMode.Write));
        check(`${label}: read only file`, bad.includes("BadNotWritable"), bad);
    });
    ClientFile.useGlobalMethod = false;
}

await scenario("push", async () => {
    const push = new ClientPushCertificateManagement(session);
    const group = await push.getApplicationGroup();
    const types = (await group.getCertificateTypes()).map((n) => n.toString());
    check("push: certificate types", types.join() === "ns=0;i=12560", types.join());
    const formats = await push.getSupportedPrivateKeyFormats();
    check("push: private key formats", formats.join() === "PEM", formats.join());
    const rejected = await push.getRejectedList();
    check("push: rejected list", rejected.statusCode === StatusCodes.Good, rejected.statusCode.name);
    const certificates = await push.getCertificates("DefaultApplicationGroup");
    const before = certificates.certificates?.[0];
    check("push: getCertificates", Buffer.isBuffer(before), certificates.statusCode.name);

    // trust list
    const trustList = await group.getTrustList();
    const content = await trustList.readTrustedCertificateList();
    const trusted = content.trustedCertificates.length;
    check("push: read the trust list", trusted >= 1, `${trusted} trusted`);
    content.specifiedLists = TrustListMasks.IssuerCertificates | TrustListMasks.IssuerCrls;
    content.issuerCertificates = [ca];
    content.issuerCrls = [crl];
    const required = await trustList.writeTrustedCertificateList(content);
    check("push: write the trust list", required === true, `applyChangesRequired = ${required}`);
    const staged = await trustList.readTrustedCertificateListWithMasks(TrustListMasks.IssuerCertificates);
    check("push: not applied yet", (staged.issuerCertificates ?? []).length === 0);

    // new key, certificate signed by the CA of the staged trust list
    const csr = await push.createSigningRequest("DefaultApplicationGroup", push.constructor.rsaSha256ApplicationCertificateType, null, true, randomBytes(32));
    check("push: signing request", csr.statusCode === StatusCodes.Good, csr.statusCode.name);
    writeFileSync(path.join(dir, "server.csr"), csr.certificateSigningRequest);
    execFileSync("openssl", ["x509", "-req", "-inform", "DER", "-outform", "DER", "-days", "30", "-copy_extensions", "copyall",
        "-CAcreateserial", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-out", "server.crt"], { cwd: dir, stdio: "ignore" });
    const certificate = readFileSync(path.join(dir, "server.crt"));
    const type = push.constructor.rsaSha256ApplicationCertificateType;
    const wrong = await push.updateCertificate("DefaultApplicationGroup", type, ca, []);
    check("push: certificate of another key refused", wrong.statusCode.name.startsWith("Bad"), wrong.statusCode.name);
    const update = await push.updateCertificate("DefaultApplicationGroup", type, certificate, [ca]);
    check("push: updateCertificate", update.statusCode === StatusCodes.Good && update.applyChangesRequired, update.statusCode.name);

    const other = await connect("admin");
    const pending = await new ClientPushCertificateManagement(other.session).applyChanges();
    check("push: transaction of another session", pending === StatusCodes.BadSessionIdInvalid, pending.name);
    await other.close();

    const reconnected = new Promise((resolve) => client.once("connection_reestablished", () => resolve(true)));
    const applied = await push.applyChanges();
    check("push: applyChanges", applied === StatusCodes.Good, applied.name);
    const back = await Promise.race([reconnected, new Promise((r) => setTimeout(() => r(false), 20_000).unref())]);
    check("push: reconnected by node-opcua", back === true);
});
await failure(close());

await scenario("push: after the change", async () => {
    const certificate = readFileSync(path.join(dir, "server.crt"));
    ({ client, session, close } = await connect("admin"));
    const push = new ClientPushCertificateManagement(session);
    const now = (await push.getCertificates("DefaultApplicationGroup")).certificates?.[0];
    check("push: new certificate in use", now?.equals(certificate), "getCertificates");
    const trustList = await (await push.getApplicationGroup()).getTrustList();
    const list = async () => (await trustList.readTrustedCertificateListWithMasks(TrustListMasks.TrustedCertificates)).trustedCertificates;
    const count = (await list()).length;
    // the server certificate itself will do
    let status = await trustList.addCertificate(certificate, true);
    check("push: addCertificate", status === StatusCodes.Good && (await list()).length === count + 1, status.name);
    status = await trustList.addCertificate(certificate, false);
    check("push: addCertificate of an issuer refused", status === StatusCodes.BadCertificateInvalid, status.name);
    status = await trustList.removeCertificate(makeSHA1Thumbprint(certificate).toString("hex"), true);
    check("push: removeCertificate", status === StatusCodes.Good && (await list()).length === count, status.name);
    status = await trustList.removeCertificate("00".repeat(20), true);
    check("push: unknown certificate", status === StatusCodes.BadInvalidArgument, status.name);
    await close();
});

for (const [who, mode, expected] of [["operator", ENCRYPT, "BadUserAccessDenied"], ["admin", SIGN, "BadSecurityModeInsufficient"]]) {
    await scenario(`push: ${who}, ${MessageSecurityMode[mode]}`, async () => {
        const c = await connect(who, mode);
        const push = new ClientPushCertificateManagement(c.session);
        const statuses = [
            (await push.getRejectedList()).statusCode.name,
            (await push.applyChanges()).name,
            (await push.createSigningRequest("DefaultApplicationGroup", push.constructor.rsaSha256ApplicationCertificateType, "", false)).statusCode.name,
        ];
        check(`push: ${who}, ${MessageSecurityMode[mode]} refused`, statuses.every((s) => s === expected), statuses.join());
        await c.close();
    });
}

process.exit(results.length > 0 && results.every(Boolean) ? 0 : 1);
