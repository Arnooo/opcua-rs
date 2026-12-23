// Files and push certificate management interop, both directions. Needs the `openssl` command (3.x).
//
//   cargo build -p opcua-rs --example files_server --example files_client   # repository root
//   node tests/interop/scenarios/files/run.mjs [node-client|rust-client]     # after npm ci
//
// * node-client: node_client.mjs (node-opcua) -> files_server (opcua-rs)
// * rust-client: files_client (opcua-rs) -> node_server.mjs (node-opcua)
//
// Environment: CARGO_TARGET_DIR (default <repo>/target), PROFILE (default debug).
// Exit code 0 only if every direction passed. Child processes are killed on exit.

import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "../../../..");
const target = path.resolve(repo, process.env.CARGO_TARGET_DIR || "target");
const exe = process.platform === "win32" ? ".exe" : "";
const example = (name) => path.join(target, process.env.PROFILE || "debug", "examples", name + exe);
const tmp = mkdtempSync(path.join(os.tmpdir(), "opcua-rs-files-"));
const children = new Set();
process.on("exit", () => {
    for (const c of children) c.kill("SIGKILL");
    rmSync(tmp, { recursive: true, force: true });
});
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => process.exit(130));

function start(cmd, args, env = {}, onLine = () => {}) {
    const c = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "inherit"] });
    children.add(c);
    c.on("exit", () => children.delete(c));
    c.on("error", (e) => console.log(`${cmd}: ${e.message}`));
    let buffer = "";
    c.stdout.setEncoding("utf8").on("data", (d) => {
        buffer += d;
        const lines = buffer.split("\n");
        buffer = lines.pop();
        for (const l of lines) {
            console.log(`  ${l}`);
            onLine(l);
        }
    });
    return c;
}

function freePort() {
    return new Promise((resolve) => {
        const s = net.createServer().listen(0, "127.0.0.1", () => {
            const { port } = s.address();
            s.close(() => resolve(port));
        });
    });
}

const timeout = (ms, what) => new Promise((_, reject) => setTimeout(() => reject(new Error(`${what}: timeout`)), ms).unref());

/** Starts a server, runs a client against it; resolves to `true` when the client passes. */
async function run(startServer, startClient) {
    const port = await freePort();
    let server;
    const ready = new Promise((resolve, reject) => {
        server = startServer(port, (l) => l.startsWith("READY ") && resolve(l.slice(6).trim()));
        server.on("exit", () => reject(new Error("the server stopped")));
    });
    try {
        const url = await Promise.race([ready, timeout(60_000, "server")]);
        const client = startClient(url);
        const code = new Promise((resolve) => client.on("exit", resolve));
        return (await Promise.race([code, timeout(120_000, "client")])) === 0;
    } catch (e) {
        console.log(`  ${e.message}`);
        return false;
    } finally {
        server.kill("SIGKILL");
    }
}

/** A folder with a test CA and its (empty) CRL. */
function caFolder(name) {
    const dir = path.join(tmp, name);
    mkdirSync(dir);
    const openssl = (...args) => execFileSync("openssl", args, { cwd: dir, stdio: "ignore" });
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "30",
        "-subj", "/CN=opcua-rs interop CA", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "basicConstraints=critical,CA:TRUE");
    writeFileSync(path.join(dir, "index.txt"), "");
    writeFileSync(path.join(dir, "ca.cnf"), "[ca]\ndefault_ca=x\n[x]\ndatabase=index.txt\ndefault_md=sha256\ndefault_crl_days=30\n");
    openssl("ca", "-gencrl", "-config", "ca.cnf", "-keyfile", "ca.key", "-cert", "ca.pem", "-out", "crl.pem");
    openssl("crl", "-in", "crl.pem", "-outform", "DER", "-out", "ca.crl");
    return dir;
}

const env = { FILES_PASSWORD: randomBytes(12).toString("hex") };

const directions = {
    "node-client": () => {
        const dir = caFolder("node-client");
        return run(
            (port, onLine) => start(example("files_server"), [String(port), dir], env, onLine),
            (url) => start(process.execPath, [path.join(here, "node_client.mjs"), url, dir], env)
        );
    },
    "rust-client": () => {
        const dir = caFolder("rust-client");
        return run(
            (port, onLine) => start(process.execPath, [path.join(here, "node_server.mjs"), String(port), dir], env, onLine),
            (url) => start(example("files_client"), [url, dir], env)
        );
    },
};

const only = process.argv[2];
let ok = true;
for (const [name, f] of Object.entries(directions)) {
    if (only && only !== name) continue;
    console.log(`[files] ${name}`);
    const passed = await f();
    console.log(`[files] ${name}: ${passed ? "PASS" : "FAIL"}`);
    ok &&= passed;
}
process.exit(ok ? 0 : 1);
