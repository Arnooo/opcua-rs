// Events and alarms interop, both directions.
//
//   cargo build -p opcua-rs --example alarms_server --example alarms_client   # repository root
//   node tests/interop/scenarios/events/run.mjs [node-client|rust-client]     # after npm ci
//
// * node-client: node_client.mjs (node-opcua) -> alarms_server (opcua-rs)
// * rust-client: alarms_client (opcua-rs) -> node_server.mjs (node-opcua)
//
// Environment: CARGO_TARGET_DIR (default <repo>/target), PROFILE (default debug).
// Exit code 0 only if every direction passed. Child processes are killed on exit.

import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "../../../..");
const target = path.resolve(repo, process.env.CARGO_TARGET_DIR || "target");
const exe = process.platform === "win32" ? ".exe" : "";
const example = (name) => path.join(target, process.env.PROFILE || "debug", "examples", name + exe);
const tmp = mkdtempSync(path.join(os.tmpdir(), "opcua-rs-events-"));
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

const directions = {
    "node-client": () =>
        run(
            (port, onLine) => start(example("alarms_server"), [String(port)], {}, onLine),
            (url) => start(process.execPath, [path.join(here, "node_client.mjs"), url])
        ),
    "rust-client": () =>
        run(
            (port, onLine) =>
                start(process.execPath, [path.join(here, "node_server.mjs")], { PORT: String(port), PKI_DIR: path.join(tmp, "pki") }, onLine),
            (url) => start(example("alarms_client"), [url])
        ),
};

const only = process.argv[2];
let ok = true;
for (const [name, f] of Object.entries(directions)) {
    if (only && only !== name) continue;
    console.log(`[events] ${name}`);
    const passed = await f();
    console.log(`[events] ${name}: ${passed ? "PASS" : "FAIL"}`);
    ok &&= passed;
}
process.exit(ok ? 0 : 1);
