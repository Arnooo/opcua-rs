// Historical access, opcua-rs <-> node-opcua: both clients read the same dataset from both
// servers; every value, timestamp and status is compared.
//
//   cargo build -p opcua-rs-server --example history_server
//   cargo build -p opcua-rs-client --example history_client
//   cd tests/interop && npm ci && node scenarios/history/run.mjs
//
// Environment: PROFILE (debug, default, or release), CARGO_TARGET_DIR, VERBOSE=1 (all lines),
// NODE_OPCUA_DIR (folder holding a node_modules with node-opcua, when not tests/interop).
// Exit code 0 when the only differences are the ones listed in EXPECTED.

import { spawn } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "../../../..");
const examples = path.join(process.env.CARGO_TARGET_DIR ?? path.join(repo, "target"),
    process.env.PROFILE ?? "debug", "examples");
const tmp = mkdtempSync(path.join(os.tmpdir(), "opcua-rs-history-"));
const children = new Set();
process.on("exit", () => {
    for (const c of children) c.kill("SIGKILL");
    rmSync(tmp, { recursive: true, force: true });
});
setTimeout(() => {
    console.error("timeout");
    process.exit(1);
}, 180_000).unref();

// ES modules are resolved from the folder of the script: run copies next to NODE_OPCUA_DIR
let scripts = here;
if (process.env.NODE_OPCUA_DIR) {
    scripts = mkdtempSync(path.join(path.resolve(process.env.NODE_OPCUA_DIR), "history-"));
    for (const f of ["server.mjs", "client.mjs"]) cpSync(path.join(here, f), path.join(scripts, f));
    process.on("exit", () => rmSync(scripts, { recursive: true, force: true }));
}

const NO_AGGREGATE = "aggregate not implemented by node-opcua";
const NO_UPDATE = "HistoryUpdate not implemented by the node-opcua server";
const RAW_BIT = "node-opcua sets Raw as soon as the first value is at the start time";
/**
 * Differences between the servers explained by node-opcua 2.197.1 (see docs/API-history.md):
 * reason, and maximum number of different lines, or "bits" when only the historian bits differ.
 */
const EXPECTED = {
    "raw-backwards": ["node-opcua includes the end time", 2],
    "raw-bounds": ["node-opcua interpolates the bounds instead of returning the outer values", 2],
    "at-time": ["not implemented by the node-opcua server", Infinity],
    "clean-Minimum": [RAW_BIT, "bits"],
    "clean-Maximum": [RAW_BIT, "bits"],
    "historian1-Maximum": [RAW_BIT, "bits"],
    "historian1-PercentGood": ["node-opcua returns Bad instead of 0 %", 1],
    "update-insert": [NO_UPDATE, Infinity],
    "update-insert-again": [NO_UPDATE, Infinity],
    "update-replace": [NO_UPDATE, Infinity],
    "update-result": [NO_UPDATE, Infinity],
    "update-delete": [NO_UPDATE, Infinity],
};
for (const h of ["clean", "historian1"]) {
    for (const a of ["TimeAverage", "Total2", "Range", "Delta", "StandardDeviationSample", "VariancePopulation"]) {
        EXPECTED[`${h}-${a}`] = [NO_AGGREGATE, Infinity];
    }
}

const freePort = () => new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
        const { port } = s.address();
        s.close(() => resolve(port));
    });
});

function start(cmd, args, env = {}) {
    const c = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
    children.add(c);
    c.on("exit", () => children.delete(c));
    c.output = "";
    c.errors = "";
    c.stdout.on("data", (d) => { c.output += d; });
    c.stderr.on("data", (d) => { c.errors += d; });
    return c;
}

async function startServer(name, cmd, args, env) {
    const c = start(cmd, args, env);
    for (;;) {
        const m = /READY (\S+)/.exec(c.output);
        if (m) return m[1];
        if (c.exitCode !== null) throw new Error(`${name} server failed\n${c.output}${c.errors}`);
        await new Promise((r) => setTimeout(r, 50));
    }
}

/** Runs a client; its lines grouped by scenario. */
async function run(name, cmd, args, env) {
    const c = start(cmd, args, env);
    const code = await new Promise((r) => c.on("close", r));
    if (code !== 0) throw new Error(`${name} client failed (${code})\n${c.output.slice(-2000)}${c.errors}`);
    if (process.env.VERBOSE) console.log(c.output);
    const scenarios = new Map();
    for (const line of c.output.split("\n")) {
        const [scenario, ...rest] = line.split("\t");
        if (rest.length === 0) continue;
        if (!scenarios.has(scenario)) scenarios.set(scenario, []);
        scenarios.get(scenario).push(rest.join(" "));
    }
    return scenarios;
}

/** The lines of `b` different from those of `a`. */
function differences(a = [], b = []) {
    const out = [];
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
        if (a[i] !== b[i]) out.push(`${a[i]}  <>  ${b[i]}`);
    }
    return out;
}

for (const f of ["history_server", "history_client"]) {
    if (!existsSync(path.join(examples, f))) {
        console.error(`${f} not found in ${examples}: build the examples first (see the top of this file)`);
        process.exit(1);
    }
}
const [p1, p2] = [await freePort(), await freePort()];
const rustUrl = await startServer("opcua-rs", path.join(examples, "history_server"), ["--port", p1], { RUST_LOG: "warn" });
const nodeUrl = await startServer("node-opcua", process.execPath, [path.join(scripts, "server.mjs")],
    { PORT: p2, PKI_DIR: path.join(tmp, "pki-server") });
const nodeClient = (url) => run("node-opcua", process.execPath, [path.join(scripts, "client.mjs")],
    { URL: url, PKI_DIR: path.join(tmp, "pki-client") });
const rustClient = (url) => run("opcua-rs", path.join(examples, "history_client"), [url]);

const nodeToRust = await nodeClient(rustUrl);
const rustToRust = await rustClient(rustUrl);
const nodeToNode = await nodeClient(nodeUrl);
const rustToNode = await rustClient(nodeUrl);

let failed = 0;
const names = [...nodeToRust.keys()];
const cell = (d) => (d.length === 0 ? "same" : `${d.length} diff`);
console.log("scenario".padEnd(36), "lines", " node>rust = rust>rust", " rust>node = node>node", " opcua-rs = node-opcua server");
for (const s of names) {
    // the same server seen by both clients must give the same lines
    const onRust = differences(rustToRust.get(s), nodeToRust.get(s));
    const onNode = differences(nodeToNode.get(s), rustToNode.get(s));
    // the same data served by both servers
    const servers = differences(nodeToNode.get(s), nodeToRust.get(s));
    const [reason, allowed] = EXPECTED[s] ?? ["UNEXPECTED", 0];
    const strip = (lines) => lines.map((l) => l.replace(/#\d+$/, ""));
    const explained = allowed === "bits"
        ? differences(strip(nodeToNode.get(s)), strip(nodeToRust.get(s))).length === 0
        : servers.length <= allowed;
    if (onRust.length || onNode.length || !explained) failed++;
    console.log(s.padEnd(36), String(nodeToRust.get(s).length).padStart(5), cell(onRust).padStart(22),
        cell(onNode).padStart(22), cell(servers).padStart(28), servers.length ? `  ${reason}` : "");
    for (const d of [...onRust, ...onNode, ...(explained && !process.env.VERBOSE ? [] : servers)].slice(0, 8)) {
        console.log(`      ${d}`);
    }
}
console.log(failed ? `${failed} scenario(s) failed` : "OK");
process.exit(failed ? 1 : 0);
