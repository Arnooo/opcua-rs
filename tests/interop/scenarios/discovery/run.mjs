// Discovery servers, opcua-rs <-> node-opcua.
//
//   cargo build -p opcua-rs-discovery --features mdns --bins --examples        # repository root
//   cd tests/interop && npm ci && node scenarios/discovery/run.mjs
//
// * rust-lds: a node-opcua server and an opcua-rs server register with opcua-rs-lds
// * node-lds: the same servers register with node-opcua's OPCUADiscoveryServer
//
// * mdns: both discovery servers find each other with mDNS (skipped without the feature mdns)
//
// In the first two, both clients list the servers (FindServers, FindServersOnNetwork), then the
// servers stop and must be unregistered.
//
// node-opcua's discovery server sends multicast packets (mDNS) on every interface: the script
// runs itself again in a network namespace that only has a loopback interface (Linux,
// `unshare -rn`). ALLOW_MULTICAST=1 runs it on the real network instead (disposable CI machine).
//
// Environment: PROFILE (debug, default, or release), CARGO_TARGET_DIR, VERBOSE=1.

import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(import.meta.url);
const here = path.dirname(script);
const repo = path.resolve(here, "../../../..");

if (process.env.DISCOVERY_NETNS !== "1" && process.env.ALLOW_MULTICAST !== "1") {
    const setup = "ip link set lo up && ip link set lo multicast on && ip route add 224.0.0.0/4 dev lo";
    if (spawnSync("unshare", ["-rn", "sh", "-c", setup]).status !== 0) {
        console.error("no network namespace (unshare -rn); ALLOW_MULTICAST=1 to use the real network");
        process.exit(1);
    }
    const r = spawnSync("unshare", ["-rn", "sh", "-c", `${setup} && exec "$@"`, "sh", process.execPath, script, ...process.argv.slice(2)],
        { stdio: "inherit", env: { ...process.env, DISCOVERY_NETNS: "1" } });
    process.exit(r.status ?? 1);
}
if (process.env.DISCOVERY_NETNS === "1") {
    const devices = readFileSync("/proc/net/dev", "utf8").trim().split("\n").slice(2);
    if (devices.length !== 1) throw new Error("not in an isolated network namespace");
}

const target = path.join(path.resolve(repo, process.env.CARGO_TARGET_DIR || "target"), process.env.PROFILE || "debug");
const lds = path.join(target, "opcua-rs-lds");
const example = (name) => path.join(target, "examples", name);
for (const f of [lds, example("registered_server"), example("find_servers")]) {
    if (!existsSync(f)) {
        console.error(`${f} not found: build first (see the top of this file)`);
        process.exit(1);
    }
}
const tmp = mkdtempSync(path.join(os.tmpdir(), "opcua-rs-discovery-"));
const children = new Set();
process.on("exit", () => {
    for (const c of children) c.kill("SIGKILL");
    rmSync(tmp, { recursive: true, force: true });
});
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => process.exit(130));
setTimeout(() => {
    console.error("timeout");
    process.exit(1);
}, 240_000).unref();

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((resolve) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
        const { port } = s.address();
        s.close(() => resolve(port));
    });
});

/** Starts a program that stops when its standard input is closed. */
function start(name, cmd, args = [], env = {}) {
    const c = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: ["pipe", "pipe", "pipe"] });
    children.add(c);
    c.label = name;
    c.lines = "";
    c.exited = new Promise((r) => c.on("exit", () => (children.delete(c), r())));
    for (const s of [c.stdout, c.stderr]) {
        s.setEncoding("utf8").on("data", (d) => {
            c.lines += d;
            if (process.env.VERBOSE) process.stdout.write(d.replace(/^/gm, `    [${name}] `));
        });
    }
    return c;
}
const node = (name, file, args = [], env = {}) => start(name, process.execPath, [path.join(here, file), ...args], env);

async function until(what, f, ms = 40_000) {
    const end = Date.now() + ms;
    for (;;) {
        const r = await f();
        if (r) return r;
        if (Date.now() > end) throw new Error(`timeout: ${what}`);
        await sleep(100);
    }
}
async function line(c, regexp) {
    return until(`${c.label}: ${regexp}`, () => {
        const m = regexp.exec(c.lines);
        if (!m && c.exitCode !== null) throw new Error(`${c.label} stopped\n${c.lines}`);
        return m;
    });
}
async function stop(c, signal) {
    if (signal) c.kill(signal);
    else c.stdin.end();
    await until(`${c.label} stops`, () => c.exitCode !== null || c.signalCode !== null, 15_000);
}
/** Output of a client. */
async function list(client, url, ...args) {
    const c = client === "node" ? node("node-client", "node_client.mjs", [url]) : start("rust-client", example("find_servers"), [url, ...args]);
    await c.exited;
    await sleep(20);
    if (c.exitCode !== 0) throw new Error(`${c.label} failed\n${c.lines}`);
    return c.lines.split("\n").filter((l) => /^(SERVER|NETWORK|CONNECTED)/.test(l));
}
/** What an administrator does: trusts the certificates that were rejected. */
function trustRejected(pki) {
    const [from, to] = [path.join(pki, "rejected"), path.join(pki, "trusted", "certs")];
    if (!existsSync(from)) return 0;
    mkdirSync(to, { recursive: true });
    const files = readdirSync(from);
    for (const f of files) renameSync(path.join(from, f), path.join(to, f));
    return files.length;
}

const results = [];
async function check(scenario, name, f) {
    try {
        await f();
        results.push([scenario, name, "PASS"]);
    } catch (e) {
        results.push([scenario, name, `FAIL ${e.message}`]);
    }
    console.log(`  ${results.at(-1)[2].slice(0, 4)} ${name}${results.at(-1)[2] === "PASS" ? "" : `\n${results.at(-1)[2]}`}`);
}
function expect(lines, ...patterns) {
    for (const p of patterns) {
        if (!lines.some((l) => p.test(l))) throw new Error(`no line matches ${p}\n${lines.join("\n")}`);
    }
}

const NODE_SERVER = /^SERVER urn:localhost:node-server "node server" Server opc\.tcp:\/\/localhost:\d+\/UA\/Node/;
const RUST_SERVER = /^SERVER urn:opcua-rs:registered-server "opcua-rs registered server" Server opc\.tcp:\/\/localhost:\d+\/UA\/Registered$/;

async function scenario(name, startLds, ldsPki, self) {
    console.log(`[discovery] ${name}`);
    const url = `opc.tcp://localhost:${await freePort()}`;
    const discovery = await startLds(url);
    await line(discovery, /READY/);
    const nodeEnv = { PORT: await freePort(), PKI_DIR: path.join(tmp, name, "pki-node"), LDS_URL: url };
    let nodeServer = node("node-server", "node_server.mjs", [], nodeEnv);
    const rustPki = path.join(tmp, name, "pki-rust");
    const rustServer = start("rust-server", example("registered_server"), [url, "--port", await freePort(), "--pki", rustPki,
        // the certificate of node-opcua's discovery server is for the machine name, not localhost
        ...(name === "node-lds" ? ["--no-host-check"] : [])]);
    await check(name, "both servers start before being trusted", async () => {
        await line(nodeServer, /READY/);
        await line(rustServer, /READY/);
    });
    const trustServers = () => {
        if (name === "node-lds") discovery.stdin.write("trust\n");
        else trustRejected(ldsPki);
    };
    await check(name, "opcua-rs server registers once trusted", () => until("registration", async () => {
        trustRejected(rustPki);
        trustServers();
        await sleep(400);
        return /STATE Registered/.test(rustServer.lines);
    }));
    await check(name, "node-opcua server registers once trusted", async () => {
        // node-opcua announces "registered" although it was refused, and tries again 8 minutes
        // later: it is started again after its certificate was trusted. opcua-rs-lds takes a
        // few seconds to notice the change of the folder.
        await line(nodeServer, /STATE registered/);
        for (let attempt = 0; ; attempt++) {
            await stop(nodeServer);
            trustServers();
            await sleep(6000);
            nodeServer = node("node-server", "node_server.mjs", [], nodeEnv);
            await line(nodeServer, /STATE registered/);
            if ((await list("rust", url)).some((l) => NODE_SERVER.test(l))) break;
            if (attempt === 3) throw new Error("not in the list of the discovery server");
        }
    });
    await sleep(name === "node-lds" ? 3000 : 0); // its answers come from its own mDNS search
    let rust;
    let nodeLines;
    await check(name, "FindServers by the opcua-rs client", async () => {
        rust = await list("rust", url, "urn:localhost:node-server");
        expect(rust, self, NODE_SERVER, RUST_SERVER);
    });
    await check(name, "opcua-rs client connects to the node-opcua server through it", async () => {
        expect(rust ?? [], /^CONNECTED Running/);
    });
    await check(name, "FindServers by the node-opcua client", async () => {
        nodeLines = await list("node", url);
        expect(nodeLines, self, NODE_SERVER, RUST_SERVER);
    });
    await check(name, "FindServersOnNetwork by both clients", async () => {
        for (const l of [rust ?? [], nodeLines ?? []]) {
            expect(l, /^NETWORK \d+ "urn:localhost:node-server" opc\.tcp:\/\/localhost:\d+\/UA\/Node.* DA,HE$/,
                /^NETWORK \d+ "opcua-rs registered server" opc\.tcp:\/\/localhost:\d+\/UA\/Registered DA,HD$/);
        }
    });
    await check(name, "both servers unregister when they stop", async () => {
        await Promise.all([stop(nodeServer), stop(rustServer)]);
        await line(rustServer, /STATE Some\(Unregistered\)/);
        const left = await list("rust", url);
        if (left.filter((l) => l.startsWith("SERVER")).length !== 1) throw new Error(left.join("\n"));
    });
    await stop(discovery, name === "rust-lds" ? "SIGTERM" : undefined).catch((e) => console.log(`  ${e.message}`));
}

const only = process.argv[2];
const scenarios = {
    "rust-lds": () => {
        const pki = path.join(tmp, "rust-lds", "pki-lds");
        return scenario("rust-lds", (url) => start("rust-lds", lds, ["--url", url.replace("localhost", "127.0.0.1"), "--host", "localhost", "--pki", pki]),
            pki, /^SERVER urn:\S+:opcua-rs-lds ".*" DiscoveryServer/);
    },
    "node-lds": () => {
        const pki = path.join(tmp, "node-lds", "pki-lds");
        return scenario("node-lds", (url) => node("node-lds", "node_lds.mjs", [], { PORT: new URL(url.replace("opc.tcp", "http")).port, PKI_DIR: pki }),
            pki, /^SERVER urn:localhost:node-lds ".*" DiscoveryServer/);
    },
};
scenarios.mdns = async () => {
    console.log("[discovery] mdns");
    const [a, b] = [`opc.tcp://localhost:${await freePort()}`, `opc.tcp://localhost:${await freePort()}`];
    const rust = start("rust-lds", lds, ["--url", a, "--pki", path.join(tmp, "mdns", "rust"), "--mdns", "127.0.0.1"]);
    await until("rust-lds", () => /READY/.test(rust.lines) || rust.exitCode !== null);
    if (/without the feature mdns/.test(rust.lines)) {
        results.push(["mdns", "opcua-rs-lds built without the feature mdns", "SKIP"]);
        return;
    }
    const other = node("node-lds", "node_lds.mjs", [], { PORT: b.split(":").pop(), PKI_DIR: path.join(tmp, "mdns", "node") });
    await line(other, /READY/);
    const [portA, portB] = [a, b].map((u) => u.split(":").pop());
    const sees = (url, regexp) => until(`${regexp} at ${url}`, async () => (await list("rust", url)).some((l) => regexp.test(l)), 20_000);
    await check("mdns", "opcua-rs-lds finds the node-opcua discovery server", () =>
        sees(a, new RegExp(`^NETWORK \\d+ "urn:localhost:node-lds" opc\\.tcp://\\S+:${portB}/DiscoveryServer LDS$`)));
    await check("mdns", "node-opcua discovery server finds opcua-rs-lds", () =>
        sees(b, new RegExp(`^NETWORK \\d+ ".*" opc\\.tcp://\\S+\\.local:${portA}\\S* LDS$`)));
    await check("mdns", "opcua-rs-lds says goodbye", async () => {
        await stop(rust, "SIGTERM");
        await until("goodbye", async () => !(await list("rust", b)).some((l) => l.includes(`:${portA}`)), 20_000);
    });
    await stop(other).catch((e) => console.log(`  ${e.message}`));
};
for (const [name, f] of Object.entries(scenarios)) {
    if (!only || only === name) await f().catch((e) => results.push([name, "scenario", `FAIL ${e.message}`]));
}
console.log("");
for (const [s, n, r] of results) console.log(`${s.padEnd(9)} ${r.slice(0, 4)}  ${n}`);
const failed = results.filter((r) => r[2].startsWith("FAIL"));
for (const f of failed.filter((r) => r[1] === "scenario")) console.log(f[2]);
console.log(failed.length ? `${failed.length} failed` : "OK");
process.exit(failed.length ? 1 : 0);
