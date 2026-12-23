// Client tools, opcua-rs <-> node-opcua 2.197.1: command line, crawler, object proxies, alias
// names, AggregateFilter, packet decoder.
//
//   cargo build -p opcua-rs --example tools_server --example tools_client
//   cargo build -p opcua-rs-cli
//   cd tests/interop && npm ci && node scenarios/tools/run.mjs
//
// Environment: PROFILE (debug, default, or release), CARGO_TARGET_DIR, VERBOSE=1 (all outputs).
// Every server listens on 127.0.0.1; every process started is killed on exit; the PKIs are
// temporary. Exit code 0 when every check passes.

import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "../../../..");
const bin = path.join(path.resolve(repo, process.env.CARGO_TARGET_DIR ?? "target"), process.env.PROFILE ?? "debug");
const exe = process.platform === "win32" ? ".exe" : "";
const server = path.join(bin, "examples", `tools_server${exe}`);
const client = path.join(bin, "examples", `tools_client${exe}`);
const cli = path.join(bin, `opcua-rs${exe}`);
for (const f of [server, client, cli]) {
    if (!existsSync(f)) {
        console.error(`${f} not found: build it first (see the top of this file)`);
        process.exit(1);
    }
}
const tmp = mkdtempSync(path.join(os.tmpdir(), "opcua-rs-tools-"));
const children = new Set();
process.on("exit", () => {
    for (const c of children) c.kill("SIGKILL");
    rmSync(tmp, { recursive: true, force: true });
});
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => process.exit(130));
setTimeout(() => { console.error("timeout"); process.exit(1); }, 300_000).unref();

const freePort = () => new Promise((resolve) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
        const { port } = s.address();
        s.close(() => resolve(port));
    });
});

function start(cmd, args, env = {}, input) {
    const c = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: [input ? "pipe" : "ignore", "pipe", "pipe"] });
    children.add(c);
    c.on("exit", () => children.delete(c));
    if (input) c.stdin.end(input);
    c.output = "";
    c.errors = "";
    c.stdout.setEncoding("utf8").on("data", (d) => { c.output += d; });
    c.stderr.setEncoding("utf8").on("data", (d) => { c.errors += d; });
    return c;
}

async function serve(cmd, args, env) {
    const c = start(cmd, args, env);
    for (;;) {
        const m = /READY (\S+)/.exec(c.output);
        if (m) return m[1];
        if (c.exitCode !== null) throw new Error(`server failed\n${c.output}${c.errors}`);
        await new Promise((r) => setTimeout(r, 50));
    }
}

async function run(cmd, args, env, input) {
    const c = start(cmd, args, env, input);
    const code = await new Promise((r) => c.on("close", r));
    if (process.env.VERBOSE) console.log(c.output, c.errors);
    return { code, out: c.output, err: c.errors };
}

const summary = [];
function report(direction, check, ok, detail = "") {
    summary.push(ok);
    console.log(`${ok ? "PASS" : "FAIL"} ${direction} | ${check}${detail ? ` | ${detail}` : ""}`);
}

/** Runs a program printing PASS / FAIL / INFO lines. */
async function checks(direction, cmd, args, env) {
    const r = await run(cmd, args, env);
    for (const line of r.out.split("\n")) {
        const m = /^(PASS|FAIL|INFO) ([^:]+): ?(.*)$/.exec(line);
        if (!m) continue;
        if (m[1] === "INFO") console.log(`INFO ${direction} | ${m[2]}: ${m[3].slice(0, 150)}`);
        else report(direction, m[2], m[1] === "PASS", m[1] === "PASS" ? "" : m[3].slice(0, 500));
    }
    if (r.code !== 0) report(direction, "exit code", false, `${r.code} ${r.err.slice(0, 1000)}`);
}

/** The commands of `opcua-rs` against a server. */
async function commands(direction, url, ...secure) {
    const pki = path.join(tmp, `cli-${direction.replaceAll(/\W+/g, "-")}`);
    const opcua = (args, input) => run(cli, args, { OPCUA_RS_PKI: pki }, input);
    const check = (name, r, code, expected) => report(direction, `opcua-rs ${name}`,
        r.code === code && expected.test(r.out + r.err), r.code === code && expected.test(r.out + r.err) ? "" : `code ${r.code}: ${r.out}${r.err}`);
    check("discover", await opcua(["discover", url]), 0, /url: +opc\.tcp:/);
    check("endpoints", await opcua(["endpoints", url]), 0, /Basic256Sha256 +SignAndEncrypt/);
    // Basic256Sha256 / SignAndEncrypt: refused, trusted, accepted
    const refused = await opcua(["read", url, "i=2259", ...secure]);
    check("read, unknown certificate", refused, 4, /pki trust [0-9a-f]{40}/i);
    const thumbprint = /pki trust ([0-9a-fA-F]{40})/.exec(refused.err)?.[1] ?? "none";
    check("pki trust", await opcua(["pki", "trust", thumbprint]), 0, /trusted/);
    check("read, SignAndEncrypt", await opcua(["read", url, "i=2259", ...secure]), 0, /^0$/m);

    const none = (...args) => opcua(["--policy", "None", ...args]);
    const spaces = await none("read", url, "Server_NamespaceArray", "--json");
    const ns = JSON.parse(spaces.out).value.Value.indexOf("urn:opcua-rs:tools");
    const device = `/Objects/${ns}:Device`;
    check("browse", await none("browse", url, device), 0, new RegExp(`${ns}:SetPoint +ns=${ns};s=SetPoint`));
    check("crawl", await none("crawl", url, device, "--values"), 0, /Ramp {2}\[.*\] = \d+/);
    check("write", await none("write", url, `ns=${ns};s=SetPoint`, "42.25"), 0, /Good/);
    check("read", await none("read", url, `${device}.${ns}:SetPoint`), 0, /^42.25$/m);
    check("read alias", await none("read", url, "alias:TAG-1"), 0, /^42.25$/m);
    check("call", await none("call", url, device, "Add", "a=1", "b=2.5"), 0, /sum = 3.5/);
    check("call, wrong argument", await none("call", url, device, "Add", "a=x", "b=2.5"), 2, /not a value of type Double/);
    check("subscribe", await none("subscribe", url, `ns=${ns};s=Ramp`, "--interval", "100", "-n", "3"), 0,
        /(.*Z {2}ns=\d+;s=Ramp {2}\d+\n){3}/);
    check("events", await none("events", url, "-n", "2", "--duration", "10"), 0, /( 500 {2}BaseEventType .*tick\n[^]*){2}/);
    check("history", await none("history", url, `ns=${ns};s=Ramp`, "--start", "-1m", "--max", "3"), 0, /(.*Z {2}\d+\n){3}/);
    check("read, unknown node", await none("read", url, `ns=${ns};s=Nope`), 1, /BadNodeIdUnknown/);
}

/** `opcua-rs decode` on what node-opcua exchanges with a server. */
async function decode(url) {
    const { hostname, port, pathname } = new URL(url.replace("opc.tcp:", "http:"));
    const captured = { client: [], server: [] };
    const proxy = net.createServer((a) => {
        const b = net.connect(Number(port), hostname);
        a.on("data", (d) => captured.client.push(d)).pipe(b);
        b.on("data", (d) => captured.server.push(d)).pipe(a);
        for (const s of [a, b]) s.on("error", () => { a.destroy(); b.destroy(); });
    });
    await new Promise((r) => proxy.listen(0, "127.0.0.1", r));
    await run(process.execPath, [path.join(here, "client.mjs")],
        { URL: `opc.tcp://127.0.0.1:${proxy.address().port}${pathname}`, PKI_DIR: path.join(tmp, "pki-node") });
    proxy.close();
    for (const [side, chunks, service] of [["client", captured.client, "CallRequest"], ["server", captured.server, "PublishResponse"]]) {
        const bytes = Buffer.concat(chunks);
        const r = await run(cli, ["decode", "--json"], {}, bytes);
        const packets = r.out.trim().split("\n").map((l) => JSON.parse(l));
        const bad = packets.filter((p) => p.note);
        report("node-opcua messages", `opcua-rs decode (${side})`,
            r.code === 0 && packets.length > 10 && bad.length === 0 && packets.some((p) => p.service === service),
            `${packets.length} messages, ${bytes.length} bytes${bad.length ? ` ${JSON.stringify(bad[0]).slice(0, 500)}` : ""}`);
    }
}

const rustUrl = await serve(server, [String(await freePort()), path.join(tmp, "pki-rust-server")]);
const nodeUrl = await serve(process.execPath, [path.join(here, "server.mjs")],
    { PORT: String(await freePort()), PKI_DIR: path.join(tmp, "pki-node-server") });

await checks("opcua-rs client -> node-opcua server", client, [nodeUrl]);
await checks("opcua-rs client -> opcua-rs server", client, [rustUrl]);
await checks("node-opcua client -> opcua-rs server", process.execPath, [path.join(here, "client.mjs")],
    { URL: rustUrl, PKI_DIR: path.join(tmp, "pki-node") });
// the certificate made by node-opcua does not hold 127.0.0.1
await commands("opcua-rs cli -> node-opcua server", nodeUrl, "--any-host-name");
await commands("opcua-rs cli -> opcua-rs server", rustUrl);
await decode(rustUrl);

const failed = summary.filter((ok) => !ok).length;
console.log(`${summary.length - failed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
