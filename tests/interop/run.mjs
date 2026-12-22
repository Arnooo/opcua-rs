// Interop orchestrator: opcua-rs <-> node-opcua, both directions.
//
//   npm test                    # everything
//   npm test -- --only server   # node-opcua client -> opcua-rs server
//   npm test -- --only client   # opcua-rs client -> node-opcua server
//
// Builds nothing: build first, from the repository root,
//   cargo build --release -p opcua-rs-server --example simple_server
//   cargo test -p opcua-rs-client --test interop_node --no-run
//
// 1. opcua-rs server: starts `target/release/examples/simple_server` on a free port with a
//    temporary PKI, `--anonymous --accept-any`, and runs `client_check.mjs` (node-opcua
//    client; None and Basic256Sha256/SignAndEncrypt, anonymous and user1). Then again
//    without `--anonymous` (`--no-anonymous`: anonymous must be refused).
// 2. opcua-rs client: starts `sample_server.mjs` (node-opcua) on a free port and runs
//    `cargo test -p opcua-rs-client --test interop_node -- --ignored` with the environment
//    those tests expect, including the server restart test.
//
// Environment: CARGO (default `cargo`), CARGO_TARGET_DIR (default `<repo>/target`),
// INTEROP_TIMEOUT_MINUTES (whole run, default 15).
// Exit code 0 only if every scenario passed. Child processes are killed on exit.

import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, existsSync, readFileSync, appendFileSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "..", "..");
const targetDir = process.env.CARGO_TARGET_DIR ? path.resolve(repo, process.env.CARGO_TARGET_DIR) : path.join(repo, "target");
const cargo = process.env.CARGO || "cargo";
const exe = process.platform === "win32" ? ".exe" : "";
const simpleServer = path.join(targetDir, "release", "examples", `simple_server${exe}`);
const onlyIdx = process.argv.indexOf("--only");
const only = onlyIdx > 0 ? process.argv[onlyIdx + 1] : undefined;
const globalTimeoutMs = Number(process.env.INTEROP_TIMEOUT_MINUTES || 15) * 60_000;

const tmp = mkdtempSync(path.join(os.tmpdir(), "opcua-rs-interop-"));
const children = new Set();
/** @type {{direction: string, scenario: string, ok: boolean, details: string}[]} */
const rows = [];

// ---------------------------------------------------------------------------------------
// process helpers

function log(msg) {
    console.log(`[interop] ${msg}`);
}

function killTree(child, signal = "SIGTERM") {
    if (child.exitCode !== null || child.signalCode !== null) return;
    try {
        // detached: the child leads its own process group (cargo -> test binary -> node)
        if (process.platform !== "win32") process.kill(-child.pid, signal);
        else child.kill(signal);
    } catch {
        try { child.kill(signal); } catch { /* already gone */ }
    }
}

function cleanup() {
    for (const c of children) killTree(c, "SIGKILL");
    children.clear();
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* best effort */ }
}

process.on("exit", cleanup);
for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
    process.on(sig, () => {
        log(`${sig}: stopping`);
        cleanup();
        process.exit(130);
    });
}
const globalTimer = setTimeout(() => {
    log(`global timeout (${globalTimeoutMs / 60000} min): stopping`);
    rows.push({ direction: "orchestrator", scenario: "global timeout", ok: false,
        details: `not finished after ${globalTimeoutMs / 60000} min (INTEROP_TIMEOUT_MINUTES)` });
    printSummary();
    cleanup();
    process.exit(1);
}, globalTimeoutMs);
globalTimer.unref();

/** Spawns a child in its own process group, prefixing its output lines with `tag`. */
function start(tag, cmd, args, { env = {}, cwd = repo, onLine } = {}) {
    const child = spawn(cmd, args, {
        cwd,
        env: { ...process.env, ...env },
        stdio: ["ignore", "pipe", "pipe"],
        detached: process.platform !== "win32",
    });
    children.add(child);
    child.on("exit", () => children.delete(child));
    for (const stream of [child.stdout, child.stderr]) {
        let buf = "";
        stream.setEncoding("utf8");
        stream.on("data", (chunk) => {
            buf += chunk;
            let i;
            while ((i = buf.indexOf("\n")) >= 0) {
                const line = buf.slice(0, i).replace(/\r$/, "");
                buf = buf.slice(i + 1);
                console.log(`  ${tag} | ${line}`);
                onLine?.(line);
            }
        });
        stream.on("end", () => {
            if (buf) {
                console.log(`  ${tag} | ${buf}`);
                onLine?.(buf);
            }
        });
    }
    return child;
}

/** Runs a command to completion; resolves with its exit code (killed after `timeoutMs`). */
function run(tag, cmd, args, { timeoutMs, ...opts }) {
    return new Promise((resolve) => {
        const child = start(tag, cmd, args, opts);
        const timer = setTimeout(() => {
            log(`${tag}: timeout after ${timeoutMs / 1000} s, killing`);
            killTree(child, "SIGKILL");
        }, timeoutMs);
        child.on("error", (e) => {
            clearTimeout(timer);
            log(`${tag}: ${e.message}`);
            resolve(-1);
        });
        child.on("close", (code, signal) => {
            clearTimeout(timer);
            resolve(code ?? (signal ? -1 : 0));
        });
    });
}

/** Starts a server and waits for a line matching `ready`. */
function startServer(tag, cmd, args, { ready, timeoutMs = 60_000, ...opts }) {
    return new Promise((resolve, reject) => {
        let done = false;
        const child = start(tag, cmd, args, {
            ...opts,
            onLine: (line) => {
                if (!done && ready.test(line)) {
                    done = true;
                    clearTimeout(timer);
                    resolve(child);
                }
            },
        });
        const timer = setTimeout(() => {
            if (done) return;
            done = true;
            killTree(child, "SIGKILL");
            reject(new Error(`${tag} not ready after ${timeoutMs / 1000} s`));
        }, timeoutMs);
        child.on("error", (e) => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            reject(e);
        });
        child.on("exit", (code) => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            reject(new Error(`${tag} exited (${code}) before being ready`));
        });
    });
}

async function stopServer(child) {
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    const exited = new Promise((r) => child.once("exit", r));
    killTree(child, "SIGTERM");
    const t = setTimeout(() => killTree(child, "SIGKILL"), 5000);
    await exited;
    clearTimeout(t);
}

function freePort() {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.unref();
        srv.on("error", reject);
        srv.listen(0, "127.0.0.1", () => {
            const { port } = srv.address();
            srv.close(() => resolve(port));
        });
    });
}

// ---------------------------------------------------------------------------------------
// 1. node-opcua client -> opcua-rs server

/**
 * Groups client_check.mjs "PASS|FAIL <scenario>[: <check>] -- <details>" lines by scenario
 * ("None anonymous", "Basic256Sha256/SignAndEncrypt user1", ...).
 */
function collectChecks(direction, prefix, lines, exitCode, what) {
    const groups = new Map();
    for (const line of lines) {
        const m = /^(PASS|FAIL) (.*?) -- (.*)$/.exec(line);
        if (!m) continue;
        const ok = m[1] === "PASS";
        const name = m[2];
        const colon = name.indexOf(": ");
        const scenario = `${prefix}${colon >= 0 ? name.slice(0, colon) : name}`;
        const check = colon >= 0 ? name.slice(colon + 2) : name;
        const g = groups.get(scenario) || { passed: 0, total: 0, failed: [] };
        g.total++;
        if (ok) g.passed++;
        else g.failed.push(`${check}: ${m[3]}`);
        groups.set(scenario, g);
    }
    for (const [scenario, g] of groups) {
        const details = `${g.passed}/${g.total} checks` + (g.failed.length ? `; failed: ${g.failed.join(" | ")}` : "");
        rows.push({ direction, scenario, ok: g.failed.length === 0, details });
    }
    const anyFailed = [...groups.values()].some((g) => g.failed.length);
    if (groups.size === 0 || (exitCode !== 0 && !anyFailed)) {
        rows.push({ direction, scenario: what, ok: false, details: `exit code ${exitCode}` });
    }
}

async function serverDirection() {
    const direction = "node-opcua client -> opcua-rs server";
    if (!existsSync(simpleServer)) {
        rows.push({ direction, scenario: "simple_server binary", ok: false,
            details: "missing: cargo build --release -p opcua-rs-server --example simple_server" });
        return;
    }
    const password = randomBytes(12).toString("hex");
    for (const anonymous of [true, false]) {
        const port = await freePort();
        const pki = path.join(tmp, `pki-rs-server-${anonymous ? "anon" : "noanon"}`);
        const args = ["--port", String(port), "--pki", pki, "--accept-any", "--host", "localhost"];
        if (anonymous) args.push("--anonymous");
        const tag = `rs-server${anonymous ? "" : " (no anonymous)"}`;
        let server;
        try {
            server = await startServer(tag, simpleServer, args, {
                ready: /server listening on/,
                env: { OPCUA_USER1_PASSWORD: password, RUST_LOG: process.env.RUST_LOG || "warn" },
                timeoutMs: 30_000,
            });
        } catch (e) {
            rows.push({ direction, scenario: `start ${tag}`, ok: false, details: e.message });
            continue;
        }
        const url = `opc.tcp://localhost:${port}/UA/SimpleServer`;
        const lines = [];
        const checkArgs = [path.join(here, "client_check.mjs"), url, password];
        if (!anonymous) checkArgs.push("--no-anonymous");
        const code = await run("node-client", process.execPath, checkArgs, {
            env: { PKI_CLIENT_DIR: path.join(tmp, "pki-node-client") },
            timeoutMs: 4 * 60_000,
            onLine: (l) => lines.push(l),
        });
        const prefix = anonymous ? "" : "[no anonymous] ";
        collectChecks(direction, prefix, lines, code, `${prefix}client_check.mjs`);
        await stopServer(server);
        if (server.exitCode !== null && server.exitCode !== 0 && server.signalCode === null) {
            rows.push({ direction, scenario: `${tag} exit`, ok: false, details: `exit code ${server.exitCode}` });
        }
    }
}

// ---------------------------------------------------------------------------------------
// 2. opcua-rs client -> node-opcua server

/** What each test of `crates/opcua-rs-client/tests/interop_node.rs` covers. */
const CLIENT_TESTS = {
    services_in_every_mode_and_identity:
        "None, Basic256Sha256 and Aes256_Sha256_RsaPss SignAndEncrypt x anonymous, user1: read, write, call, translate, browse(+next), subscriptions",
    discovery_and_security_auto: "GetEndpoints, automatic endpoint selection",
    untrusted_server_certificate: "BadCertificateUntrusted, trust from rejected/, wrong password",
    keep_alive_with_idle_subscription: "keep-alives on idle and empty subscriptions",
    reconnect_after_network_cut_reactivates_session: "None + Basic256Sha256: same session after a TCP cut",
    reconnect_after_session_expiry_transfers_subscriptions: "new session, TransferSubscriptions",
    reconnect_after_server_restart_recreates_session: "None + Aes256_Sha256_RsaPss: server killed and restarted",
    many_subscriptions_and_publish_request_limit: "6 subscriptions, BadTooManyPublishRequests adaptation",
    x509_user_identity: "X.509 user token in the 3 modes",
};

async function clientDirection() {
    const direction = "opcua-rs client -> node-opcua server";
    const port = await freePort();
    const restartPort = await freePort();
    const maxPublish = 4;
    const sampleServer = path.join(here, "sample_server.mjs");
    let server;
    try {
        server = await startServer("node-server", process.execPath, [sampleServer], {
            ready: /^READY /,
            env: { PORT: String(port), PKI_DIR: path.join(tmp, "pki-node-server"), MAX_PUBLISH_REQUESTS: String(maxPublish) },
            timeoutMs: 60_000,
        });
    } catch (e) {
        rows.push({ direction, scenario: "start sample_server.mjs", ok: false, details: e.message });
        return;
    }
    const tests = new Map();
    const quote = (s) => `'${s.replace(/'/g, `'\\''`)}'`;
    const code = await run("rs-client", cargo, [
        "test", "-p", "opcua-rs-client", "--test", "interop_node", "--", "--ignored", "--test-threads=1",
    ], {
        env: {
            OPCUA_TEST_SERVER_URL: `opc.tcp://127.0.0.1:${port}/UA/Server`,
            OPCUA_TEST_SERVER_MAX_PUBLISH: String(maxPublish),
            OPCUA_TEST_SERVER_RESTART_CMD: `${quote(process.execPath)} ${quote(sampleServer)}`,
            OPCUA_TEST_RESTART_PORT: String(restartPort),
        },
        timeoutMs: 10 * 60_000,
        onLine: (l) => {
            const m = /^test (\S+) \.\.\. (ok|FAILED|ignored)/.exec(l);
            if (m) tests.set(m[1], m[2]);
        },
    });
    for (const [name, status] of tests) {
        const details = CLIENT_TESTS[name] ? `${status}: ${CLIENT_TESTS[name]}` : status;
        rows.push({ direction, scenario: name, ok: status === "ok", details });
    }
    if (tests.size === 0 || (code !== 0 && [...tests.values()].every((s) => s === "ok"))) {
        rows.push({ direction, scenario: "cargo test --test interop_node", ok: false, details: `exit code ${code}` });
    }
    await stopServer(server);
}

// ---------------------------------------------------------------------------------------

function printSummary() {
    const w1 = Math.max(9, ...rows.map((r) => r.direction.length));
    const w2 = Math.max(8, ...rows.map((r) => r.scenario.length));
    const line = (a, b, c, d) => `| ${a.padEnd(w1)} | ${b.padEnd(w2)} | ${c.padEnd(6)} | ${d} |`;
    console.log("\n## Interop summary\n");
    console.log(line("Direction", "Scenario", "Result", "Details"));
    console.log(`|${"-".repeat(w1 + 2)}|${"-".repeat(w2 + 2)}|--------|---------|`);
    for (const r of rows) console.log(line(r.direction, r.scenario, r.ok ? "PASS" : "FAIL", r.details));
    const failed = rows.filter((r) => !r.ok).length;
    console.log(`\n${rows.length - failed}/${rows.length} scenarios passed`);
    // GitHub Actions job summary
    if (process.env.GITHUB_STEP_SUMMARY) {
        const esc = (t) => t.replace(/\|/g, "\\|");
        const md = ["## Interop (node-opcua)", "", "| Direction | Scenario | Result | Details |", "|---|---|---|---|",
            ...rows.map((r) => `| ${esc(r.direction)} | ${esc(r.scenario)} | ${r.ok ? "PASS" : "**FAIL**"} | ${esc(r.details)} |`),
            "", `${rows.length - failed}/${rows.length} scenarios passed`, ""];
        try { appendFileSync(process.env.GITHUB_STEP_SUMMARY, md.join("\n")); } catch { /* best effort */ }
    }
}

const t0 = Date.now();
const nodeOpcuaPkg = path.join(here, "node_modules", "node-opcua", "package.json");
if (!existsSync(nodeOpcuaPkg)) {
    console.error("node-opcua is not installed: run `npm ci` in tests/interop");
    process.exit(1);
}
log(`node-opcua ${JSON.parse(readFileSync(nodeOpcuaPkg, "utf8")).version}, node ${process.version}`);
try {
    if (!only || only === "server") await serverDirection();
    if (!only || only === "client") await clientDirection();
} catch (e) {
    rows.push({ direction: "orchestrator", scenario: "run.mjs", ok: false, details: e.stack || String(e) });
}
printSummary();
log(`done in ${((Date.now() - t0) / 1000).toFixed(0)} s`);
const failed = rows.length === 0 || rows.some((r) => !r.ok);
cleanup();
process.exit(failed ? 1 : 0);
