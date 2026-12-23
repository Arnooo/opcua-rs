// Interop of the information model features, both directions (node-opcua 2.197.1):
// ECC_nistP256 sessions with passwords, node management, roles, diagnostics, structures.
//
//   npm ci                                  # in tests/interop
//   cargo build -p opcua-rs-server --example model_server
//   cargo test -p opcua-rs-client --test interop_model --no-run
//   node scenarios/model/run.mjs            # in tests/interop
//
// Environment: CARGO, CARGO_TARGET_DIR, MODEL_PROFILE (debug by default, or release).
// Every process started is killed on exit; the PKIs are temporary.
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "../../../..");
const target = path.resolve(repo, process.env.CARGO_TARGET_DIR || "target");
const profile = process.env.MODEL_PROFILE || "debug";
const modelServer = path.join(target, profile, "examples", `model_server${process.platform === "win32" ? ".exe" : ""}`);
const tmp = mkdtempSync(path.join(os.tmpdir(), "opcua-rs-model-"));
const password = randomBytes(12).toString("hex");
const env = { ...process.env, MODEL_PASSWORD: password };
const children = new Set();
const posix = process.platform !== "win32";

function kill(child) {
    try { if (posix) process.kill(-child.pid, "SIGKILL"); else child.kill("SIGKILL"); } catch { /* already gone */ }
}
process.on("exit", () => {
    for (const c of children) kill(c);
    rmSync(tmp, { recursive: true, force: true });
});
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => process.exit(130));
setTimeout(() => { console.error("global timeout"); process.exit(1); }, 10 * 60_000).unref();

function start(tag, cmd, args, extra, onLine) {
    const child = spawn(cmd, args, { cwd: repo, env: { ...env, ...extra }, stdio: ["ignore", "pipe", "pipe"], detached: posix });
    children.add(child);
    child.on("close", () => children.delete(child));
    for (const stream of [child.stdout, child.stderr]) {
        let buffer = "";
        stream.setEncoding("utf8").on("data", (chunk) => {
            const lines = (buffer + chunk).split("\n");
            buffer = lines.pop();
            for (const line of lines) { console.log(`  ${tag} | ${line}`); onLine?.(line); }
        });
    }
    return child;
}
const run = (tag, cmd, args, extra) => new Promise((resolve) => {
    const child = start(tag, cmd, args, extra);
    child.on("error", (e) => { console.error(e.message); resolve(-1); });
    child.on("close", (code) => resolve(code ?? -1));
});
const serve = (tag, cmd, args, extra) => new Promise((resolve, reject) => {
    const child = start(tag, cmd, args, extra, (line) => { if (line.startsWith("READY ")) resolve({ child, url: line.slice(6).trim() }); });
    child.on("error", reject);
    child.on("close", (code) => reject(new Error(`${tag} exited (${code})`)));
    setTimeout(() => reject(new Error(`${tag} not ready`)), 60_000).unref();
});
const freePort = () => new Promise((resolve) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

let ok = true;
{
    const { child, url } = await serve("rs-server", modelServer, [String(await freePort()), path.join(tmp, "rs-server")]);
    const code = await run("node-client", process.execPath, [path.join(here, "client_model.mjs"), url, password],
        { PKI_CLIENT_DIR: path.join(tmp, "node-client") });
    console.log(`${code === 0 ? "PASS" : "FAIL"} node-opcua client -> opcua-rs server`);
    ok &&= code === 0;
    kill(child);
}
{
    const { child, url } = await serve("node-server", process.execPath, [path.join(here, "server_model.mjs")],
        { PORT: String(await freePort()), PKI_DIR: path.join(tmp, "node-server") });
    const code = await run("rs-client", process.env.CARGO || "cargo",
        ["test", "-p", "opcua-rs-client", "--test", "interop_model", "--", "--ignored", "--test-threads=1"],
        { OPCUA_MODEL_SERVER_URL: url });
    console.log(`${code === 0 ? "PASS" : "FAIL"} opcua-rs client -> node-opcua server`);
    ok &&= code === 0;
    kill(child);
}
process.exit(ok ? 0 : 1);
