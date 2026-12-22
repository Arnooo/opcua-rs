#!/usr/bin/env bash
# Runs one load scenario against the opcua-rs and the node-opcua bench servers, REPEAT times
# each, with the same opcua-rs load client. Prints the RESULT lines (see BENCHMARKS.md).
#
#   bench/run.sh <rust|node|both> <load arguments...>
#   e.g. bench/run.sh both read --sessions 4 --in-flight 8 --nodes 100 --duration 10
#
# Environment:
#   REPEAT=3              runs per server
#   SERVER_CPUS=0,1       CPUs of the server process (taskset), "" = no pinning
#   CLIENT_CPUS=2-5       CPUs of the load client
#   RUST_THREADS=2        tokio worker threads of the Rust server
#   VARS=1000 UPDATE_MS=0 bench namespace size and value update period of the servers
#   SECURITY=none         passed to the load client (none | sign-encrypt)
#   BIN_DIR=...           directory of bench_server and load (default target/release)
# Build first: cargo build --release -p opcua-rs-bench; (cd bench && npm ci)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
target="${BIN_DIR:-${CARGO_TARGET_DIR:-$root/target}/release}"
which="${1:?rust|node|both}"
shift
REPEAT="${REPEAT:-3}"
SERVER_CPUS="${SERVER_CPUS-0,1}"
CLIENT_CPUS="${CLIENT_CPUS-2-5}"
RUST_THREADS="${RUST_THREADS:-2}"
VARS="${VARS:-1000}"
UPDATE_MS="${UPDATE_MS:-0}"
SECURITY="${SECURITY:-none}"
work="${BENCH_WORK_DIR:-$here/work}"
mkdir -p "$work"

pin() { # pin <cpus> <cmd...>
    local cpus="$1"
    shift
    if [ -n "$cpus" ]; then taskset -c "$cpus" "$@"; else "$@"; fi
}

server_pid=""
cleanup() {
    if [ -n "$server_pid" ] && kill -0 "$server_pid" 2>/dev/null; then
        kill -TERM "$server_pid" 2>/dev/null || true
        for _ in $(seq 50); do kill -0 "$server_pid" 2>/dev/null || break; sleep 0.1; done
        kill -KILL "$server_pid" 2>/dev/null || true
    fi
    server_pid=""
}
trap cleanup EXIT INT TERM

start_server() { # start_server <rust|node> -> sets server_pid, url
    local kind="$1" log="$work/$1-server.log"
    : >"$log"
    if [ "$kind" = rust ]; then
        pin "$SERVER_CPUS" "$target/bench_server" --port 4850 --vars "$VARS" --update-ms "$UPDATE_MS" \
            --threads "$RUST_THREADS" --pki "$work/pki-rust" >"$log" 2>&1 &
        url="opc.tcp://127.0.0.1:4850/UA/Bench"
    else
        (cd "$here" && exec taskset -c "${SERVER_CPUS:-0-$(($(nproc) - 1))}" node node_server.mjs --port 4851 \
            --vars "$VARS" --update-ms "$UPDATE_MS" --pki "$work/pki-node") >"$log" 2>&1 &
        url="opc.tcp://127.0.0.1:4851/UA/Bench"
    fi
    server_pid=$!
    for _ in $(seq 600); do
        grep -q '^READY' "$log" && break
        kill -0 "$server_pid" 2>/dev/null || { cat "$log" >&2; return 1; }
        sleep 0.1
    done
    grep -q '^READY' "$log" || { echo "server did not start" >&2; cat "$log" >&2; return 1; }
    # the PID printed by the server (the subshell exec'ed, so it is the same process)
    server_pid="$(sed -n 's/^READY .* pid=\([0-9]*\).*/\1/p' "$log" | head -1)"
}

for kind in rust node; do
    [ "$which" = both ] || [ "$which" = "$kind" ] || continue
    for i in $(seq "$REPEAT"); do
        start_server "$kind"
        echo -n "$kind #$i: "
        pin "$CLIENT_CPUS" "$target/load" "$@" --url "$url" --pid "$server_pid" --security "$SECURITY" \
            --pki-client "$work/pki-load" | grep '^RESULT' || echo "FAILED"
        cleanup
        sleep 1
    done
done
