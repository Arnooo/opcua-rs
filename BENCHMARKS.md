# Benchmarks: opcua-rs vs node-opcua

These numbers compare opcua-rs (this repository) with
[node-opcua](https://github.com/node-opcua/node-opcua) 2.197.1 on one machine. Both servers
get the same namespace and limits, and the **same opcua-rs load client** drives them. The
numbers tell you the order of magnitude; they are not a certification. Read the
[caveats](#caveats) before you quote them.

## Summary

| Scenario (server pinned to **1 CPU**) | opcua-rs | node-opcua | ratio |
|---|---:|---:|---:|
| Read, 1 node/request (4 sessions × 8 in flight) | 59.2 k req/s | 28.5 k req/s | ~2× |
| Read, 100 nodes/request | 1.69 M values/s | 0.48 M values/s | ~3.5× |
| Subscriptions, 10 × 1000 items, 100 k changes/s: delivered | 99.5 k/s | 91.1 k/s | |
| … server CPU for this load | 20 % | 88 % | ~4.4× less |
| … latency p50 / p99 (change → client) | 38 / 60 ms | 88 / 254 ms | |
| Connection storm, None (connect + session + close) | 2 362 /s | 39 /s | ~60× |
| Connection storm, Basic256Sha256 SignAndEncrypt | 234 /s | 30 /s | ~8× |
| Memory per idle session | 36 KiB | 381 KiB | ~10× less |
| Startup (standard address space + 1000 variables) | 30 ms, 15 MiB RSS | 3.4 s, 192 MiB RSS | |

With 2 CPUs (Rust server with 2 worker threads; node-opcua runs JavaScript on one thread),
opcua-rs does 107 k req/s (1 node) and 3.4 M values/s (100 nodes). node-opcua stays at
28.5 k req/s and 0.47 M values/s.

In the codec micro-benchmarks, opcua-rs encodes and decodes service messages 3× to 12× faster
than node-opcua (see [the codec table](#codec-micro-benchmarks)). node-opcua is faster only
at `NodeId::to_string`.

## Environment

| | |
|---|---|
| CPU | Cloud VM, 6 vCPU "Intel Core Processor (Haswell, no TSX)" |
| RAM | 11 GB |
| OS | Debian GNU/Linux 12, kernel 6.1 (cloud) |
| Rust | rustc 1.100.1, `--release` (workspace profile: thin LTO, `codegen-units = 1`) |
| Node.js | v22.17.0 |
| node-opcua | 2.197.1 (pinned in `bench/package.json` and `bench/package-lock.json`) |
| Date | 2026-12-22 |

**This machine was not idle.** Two other developers were compiling Rust on it during every
run. The 1-minute load average was between 1.1 and 4.2 on 6 vCPUs and is recorded with each
batch. To limit the effect, the server and the client are pinned to separate CPUs. Every
scenario was run 3 times per server; the tables show the **median** and the
**[min – max]** range.

## Methodology

### Servers (same namespace)

* `crates/opcua-rs-bench/src/bin/bench_server.rs` (opcua-rs) and `bench/node_server.mjs`
  (node-opcua) expose the same namespace:
  * application URI `urn:opcua-rs:bench-server` (namespace 1);
  * folder `Objects/Bench` with `ns=1;s=V0` to `ns=1;s=V999`, Double, read-only;
  * every `--update-ms` the server gives all the variables the same new value with a
    "now" source timestamp (`set_value` in one write lock / `setValueFromSource`).
* Endpoints: None/None and Basic256Sha256/SignAndEncrypt; anonymous allowed; unknown client
  certificates are trusted automatically (**benchmark only**).
* Both servers have their limits raised to the same values: 5000 sessions and connections,
  10 000 monitored items per call, and so on. The benchmark measures the servers, not
  their default limits. The opcua-rs crates' security checks and defaults are unchanged; only
  the bench server's configuration raises the limits.
* opcua-rs runs on a tokio multi-thread runtime with `--threads` workers. node-opcua runs
  JavaScript on one thread, plus the libuv pool. In configuration **A** (the main one), each
  server is pinned to **CPU 0** (`taskset`) and the Rust server has 1 worker thread. In
  configuration **B**, both servers get CPUs 0 and 1 and the Rust server has 2 workers.
  The load client always runs on CPUs 2-5.

### Load client (`crates/opcua-rs-bench/src/bin/load.rs`)

The same opcua-rs client binary drives both servers and prints one `RESULT` line per run:

* `read`: `sessions` × `in-flight` tasks send Read requests (Value of `ns=1;s=V0..`) back to
  back. Measured: requests/s, values/s, round-trip latency. 2 s warm-up, then 10 s.
* `subscribe`: one subscription per session (publishing interval 100 ms), 1000 monitored
  items with queue size 1 and requested sampling interval 0. The server updates all values
  every 100 ms. Measured: notifications/s that reach the application, and latency = time
  received − source timestamp of the value. The latency includes up to one publishing
  interval of waiting, by design. 3 s warm-up, then 10 s.
* `connect`: 8 tasks run this in a loop: GetEndpoints, OpenSecureChannel, CreateSession,
  ActivateSession (anonymous), CloseSession. Measured: sessions/s and the latency of each
  connection. 10 s. With SignAndEncrypt, the client's own RSA work is included. It is the
  same for both servers.
* `hold`: opens 500 sessions (16 at a time) and keeps them for 3 s. Measured: the server's
  RSS growth divided by the number of sessions.
* `--pid`: `/proc/<pid>/stat` (utime + stime, all threads) and `/proc/<pid>/status`
  (VmRSS) of the server are sampled during the measurement window. CPU is reported in % of
  one core.

### Codec micro-benchmarks

* Rust: criterion, `crates/opcua-rs-types/benches/codec.rs`. Encode into a reused
  `Vec<u8>`; decode with `decode_from_slice` and the default `DecodingOptions`.
* node-opcua: `bench/codec.mjs` builds the same messages with the same encoded sizes
  (105 B, 58 B, 2472 B, 2632 B, 22 078 B, 8005 B). Encode uses `obj.encode(stream)` on a
  pre-allocated `BinaryStream`; decode uses `new T().decode(new BinaryStream(bytes))`. 1 s
  warm-up, then the median of 10 batches of about 300 ms.
* Rust numbers are criterion's point estimate; its confidence intervals were within ±3 %.
  node-opcua batches were mostly within ±10 % of the median; the worst was NodeId encode,
  up to +24 %.

## How to reproduce

```sh
# Rust side (release build of the bench server and the load client)
cargo build --release -p opcua-rs-bench
# node-opcua side
(cd bench && npm ci)

# micro-benchmarks
cargo bench -p opcua-rs-types --bench codec
cargo bench -p opcua-rs-address-space --bench address_space
node bench/codec.mjs

# load tests: bench/run.sh <rust|node|both> <load arguments>; 3 runs per server by default.
# Configuration A (1 server CPU):
export SERVER_CPUS=0 RUST_THREADS=1 CLIENT_CPUS=2-5
bench/run.sh both read --sessions 4 --in-flight 8 --nodes 1 --duration 10
bench/run.sh both read --sessions 4 --in-flight 8 --nodes 100 --duration 10
UPDATE_MS=100 bench/run.sh both subscribe --sessions 10 --items 1000 --publish-ms 100 --update-ms 100 --duration 10
bench/run.sh both connect --concurrency 8 --duration 10
SECURITY=sign-encrypt bench/run.sh both connect --concurrency 8 --duration 10
bench/run.sh both hold --sessions 500 --concurrency 16 --hold 3
# Configuration B (2 server CPUs): the run.sh defaults
SERVER_CPUS=0,1 RUST_THREADS=2 bench/run.sh both read --sessions 4 --in-flight 8 --nodes 100 --duration 10
```

`bench/run.sh` starts each server, waits for `READY`, runs the client with `--pid`, and
stops the server with SIGTERM (SIGKILL after 5 s). The scratch files (PKI folders, server
logs) go to `bench/work/`, which git ignores. Run the binaries directly for other
parameters; the flags are listed at the top of `load.rs` and `bench_server.rs`.

## Results

### Read throughput

Configuration A: the server is pinned to 1 CPU, with 4 sessions × 8 requests in flight. The
server CPU was 99 % for both servers in all runs, so the server is the bottleneck.

| | opcua-rs | node-opcua |
|---|---|---|
| 1 node: requests/s | **59.2 k** [51.7 – 66.8 k] | **28.5 k** [27.4 – 30.5 k] |
| 1 node: latency p50 / p99 | 0.53 / 1.25 ms | 0.87 / 2.53 ms |
| 100 nodes: requests/s | **16.9 k** [16.3 – 16.9 k] | **4.83 k** [4.52 – 4.85 k] |
| 100 nodes: values/s | 1.69 M | 0.48 M |
| 100 nodes: latency p50 / p99 | 1.98 / 3.54 ms | 5.20 / 13.9 ms |
| server RSS | 16 MiB | 188 – 197 MiB |

Configuration B: the server has 2 CPUs.

| | opcua-rs (2 workers, CPU 190 %) | node-opcua (CPU 99 %) |
|---|---|---|
| 1 node: requests/s | **107.5 k** [107.2 – 109.7 k] | **28.5 k** [26.0 – 29.8 k] |
| 100 nodes: values/s | **3.40 M** [3.25 – 3.55 M] | **0.47 M** [0.47 – 0.49 M] |

### Subscriptions

Configuration A: 10 sessions × 1 subscription × 1000 monitored items. The server updates the
1000 variables every 100 ms, so it must deliver 100 000 changes/s.

| | opcua-rs | node-opcua |
|---|---|---|
| notifications/s delivered | **99.5 k** [99.4 – 99.6 k] | **91.1 k** [90.6 – 95.0 k] |
| latency p50 | 38 ms [32 – 40] | 88 ms [84 – 91] |
| latency p99 | 60 ms [60 – 113] | 254 ms [246 – 261] |
| server CPU | **20 %** [19 – 22] | **88 %** [87 – 90] |
| server RSS | 30.5 MiB | 428 MiB [426 – 441] |
| creating the 10 000 items | 0.05 s | 1.7 – 1.9 s |
| values dropped by the client | 0 | 4 000 – 8 000 per run |

* node-opcua is close to saturation at this rate. Its publish responses arrive in bursts:
  the client's per-stream buffer (8000 values) overflows a few times per run, and some
  updates are merged in the server queues (queue size 1). This is why it delivers fewer
  notifications.
* Both servers revise the requested sampling interval 0 to 50 ms. opcua-rs is change-driven
  for stored values: the address space pushes each change to the item. node-opcua samples
  these variables on a 50 ms timer, which accounts for part of its higher latency.
* opcua-rs alone, at twice the rate (20 × 1000 items, updates every 50 ms, publishing every
  100 ms, so 200 k notifications/s after queue-size-1 merging): 199 k/s delivered
  [197 – 199 k], 68 % CPU [66 – 73] of one core.

### Connections and sessions

Configuration A: 8 concurrent connect loops.

| | opcua-rs | node-opcua |
|---|---|---|
| None: sessions/s | **2 362** [2 284 – 2 421] | **39.0** [35.1 – 40.9] |
| None: connect p50 / p99 | 2.9 / 5.4 ms | 174 / 408 ms |
| Basic256Sha256 SignAndEncrypt: sessions/s | **234** [231 – 235] | **30.0** [29.5 – 30.6] |
| SignAndEncrypt: connect p50 / p99 | 31 / 52 ms | 231 / 515 ms |
| server CPU | 93 – 96 % | 99 – 100 % |
| 500 sessions held: memory per session | **36 KiB** [36.3 – 36.3] | **381 KiB** [378 – 382] |
| 500 sessions held: time to open them | 0.38 s [0.38 – 0.45] | 11.2 s [10.8 – 11.6] |

* With SignAndEncrypt, every connection costs the opcua-rs server RSA-2048 operations:
  OpenSecureChannel decryption and signature, and the CreateSession signature. These
  dominate the cost.
* node-opcua creates diagnostics nodes for each session in its address space, and its CPU is
  saturated at a few dozen sessions per second. All 500 sessions stayed alive on both
  servers. The maximum number of concurrent sessions was not searched: 5000 sessions on the
  node side would have exceeded the 30 s budget per scenario.

### Address space (opcua-rs)

| criterion | before | after the foldhash fix |
|---|---:|---:|
| `AddressSpace::new_standard()` | 8.13 ms | 7.43 ms |
| Read Value of 100 variables | 17.7 µs | 12.2 µs |
| Read BrowseName of 100 variables | 24.4 µs | 18.9 µs |
| Browse ObjectsFolder (103 references) | 46.7 µs | 33.8 µs |
| Browse Server (25 references) | 11.6 µs | 7.9 µs |

For comparison, startup of the whole server to `READY`, measured with
`/proc/<pid>/status`: opcua-rs takes 30 ms with 15 MiB RSS. node-opcua takes 3.3 – 3.5 s with
186 – 194 MiB, mostly to load the namespace 0 XML nodeset.

### Codec micro-benchmarks

Median time per operation:

| operation | opcua-rs | node-opcua | node / rust |
|---|---:|---:|---:|
| ReadRequest 1 node: encode | 69 ns | 825 ns | 12× |
| ReadRequest 1 node: decode | 261 ns | 1.83 µs | 7× |
| ReadResponse 1 value: encode | 69 ns | 640 ns | 9× |
| ReadResponse 1 value: decode | 225 ns | 2.13 µs | 9× |
| ReadRequest 100 nodes: encode | 2.48 µs | 28.7 µs | 12× |
| ReadRequest 100 nodes: decode | 12.7 µs | 40.7 µs | 3.2× |
| ReadRequest 100 nodes: byte_len / binaryStoreSize | 0.25 µs | 15.7 µs | 63× |
| ReadResponse 100 values: encode | 2.14 µs | 23.1 µs | 11× |
| ReadResponse 100 values: decode | 4.67 µs | 59.6 µs | 13× |
| PublishResponse 1000 notifications: encode | 54.8 µs | 193 µs | 3.5× |
| PublishResponse 1000 notifications: decode | 47.3 µs | 408 µs | 8.6× |
| Variant Double[1000]: encode | **0.19 µs** (was 3.32 µs) | 0.40 µs | 2.1× |
| Variant Double[1000]: decode | 2.03 µs | 4.46 µs | 2.2× |
| NodeId parse `i=2258` | 21 ns | 206 ns | 10× |
| NodeId parse `ns=1;s=Demo.Static.Scalar.Double` | 38 ns | 319 ns | 8× |
| NodeId parse `ns=2;g=<guid>` | 139 ns | 998 ns | 7× |
| NodeId to_string | 154 ns | **66 ns** | 0.4× |
| NodeId encode (string id) | 13 ns | 435 ns | 33× |

## Profiling and fixes

`perf` is not installed on this machine and `perf_event_paranoid` is 3. The Rust server was
profiled with [pprof-rs](https://github.com/tikv/pprof-rs), which samples with SIGPROF.
The harness lives outside the repository: a small binary links
`opcua_rs_bench::server::run` (public for this purpose) inside a `pprof::ProfilerGuard` and
writes a flamegraph at exit. No profiler dependency is added to the workspace. With `perf`,
you can do the same with
`perf record -g target/release/bench_server ...` (build with `CARGO_PROFILE_RELEASE_DEBUG=true`).

| Load (1 server CPU) | What the profile showed | Action |
|---|---|---|
| Read, 100 nodes | About 30 % of samples in SipHash: `HashMap<NodeId, Node>` with `RandomState`, through `make_hash` and `Hasher::write_str`. Then `ReadValueId` decode (string NodeIds allocate) and `DataValue` clones. | **Fixed**: the node, supertype and watcher maps use `foldhash::fast::RandomState` (per-process random seed). The keys are server-defined: clients cannot add nodes, and watchers exist only for existing nodes. |
| Read, 1 node | No single hotspot above 7 %. The cost is spread over per-request plumbing: one tokio task per request, the mpsc channel to the writer task, the socket write, and `SessionManager::find_for_request`. | None. Batching these would be a redesign of the request pipeline, not a small fix. |
| Subscriptions, 100 k/s | 20 % of a core in total, most of it in the subscription task: `FuturesUnordered` of `watch::Receiver`s, `select!` and `Notify` bookkeeping. | Tried to drain all ready watches per wake-up under one lock. There was **no measurable gain** (200 k/s scenario: 73 – 79 % CPU with the change, 66 – 73 % without), so it was **reverted**. The regression test written for it was kept: 700 items updated in one batch, each reported exactly once. |
| Codec | `Variant` numeric arrays were encoded one element at a time: a capacity check and an 8-byte `put_slice` for each element. | **Fixed**: little-endian conversion into a 512-byte stack block, then one copy per block. The bytes are identical, checked by a test against element-wise encoding around the block boundaries. Double[1000] encode: 3.32 µs → 0.19 µs. |

What the foldhash fix changes, end to end, for the Rust server alone (configuration A,
3 runs each, interleaved):

| | before | after |
|---|---|---|
| Read 100 nodes: requests/s | 16.6 k [16.1 – 17.4 k] | 18.0 k [17.6 – 18.8 k] |
| Read 1 node: requests/s | 58.0 k [56.5 – 64.1 k] | 64.8 k [54.3 – 66.7 k] |

The address-space operations themselves are about 30 % faster (criterion). End to end, the
gain is about +5 – 10 %, the same order as the run-to-run noise on this shared machine.
Treat it as a likely but not proven improvement.

Remaining candidates, not changed here:

* `NodeId::to_string` uses `format!`; node-opcua is 2.3× faster here.
* `ReadValueId` decode allocates for string NodeIds and the `QualifiedName`.
* The per-request `tokio::spawn` in the server connection loop.
* The `SessionManager` maps still use SipHash. The authentication token is a client-supplied
  key, so a change there needs a security review.

## Caveats

* **One machine, shared.** The client and the server ran on the same host, over loopback,
  while other heavy builds were running. CPU pinning separates the server and client CPUs,
  but not caches, memory bandwidth or the hypervisor. Expect ±10 % between runs, and more
  for p99 latencies and for the 1-node read.
* **Same client for both servers.** The opcua-rs load client is the measuring instrument.
  When a server is not saturated, the client can be the limit; in the tables above, every
  server was at 93 – 100 % CPU, except the subscription scenario, where the rate is fixed.
  How fast the client itself is (Rust client vs node-opcua client) was **not** measured.
* **Single-threaded node-opcua.** In configuration A, each server gets one core, which
  compares the work done per core. In configuration B, the Rust server scales to 2 cores.
  node-opcua cannot without clustering, and clustering is not used here.
* **Defaults.** node-opcua keeps per-session diagnostics in its address space and samples on
  timers. Other node-opcua settings might change its connection-rate and latency numbers.
  No tuning was attempted beyond raising the limits.
* The latency of the subscription scenario includes the publishing interval. It shows how
  long a change waits before it is delivered, not a network round trip.
* Versions: the load tests ran on opcua-rs with the foldhash fix (commit
  `perf(address-space): foldhash for the node maps instead of SipHash`); the codec tables
  ran on the final branch, which also has the Variant array fix. node-opcua was 2.197.1 on
  Node.js 22.17.0.

## Conclusion

On this hardware, opcua-rs is 2× to 3.5× faster than node-opcua per core for Read, and
scales to more cores. It sustains 100 k notifications/s with a fifth of the CPU, with 2× lower
median and 4× lower p99 latency. It accepts connections 8× faster with SignAndEncrypt and
60× faster without security, and uses about 10× less memory per session and at startup.
node-opcua is ahead only at NodeId string formatting. Three hotspots were found by
profiling: NodeId hashing and numeric array encoding were fixed; the subscription-task
batching was tried, showed no gain, and was reverted. The numbers come from a noisy shared
VM, so expect differences of 2× and more to hold elsewhere, and treat differences of a few
percent as noise.
