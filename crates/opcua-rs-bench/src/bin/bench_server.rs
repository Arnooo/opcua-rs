//! opcua-rs benchmark server: the same namespace as `bench/node_server.mjs`.
//!
//! ```text
//! cargo run --release -p opcua-rs-bench --bin bench_server -- \
//!     [--port 4850] [--vars 1000] [--update-ms 100] [--pki ./pki-rust] [--threads N]
//!     [--max-sessions 5000]
//! ```
//!
//! * application URI `urn:opcua-rs:bench-server` = namespace 1;
//! * folder `Objects/Bench` with `ns=1;s=V0` ... `ns=1;s=V<vars-1>` (Double, read only);
//! * every `--update-ms` (0 = never) all variables get the same new value with a source
//!   timestamp of "now" (`set_value`, one write lock for the whole batch);
//! * endpoints None/None and Basic256Sha256/SignAndEncrypt, anonymous allowed, unknown client
//!   certificates accepted (**benchmark only**);
//! * session / connection / subscription limits raised to the same values as the node-opcua
//!   bench server, so that the limits are not what is measured (security checks unchanged);
//! * `--threads N`: tokio worker threads (default: number of CPUs).
//!
//! Prints `READY <endpoint url> pid=<pid>` once listening; Ctrl-C / SIGTERM: shutdown.
//! Logs: `RUST_LOG` (default `warn`).

use std::error::Error;

use opcua_rs_bench::Flags;

fn main() -> Result<(), Box<dyn Error>> {
    let flags = Flags::parse(std::env::args().skip(1));
    let threads: usize = flags.get("threads", 0)?;
    let mut rt = tokio::runtime::Builder::new_multi_thread();
    rt.enable_all();
    if threads > 0 {
        rt.worker_threads(threads);
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();
    rt.build()?.block_on(opcua_rs_bench::server::run(&flags))
}
