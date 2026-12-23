//! `opcua-rs`: see the library and `docs/CLI.md`.

use std::process::ExitCode;

use clap::Parser;
use opcua_rs_cli::args::Cli;
use opcua_rs_cli::output::{Output, sanitize};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut out = Output::stdout(cli.global.json);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime
        .block_on(opcua_rs_cli::run(cli, &mut out))
        .and_then(|()| out.flush());
    // a prompt or a blocking read must not delay the end
    runtime.shutdown_timeout(std::time::Duration::from_millis(100));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            for line in e.to_string().lines() {
                eprintln!("{}", sanitize(line));
            }
            e.exit_status()
        }
    }
}
