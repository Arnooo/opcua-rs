//! The `opcua-rs` command: an OPC UA client for the terminal and a packet decoder.
//!
//! The binary only calls [`run`]. The modules are public for the tests, the fuzzing of
//! [`decode`] and programs embedding the decoder; this is not a stable API. Documentation of the
//! command: `docs/CLI.md`.
//!
//! Everything received from a server is untrusted: it is bounded by the client, and
//! [`output`] removes the control characters before anything reaches the terminal.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod args;
mod commands;
mod connect;
pub mod decode;
mod error;
pub mod output;
mod pki;
pub mod value;

pub use error::{CliError, ExitStatus};

use args::{Cli, Command};
use output::Output;

/// Runs a parsed command, writing its results to `out`.
pub async fn run(cli: Cli, out: &mut Output) -> Result<(), CliError> {
    let Cli { global, command } = cli;
    match command {
        Command::Discover(a) => commands::discovery::discover(&global, &a, out).await,
        Command::Endpoints(a) => commands::discovery::endpoints(&global, &a, out).await,
        Command::Browse(a) => commands::browse::browse(&global, &a, out).await,
        Command::Crawl(a) => commands::browse::crawl(&global, &a, out).await,
        Command::Read(a) => commands::attributes::read(&global, &a, out).await,
        Command::Write(a) => commands::attributes::write(&global, &a, out).await,
        Command::Call(a) => commands::attributes::call(&global, &a, out).await,
        Command::Subscribe(a) => commands::subscribe::subscribe(&global, &a, out).await,
        Command::Events(a) => commands::subscribe::events(&global, &a, out).await,
        Command::History(a) => commands::history::history(&global, &a, out).await,
        Command::Pki(a) => pki::run(&global, &a, out),
        Command::Decode(a) => decode::run(&a, out),
    }
}
