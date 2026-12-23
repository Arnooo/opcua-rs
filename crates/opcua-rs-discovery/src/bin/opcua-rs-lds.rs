//! Local Discovery Server program: see `opcua-rs-lds --help`.

#![forbid(unsafe_code)]

use std::error::Error;
use std::net::IpAddr;
use std::process::ExitCode;
use std::time::Duration;

use opcua_rs_discovery::{DiscoveryServer, DiscoveryServerBuilder, PkiOptions, RegistryLimits};

const HELP: &str = "\
OPC UA Local Discovery Server (opcua-rs)

Usage: opcua-rs-lds [options]

  --url <url>               address to listen on
                            (default opc.tcp://localhost:4840/UADiscovery: this machine only)
  --host <name>             host name in the advertised URLs
  --uri <uri>               application URI (default urn:<machine>:opcua-rs-lds)
  --pki <folder>            certificates (default ./pki-lds). A server can register once its
                            certificate is moved from rejected/ to trusted/certs/
  --lifetime <seconds>      registrations not renewed are forgotten (default 600)
  --max-registrations <n>   registered servers (default 1000)
  --semaphore-dir <folder>  accept the semaphore files of this folder (repeatable)
  --mdns <address>          announce and search servers with mDNS on the network interface that
                            has this IPv4 address (needs the Cargo feature mdns)
  --accept-any              trust every certificate: development only
  -h, --help                this text
  -V, --version             version

Logs: RUST_LOG (default info).";

fn mdns(builder: DiscoveryServerBuilder, address: IpAddr) -> Result<DiscoveryServerBuilder, String> {
    #[cfg(feature = "mdns")]
    if let IpAddr::V4(v4) = address {
        return Ok(builder.mdns(opcua_rs_discovery::mdns::MdnsOptions::new(v4)));
    }
    #[cfg(feature = "mdns")]
    let reason = "--mdns needs an IPv4 address";
    #[cfg(not(feature = "mdns"))]
    let reason = "--mdns: this program was built without the feature mdns";
    drop(builder);
    Err(format!("{reason} ({address})"))
}

/// `None` when only a text was asked for.
fn parse(mut args: impl Iterator<Item = String>) -> Result<Option<DiscoveryServerBuilder>, String> {
    let mut b = DiscoveryServer::builder().pki_dir("./pki-lds");
    while let Some(a) = args.next() {
        let mut value = || args.next().ok_or(format!("{a} needs a value"));
        let number = |s: String| s.parse::<u32>().map_err(|_| format!("{a}: {s} is not a number"));
        b = match a.as_str() {
            "--url" => b.endpoint_url(value()?),
            "--host" => b.advertised_host(value()?),
            "--uri" => b.application_uri(value()?),
            "--pki" => b.pki_dir(value()?),
            "--lifetime" => b.registration_lifetime(Duration::from_secs(number(value()?)?.into())),
            "--max-registrations" => b.registry_limits(RegistryLimits {
                max_registrations: number(value()?)?.try_into().unwrap_or(usize::MAX),
                ..Default::default()
            }),
            "--semaphore-dir" => b.semaphore_dir(value()?),
            "--mdns" => {
                let v = value()?;
                mdns(
                    b,
                    v.parse().map_err(|_| format!("--mdns: {v} is not an address"))?,
                )?
            }
            "--accept-any" => b.pki_options(PkiOptions {
                auto_accept_unknown: true,
                ..Default::default()
            }),
            "-h" | "--help" => {
                println!("{HELP}");
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("opcua-rs-lds {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            _ => return Err(format!("unknown option {a} (see --help)")),
        };
    }
    Ok(Some(b))
}

async fn stop_signal() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn run(builder: DiscoveryServerBuilder) -> Result<(), Box<dyn Error>> {
    let lds = builder.build()?.start().await?;
    println!("READY {}", lds.endpoint_url());
    stop_signal().await;
    lds.shutdown().await;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let result = match parse(std::env::args().skip(1)) {
        Ok(None) => return ExitCode::SUCCESS,
        Ok(Some(b)) => run(b).await,
        Err(e) => Err(e.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("opcua-rs-lds: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse;

    fn ok(args: &[&str]) -> bool {
        parse(args.iter().map(|s| (*s).to_owned())).is_ok()
    }

    #[test]
    fn arguments() {
        assert!(ok(&[
            "--url",
            "opc.tcp://localhost:1",
            "--lifetime",
            "5",
            "--accept-any"
        ]));
        assert!(!ok(&["--url"]));
        assert!(!ok(&["--lifetime", "x"]));
        assert!(!ok(&["--what"]));
        assert!(!ok(&["--mdns", "eth0"]));
        assert_eq!(ok(&["--mdns", "127.0.0.1"]), cfg!(feature = "mdns"));
    }
}
