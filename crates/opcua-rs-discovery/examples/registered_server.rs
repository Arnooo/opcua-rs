//! A server that registers with a discovery server.
//!
//! ```text
//! cargo run -p opcua-rs-discovery --example registered_server -- \
//!     opc.tcp://localhost:4840 [--port 4841] [--pki ./pki] [--accept-any] [--no-host-check]
//! ```
//!
//! Without `--accept-any`, the certificates of both sides have to be trusted: move them from
//! `rejected` to `trusted/certs` in the PKI folder of the other side. `--no-host-check` accepts a
//! discovery server whose certificate is for another host name. Stops when its standard
//! input is closed.

use std::error::Error;

use opcua_rs_server::{MessageSecurityMode, PkiOptions, Registration, SecurityPolicy, Server};
use tokio::io::AsyncReadExt;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let (mut url, mut port, mut pki, mut accept_any) = (None, 4841u16, String::from("./pki"), false);
    let mut host_check = true;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--port" => port = args.next().ok_or("--port needs a value")?.parse()?,
            "--pki" => pki = args.next().ok_or("--pki needs a value")?,
            "--accept-any" => accept_any = true,
            "--no-host-check" => host_check = false,
            _ => url = Some(a),
        }
    }
    let discovery_url = url.ok_or("usage: registered_server <discovery url>")?;
    let mut registration = Registration::new(discovery_url).capabilities(["DA", "HD"]);
    registration.verify_host_name = host_check;
    let server = Server::builder()
        .application_name("opcua-rs registered server")
        .application_uri("urn:opcua-rs:registered-server")
        .endpoint_url(format!("opc.tcp://127.0.0.1:{port}/UA/Registered"))
        .advertised_host("localhost")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .pki_dir(pki)
        .pki_options(PkiOptions {
            auto_accept_unknown: accept_any,
            ..Default::default()
        })
        .allow_anonymous(true)
        .register_with(registration)
        .build()?;
    let handle = server.start().await?;
    println!("READY {}", handle.endpoint_url());
    let mut state = handle.watch_registration();
    let report = tokio::spawn(async move {
        while state.changed().await.is_ok() {
            println!("STATE {:?}", *state.borrow_and_update());
        }
    });
    tokio::io::stdin().read_to_end(&mut Vec::new()).await?;
    handle.shutdown().await;
    println!("STATE {:?}", handle.registration());
    report.abort();
    Ok(())
}
