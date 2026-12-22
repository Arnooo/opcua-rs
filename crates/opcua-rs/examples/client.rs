//! Minimal client using the `opcua_rs` facade, for the `server` example of this crate
//! (see `opcua-rs-client/examples/simple_client.rs` for a complete one).
//!
//! ```text
//! cargo run -p opcua-rs --example client -- [url]
//! ```
//!
//! Connects with `Basic256Sha256 / SignAndEncrypt` as `user1` (password from
//! `OPCUA_USER1_PASSWORD`, default `password1`), reads `MyDevice.Temperature` and prints
//! five changes. The server certificate is trusted on first use (demo only).

use std::error::Error;
use std::time::Duration;

use opcua_rs::prelude::*;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "opc.tcp://localhost:4840/UA/MyServer".into());
    let password = std::env::var("OPCUA_USER1_PASSWORD").unwrap_or_else(|_| "password1".into());
    let client = Client::builder()
        .application_name("opcua-rs facade client")
        .application_uri("urn:localhost:opcua-rs:facade-client")
        .pki_dir("./pki-client")
        .security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .identity(IdentityToken::user_name("user1", password.as_str()))
        .trust_server_certificate_on_first_use(true)
        .build()?;
    let session = client.connect(&url).await?;

    let status = session.server_status().await?;
    println!("server state {:?}", status.state);
    let ns = session
        .read_namespace_array()
        .await?
        .iter()
        .position(|uri| uri == "urn:my-server")
        .ok_or("namespace urn:my-server not found")?;
    let temperature = session
        .translate_browse_path(&format!("/Objects/{ns}:MyDevice.{ns}:Temperature"))
        .await?;
    println!(
        "temperature = {:?}",
        session.read_value(&temperature).await?.value
    );

    let sub = session
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(100),
            ..Default::default()
        })
        .await?;
    let mut items = sub
        .monitor(vec![MonitoredItemRequest::value(temperature)])
        .await?;
    for _ in 0..5 {
        match items.recv().await {
            Some(change) => println!("changed: {:?}", change.value.value),
            None => break,
        }
    }
    sub.delete().await?;
    session.close().await?;
    Ok(())
}
