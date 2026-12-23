//! Lists the servers known by a discovery server, then connects to one of them.
//!
//! ```text
//! cargo run -p opcua-rs-discovery --example find_servers -- opc.tcp://localhost:4840 [server uri]
//! ```

use std::error::Error;

use opcua_rs_client::Client;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let url = args
        .next()
        .ok_or("usage: find_servers <discovery url> [server uri]")?;
    let client = Client::builder().build()?;
    for s in client.find_servers(&url, &[]).await? {
        let urls: Vec<&str> = s.discovery_urls.iter().flatten().map(|u| u.as_str()).collect();
        println!(
            "SERVER {} {:?} {:?} {}",
            s.application_uri,
            s.application_name.text.as_str(),
            s.application_type,
            urls.join(",")
        );
    }
    match client.find_servers_on_network(&url, 0, &[], 100).await {
        Ok(n) => {
            for s in n.servers {
                let caps: Vec<&str> = s
                    .server_capabilities
                    .iter()
                    .flatten()
                    .map(|c| c.as_str())
                    .collect();
                println!(
                    "NETWORK {} {:?} {} {}",
                    s.record_id,
                    s.server_name.as_str(),
                    s.discovery_url,
                    caps.join(",")
                );
            }
        }
        Err(e) => println!("NETWORK error {e}"),
    }
    if let Some(uri) = args.next() {
        let session = client.connect_with_discovery(&url, &uri).await?;
        println!("CONNECTED {:?}", session.server_status().await?.state);
        session.close().await?;
    }
    Ok(())
}
