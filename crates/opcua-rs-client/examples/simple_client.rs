//! Simple OPC UA client: connect, browse Objects, read ServerStatus, write, call, subscribe
//! and print 10 changes, close.
//!
//! ```text
//! cargo run -p opcua-rs-client --example simple_client -- [url] [policy] [mode] [user password]
//! # e.g. opc.tcp://localhost:4842/UA/Server Basic256Sha256 SignAndEncrypt user1 password1
//! ```
//!
//! Works with the node-opcua sample server of `tests/interop_node` (namespace 1:
//! `Counter`, `Writable`, `MyDevice.Add`). The client PKI is `./pki-client`; the server
//! certificate is trusted on first use (demo only).

use std::error::Error;
use std::time::Duration;

use futures::StreamExt;
use opcua_rs_client::*;

fn parse_policy(s: &str) -> Result<SecurityPolicy, Box<dyn Error>> {
    SecurityPolicy::from_uri(&format!("http://opcfoundation.org/UA/SecurityPolicy#{s}"))
        .ok_or_else(|| format!("unknown security policy {s}").into())
}

fn parse_mode(s: &str) -> Result<MessageSecurityMode, Box<dyn Error>> {
    match s {
        "None" => Ok(MessageSecurityMode::None),
        "Sign" => Ok(MessageSecurityMode::Sign),
        "SignAndEncrypt" => Ok(MessageSecurityMode::SignAndEncrypt),
        _ => Err(format!("unknown mode {s}").into()),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize, default: &str| args.get(i).cloned().unwrap_or_else(|| default.to_string());
    let url = arg(0, "opc.tcp://localhost:4842/UA/Server");
    let policy = parse_policy(&arg(1, "None"))?;
    let mode = parse_mode(&arg(2, "None"))?;
    let identity = match (args.get(3), args.get(4)) {
        (Some(user), Some(password)) => IdentityToken::user_name(user.as_str(), password.as_str()),
        _ => IdentityToken::Anonymous,
    };

    let client = Client::builder()
        .application_name("opcua-rs simple client")
        .application_uri("urn:localhost:opcua-rs:simple-client")
        .pki_dir("./pki-client")
        .security(policy, mode)
        .identity(identity)
        .trust_server_certificate_on_first_use(true)
        .verify_server_host_name(false)
        .build()?;

    for e in client.get_endpoints(&url).await? {
        println!(
            "endpoint {} {:?} {}",
            e.endpoint_url, e.security_mode, e.security_policy_uri
        );
    }
    let session = client.connect(&url).await?;
    println!("session {} ({:?})", session.session_id(), session.security());

    // browse Objects
    for r in session.browse_children(&ObjectId::ObjectsFolder.into()).await? {
        println!("  Objects/{} -> {}", r.browse_name, r.node_id.node_id);
    }

    // read ServerStatus
    let status = session.server_status().await?;
    println!(
        "server {} state {:?} current time {}",
        status.build_info.product_name, status.state, status.current_time
    );
    let namespaces = session.read_namespace_array().await?;
    println!("namespaces {namespaces:?}");
    let state = session
        .translate_browse_path("/Objects/Server.ServerStatus.State")
        .await?;
    println!("ServerStatus.State is {state}");

    // write and read back
    let writable = NodeId::string(1, "Writable");
    let result = session.write_value(&writable, 3.25f64).await?;
    println!(
        "write {result}, read back {:?}",
        session.read_value(&writable).await?.value
    );

    // call MyDevice.Add(2, 3)
    let r = session
        .call(
            &NodeId::string(1, "MyDevice"),
            &NodeId::string(1, "Add"),
            vec![Variant::Double(2.0), Variant::Double(3.0)],
        )
        .await?;
    println!("Add(2, 3) = {:?} ({})", r.output_arguments, r.status_code);

    // subscribe and print 10 changes
    let sub = session
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(100),
            ..Default::default()
        })
        .await?;
    let mut items = sub
        .monitor(vec![
            MonitoredItemRequest::value(NodeId::string(1, "Counter"))
                .sampling_interval(Duration::from_millis(100)),
        ])
        .await?;
    for _ in 0..10 {
        match tokio::time::timeout(Duration::from_secs(5), items.next()).await {
            Ok(Some(change)) => println!("  {} = {:?}", change.item, change.value.value),
            _ => return Err("no data change".into()),
        }
    }
    sub.delete().await?;
    session.close().await?;
    println!("OK");
    Ok(())
}
