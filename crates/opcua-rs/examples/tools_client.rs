//! Client of the tools interoperability scenario (`tests/interop/scenarios/tools`): crawler,
//! proxies, alias names and aggregate filters against the device of `tools_server` or of the
//! node-opcua server of the scenario.
//!
//! ```text
//! cargo run -p opcua-rs --example tools_client -- <url>
//! ```
//!
//! Prints one `PASS`, `FAIL` or `INFO` line per check; exit code 1 when one fails.

use std::error::Error;
use std::process::ExitCode;
use std::time::Duration;

use opcua_rs::client::crawler::Crawler;
use opcua_rs::client::proxy::NodeProxy;
use opcua_rs::client::{LocalSession, PseudoSession};
use opcua_rs::prelude::*;

struct Report {
    failed: bool,
}

impl Report {
    fn check(&mut self, name: &str, ok: bool, detail: impl std::fmt::Display) {
        println!("{} {name}: {detail}", if ok { "PASS" } else { "FAIL" });
        self.failed |= !ok;
    }
}

async fn crawler(session: &Session, r: &mut Report) -> Result<(), Box<dyn Error>> {
    let limits = session.operation_limits().await?;
    let tree = Crawler::new(session)
        .attributes([AttributeId::Value])
        .crawl(ObjectId::RootFolder)
        .await?;
    let s = tree.summary;
    r.check(
        "crawler",
        tree.len() > 1000 && s.failed == 0 && s.limit.is_none(),
        format!(
            "{} nodes, {} references, MaxNodesPerBrowse {}",
            s.nodes, s.references, limits.max_nodes_per_browse
        ),
    );
    for n in tree.iter() {
        let status = n.attribute(AttributeId::Value).map(DataValue::status);
        if status.is_some_and(|s| s.code() == StatusCode::BAD_DECODING_ERROR) {
            println!("INFO malformed value: {} {}", n.node_id, n.browse_name);
        }
    }
    let set_point = tree.iter().find(|n| n.browse_name.name.as_str() == "SetPoint");
    r.check(
        "crawler values",
        set_point.is_some_and(|n| matches!(n.value(), Some(Variant::Double(_)))),
        "SetPoint",
    );
    // the standard nodes of our own address space, through the same code
    let space = opcua_rs::address_space::AddressSpace::new_standard()?;
    let space = std::sync::Arc::new(parking_lot::RwLock::new(space));
    let local = LocalSession::new(space, Default::default());
    let ours = Crawler::new(&local)
        .crawl(ObjectId::ObjectTypesFolder)
        .await?
        .len();
    let theirs = Crawler::new(session)
        .crawl(ObjectId::ObjectTypesFolder)
        .await?
        .len();
    println!("INFO object types: {theirs} nodes on the server, {ours} in our nodeset");
    Ok(())
}

async fn proxy(session: &Session, ns: usize, r: &mut Report) -> Result<(), Box<dyn Error>> {
    let device = NodeProxy::from_path(session, &format!("/Objects/{ns}:Device")).await?;
    let set_point = device.variable("SetPoint").await?;
    set_point.set(12.5).await?;
    let v: f64 = set_point.get().await?;
    r.check("proxy variable", v == 12.5, v);
    let add = device.method("Add").await?;
    let out = add.call(&[("b", 2.5.into()), ("a", 1.0.into())]).await?;
    r.check(
        "proxy method",
        out.get("sum") == Some(&Variant::Double(3.5)),
        format!("{out:?}"),
    );
    let e = add.call(&[("a", 1i32.into()), ("b", 1.0.into())]).await;
    r.check(
        "proxy argument check",
        matches!(e, Err(ClientError::Config(_))),
        format!("{e:?}"),
    );
    let sub = session.create_subscription(options()).await?;
    let mut changes = device.variable("Ramp").await?.monitor(&sub).await?;
    let mut n = 0;
    while n < 3
        && tokio::time::timeout(Duration::from_secs(5), changes.recv())
            .await?
            .is_some()
    {
        n += 1;
    }
    r.check("proxy subscription", n == 3, format!("{n} changes"));
    sub.delete().await?;
    Ok(())
}

fn options() -> SubscriptionOptions {
    SubscriptionOptions {
        publishing_interval: Duration::from_millis(100),
        ..Default::default()
    }
}

async fn aliases(session: &Session, r: &mut Report) -> Result<(), Box<dyn Error>> {
    let found = session.find_alias(ObjectId::TagVariables, "TAG%").await?;
    r.check("find_alias", found.len() == 1, format!("{found:?}"));
    let nodes = session.resolve_alias("TAG-1").await?;
    let value = match nodes.first() {
        Some(n) => session.read_value(n).await?.value,
        None => None,
    };
    r.check(
        "resolve_alias",
        nodes.len() == 1 && value == Some(Variant::Double(12.5)),
        format!("{nodes:?}"),
    );
    Ok(())
}

async fn aggregates(session: &Session, ramp: NodeId, r: &mut Report) -> Result<(), Box<dyn Error>> {
    let sub = session.create_subscription(options()).await?;
    let mut items = sub
        .monitor(vec![
            MonitoredItemRequest::aggregate(
                ramp,
                ObjectId::AggregateFunction_Average,
                Duration::from_millis(500),
            )
            .sampling_interval(Duration::from_millis(50)),
        ])
        .await?;
    let item = items.items.first().ok_or("no item")?.clone();
    let interval = item
        .aggregate
        .as_ref()
        .map_or(0.0, |a| a.revised_processing_interval);
    r.check("aggregate filter accepted", item.status.is_good(), item.status);
    let mut values = Vec::new();
    while values.len() < 4 {
        let Some(c) = tokio::time::timeout(Duration::from_secs(10), items.recv()).await? else {
            break;
        };
        values.push(c.value);
    }
    sub.delete().await?;
    if interval == 0.0 {
        // node-opcua accepts the filter, returns an empty result and sends plain values
        println!("INFO aggregate filter: not applied by this server (empty AggregateFilterResult)");
        return Ok(());
    }
    let times: Vec<i64> = values
        .iter()
        .filter_map(|v| v.source_timestamp)
        .map(|t| t.to_unix_millis())
        .collect();
    r.check(
        "aggregate intervals",
        times.len() == 4
            && times
                .windows(2)
                .all(|w| matches!(w, [a, b] if (b - a - 500).abs() <= 1)),
        format!("{times:?}"),
    );
    let averages: Vec<f64> = values
        .iter()
        .filter_map(|v| f64::try_from(v.value.as_ref()?).ok())
        .collect();
    // +1 every 50 ms: about 10 per interval
    r.check(
        "aggregate values",
        averages
            .windows(2)
            .skip(1)
            .all(|w| matches!(w, [a, b] if (5.0..=15.0).contains(&(b - a)))),
        format!("{averages:?}"),
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<ExitCode, Box<dyn Error>> {
    let url = std::env::args().nth(1).ok_or("url")?;
    let client = Client::builder()
        .application_name("opcua-rs tools client")
        .application_uri("urn:opcua-rs:tools-client")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .build()?;
    let session = client.connect(&url).await?;
    let ns = session
        .read_namespace_array()
        .await?
        .iter()
        .position(|u| u == "urn:opcua-rs:tools")
        .ok_or("namespace not found")?;
    let mut r = Report { failed: false };
    crawler(&session, &mut r).await?;
    proxy(&session, ns, &mut r).await?;
    aliases(&session, &mut r).await?;
    let ramp = NodeId::string(u16::try_from(ns)?, "Ramp");
    aggregates(&session, ramp, &mut r).await?;
    session.close().await?;
    Ok(if r.failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}
