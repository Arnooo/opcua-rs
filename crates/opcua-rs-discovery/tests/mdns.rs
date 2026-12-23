//! Multicast discovery with real sockets, on the loopback interface of a network namespace of
//! its own: nothing is sent to the real network.

#![cfg(all(feature = "mdns", target_os = "linux"))]
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::net::Ipv4Addr;
use std::process::Command;
use std::time::Duration;

use common::*;
use opcua_rs_client::Client;
use opcua_rs_discovery::mdns::{Mdns, MdnsOptions, ServiceAnnouncement};

const INSIDE: &str = "OPCUA_RS_TEST_NETNS";
const SETUP: &str =
    "ip link set lo up && ip link set lo multicast on && ip route add 224.0.0.0/4 dev lo && exec \"$@\"";

/// Runs [`in_namespace`] again below `unshare`.
#[test]
fn multicast_on_loopback() {
    let unshare = |args: &[&str]| {
        let mut c = Command::new("unshare");
        c.args(["-rn", "sh", "-c"]).args(args);
        c
    };
    let probe = unshare(&["ip link set lo up"]).output();
    if !probe.is_ok_and(|o| o.status.success()) {
        eprintln!("SKIPPED: no network namespace available (unshare -rn)");
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let out = unshare(&[SETUP, "sh", exe.to_str().unwrap()])
        .args(["--exact", "in_namespace", "--ignored", "--nocapture"])
        .env(INSIDE, "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("1 passed"), "{text}");
}

fn options(host: &str) -> MdnsOptions {
    let mut o = MdnsOptions::new(Ipv4Addr::LOCALHOST);
    o.host_name = Some(host.into());
    o.search_interval = Duration::from_secs(1);
    o
}

fn names(m: &Mdns) -> Vec<String> {
    let mut v: Vec<String> = m
        .found_servers()
        .iter()
        .map(|s| s.server_name.as_str().to_owned())
        .collect();
    v.sort();
    v
}

#[tokio::test]
#[ignore = "run by multicast_on_loopback in a network namespace"]
async fn in_namespace() {
    assert!(std::env::var_os(INSIDE).is_some(), "only in a network namespace");
    let devices = std::fs::read_to_string("/proc/net/dev").unwrap();
    assert_eq!(
        devices.lines().skip(2).count(),
        1,
        "only the loopback interface: {devices}"
    );

    assert!(Mdns::start(MdnsOptions::new(Ipv4Addr::UNSPECIFIED)).is_err());
    let other = Mdns::start(options("other")).unwrap();
    let url = "opc.tcp://localhost:4999/UA/Other";
    other.set(
        "o",
        ServiceAnnouncement::new("Other", url, ["DA", "HD"])
            .into_iter()
            .collect(),
    );
    let lds = start_lds(|b| b.mdns(options("ldshost"))).await;
    let a = identity("urn:a");
    lds.trust(&a.0);
    let channel = lds.secure(&a).await;
    assert!(register(&channel, registered("urn:a")).await.is_good());

    // the other machine sees the discovery server and the registered server
    eventually("announced", || names(&other).len() == 2).await;
    assert!(names(&other).contains(&"Name".to_owned()));
    let found = other.found_servers();
    let this = found.iter().find(|s| s.server_name.as_str() == "Name").unwrap();
    assert_eq!(this.discovery_url.as_str(), "opc.tcp://ldshost.local:4841");
    assert_eq!(this.server_capabilities.as_ref().unwrap()[0].as_str(), "NA");

    // clients of the discovery server see the server of the other machine
    let client = Client::builder().build().unwrap();
    let mut servers = Vec::new();
    for _ in 0..100 {
        servers = client
            .find_servers_on_network(&lds.url(), 0, &[], 10)
            .await
            .unwrap()
            .servers;
        if servers.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(servers.len(), 2, "{servers:?}");
    let hd = client
        .find_servers_on_network(&lds.url(), 0, &["hd"], 10)
        .await
        .unwrap();
    assert_eq!(
        hd.servers[0].discovery_url.as_str(),
        "opc.tcp://other.local:4999/UA/Other"
    );
    // FindServers only tells about the registered ones
    assert_eq!(client.find_servers(&lds.url(), &[]).await.unwrap().len(), 2);

    // goodbyes
    other.shutdown().await;
    let mut left = 2;
    for _ in 0..100 {
        left = client
            .find_servers_on_network(&lds.url(), 0, &[], 10)
            .await
            .unwrap()
            .servers
            .len();
        if left == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(left, 1);
    let watcher = Mdns::start(options("watcher")).unwrap();
    eventually("found by a query", || names(&watcher).len() == 2).await;
    lds.handle.shutdown().await;
    eventually("withdrawn", || names(&watcher).is_empty()).await;
    watcher.shutdown().await;
}
