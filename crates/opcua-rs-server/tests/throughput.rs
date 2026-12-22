//! Read throughput with concurrent in-process clients (not run by default):
//!
//! ```text
//! cargo test --release -p opcua-rs-server --test throughput -- --ignored --nocapture
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::*;
use common::{MessageSecurityMode, SecurityPolicy};
use opcua_rs_types::*;

async fn run(
    policy: SecurityPolicy,
    mode: MessageSecurityMode,
    clients: usize,
    in_flight: usize,
    nodes: usize,
) {
    let server = start().await;
    let requests = Arc::new(AtomicU64::new(0));
    let duration = Duration::from_secs(3);
    let mut tasks = Vec::new();
    for _ in 0..clients {
        let mut c = Client::connect(&server, policy, mode).await;
        c.create_session().await;
        c.activate_anonymous().await.unwrap();
        let c = Arc::new(c);
        for _ in 0..in_flight {
            let c = c.clone();
            let requests = requests.clone();
            let ids = vec![ReadValueId::value_of(server.nodes.double.clone()); nodes];
            tasks.push(tokio::spawn(async move {
                let t0 = Instant::now();
                while t0.elapsed() < duration {
                    let r = c.read(ids.clone()).await.unwrap();
                    assert_eq!(r.len(), nodes);
                    requests.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }
    }
    let t0 = Instant::now();
    for t in tasks {
        t.await.unwrap();
    }
    let secs = t0.elapsed().as_secs_f64();
    let n = requests.load(Ordering::Relaxed) as f64;
    println!(
        "{} {:?}: {clients} channels x {in_flight} in flight, {nodes} nodes/read: {:.0} reads/s, {:.0} values/s",
        policy.name(),
        mode,
        n / secs,
        n * nodes as f64 / secs
    );
    server.handle.shutdown().await;
}

/// 20 subscriptions x 1000 monitored items on 1000 variables updated every 100 ms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark"]
async fn monitored_items_scale() {
    use opcua_rs_address_space::{VariableOptions, VariableValue};
    let server = start_with(|b| {
        b.allow_anonymous(true).limits(opcua_rs_server::ServerLimits {
            max_monitored_items_per_call: 1000,
            ..Default::default()
        })
    })
    .await;
    let vars: Vec<NodeId> = {
        let mut space = server.handle.address_space().write();
        let mut n = space.namespace(server.nodes.ns);
        (0..1000)
            .map(|i| {
                n.add_variable(VariableOptions {
                    browse_name: format!("V{i}"),
                    organized_by: Some(server.nodes.folder.clone()),
                    data_type: DataTypeId::Double.into(),
                    access_level: AccessLevelType::CURRENT_READ,
                    value: VariableValue::Static(DataValue::new(0.0f64)),
                    ..Default::default()
                })
                .unwrap()
            })
            .collect()
    };
    let c = Arc::new(Client::anonymous(&server).await);
    let subs = 20;
    for _ in 0..subs {
        let s = c.create_subscription(100.0, 600, 10).await;
        let items = vars
            .iter()
            .enumerate()
            .map(|(i, v)| MonitoredItemCreateRequest {
                item_to_monitor: ReadValueId::value_of(v.clone()),
                monitoring_mode: MonitoringMode::Reporting,
                requested_parameters: MonitoringParameters {
                    client_handle: i as u32,
                    sampling_interval: 100.0,
                    queue_size: 1,
                    discard_oldest: true,
                    ..Default::default()
                },
            })
            .collect();
        let r = c
            .send(CreateMonitoredItemsRequest {
                request_header: c.header(),
                subscription_id: s.subscription_id,
                timestamps_to_return: TimestampsToReturn::Both,
                items_to_create: Some(items),
            })
            .await;
        assert!(r.service_result().is_good());
    }
    assert_eq!(server.handle.metrics().monitored_items, 20_000);
    let notifications = Arc::new(AtomicU64::new(0));
    let duration = Duration::from_secs(5);
    let t0 = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let c = c.clone();
        let notifications = notifications.clone();
        tasks.push(tokio::spawn(async move {
            let mut acks = Vec::new();
            while t0.elapsed() < duration {
                let r = c.publish(std::mem::take(&mut acks)).await.unwrap();
                let n: usize = r
                    .notification_message
                    .notification_data
                    .iter()
                    .flatten()
                    .filter_map(|eo| {
                        eo.decode_inner::<DataChangeNotification>(&DecodingOptions::default())
                            .ok()
                    })
                    .map(|d| d.monitored_items.map_or(0, |m| m.len()))
                    .sum();
                if n > 0 {
                    acks.push(SubscriptionAcknowledgement {
                        subscription_id: r.subscription_id,
                        sequence_number: r.notification_message.sequence_number,
                    });
                }
                notifications.fetch_add(n as u64, Ordering::Relaxed);
            }
        }));
    }
    let space = server.handle.address_space().clone();
    let mut k = 0.0f64;
    while t0.elapsed() < duration {
        k += 1.0;
        {
            let mut s = space.write();
            for v in &vars {
                s.set_value(v, DataValue::new_now(k));
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for t in tasks {
        t.await.unwrap();
    }
    let secs = t0.elapsed().as_secs_f64();
    println!(
        "20 000 monitored items, 10 000 value changes/s: {:.0} notifications/s delivered",
        notifications.load(Ordering::Relaxed) as f64 / secs
    );
    server.handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark"]
async fn read_throughput() {
    run(SecurityPolicy::None, MessageSecurityMode::None, 8, 8, 1).await;
    run(SecurityPolicy::None, MessageSecurityMode::None, 8, 8, 100).await;
    run(
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
        8,
        8,
        1,
    )
    .await;
}
