//! Valid requests made to exhaust or block the server (0.2 security audit, findings S-xx of
//! `docs/SECURITY-REVIEW.md`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{MessageSecurityMode, SecurityPolicy, *};
use opcua_rs_server::ServerLimits;
use opcua_rs_types::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The largest value of the standard nodeset (type dictionary, 340 kB), readable by everybody.
fn large_value() -> NodeId {
    NodeId::numeric(0, 8252)
}

/// A TCP proxy to the server which stops passing the responses once `stopped` is set: the client
/// behind it does not read its socket any more.
async fn stalling_proxy(server: std::net::SocketAddr) -> (u16, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stopped = Arc::new(AtomicBool::new(false));
    let stop = stopped.clone();
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) = TcpStream::connect(server).await.unwrap().into_split();
        tokio::spawn(async move { tokio::io::copy(&mut from_client, &mut to_server).await });
        let mut buf = vec![0u8; 16 * 1024];
        while !stop.load(Ordering::Relaxed) {
            let n = from_server.read(&mut buf).await.unwrap_or(0);
            if n == 0 || to_client.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
        futures::future::pending::<()>().await;
    });
    (port, stopped)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_does_not_read_does_not_stop_the_housekeeping() {
    let s = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            min_session_timeout: Duration::from_millis(100),
            ..Default::default()
        })
    })
    .await;
    let (port, stopped) = stalling_proxy(s.addr()).await;
    let url = format!("opc.tcp://localhost:{port}/test");
    let mut c = Client::connect_url(&url, None, SecurityPolicy::None, MessageSecurityMode::None)
        .await
        .unwrap();
    c.create_session_with(600_000.0).await.unwrap();
    c.activate_anonymous().await.unwrap();
    let c = Arc::new(c);
    c.create_subscription(3_600_000.0, 10, 3).await;
    // Publish requests that will expire
    for _ in 0..3 {
        let c = c.clone();
        let mut r = c.publish_request(vec![]);
        r.request_header.timeout_hint = 2_000;
        tokio::spawn(async move { c.channel.send(r.into()).await });
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    stopped.store(true, Ordering::Relaxed);
    // fill the socket buffers, then the queue of the writer
    let read = |n: usize, id: NodeId| ReadRequest {
        request_header: c.header(),
        nodes_to_read: Some(vec![ReadValueId::value_of(id); n]),
        ..Default::default()
    };
    for i in 0..500 {
        let r = if i < 5 {
            read(20, large_value())
        } else {
            read(1, s.nodes.double.clone())
        };
        let c = c.clone();
        tokio::spawn(async move { c.channel.send(r.into()).await });
    }
    tokio::time::sleep(Duration::from_millis(3_000)).await;

    // the sessions of the other clients still expire
    let mut other = Client::connect(&s, SecurityPolicy::None, MessageSecurityMode::None).await;
    other.create_session_with(300.0).await.unwrap();
    other.activate_anonymous().await.unwrap();
    assert_eq!(s.handle.metrics().sessions, 2);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(s.handle.metrics().sessions, 1, "the housekeeping is blocked");
    // and the server stops
    tokio::time::timeout(Duration::from_secs(20), s.handle.shutdown())
        .await
        .expect("the shutdown is blocked");
}

/// CreateSubscription and CreateMonitoredItems overlapping the end of the session or of the
/// subscription: whatever the order, nothing stays counted in the limits of the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlapping_creations_and_deletions_release_the_limits() {
    let s = start().await;
    let items = |c: &Client, subscription_id| CreateMonitoredItemsRequest {
        request_header: c.header(),
        subscription_id,
        timestamps_to_return: TimestampsToReturn::Both,
        items_to_create: Some(vec![
            MonitoredItemCreateRequest {
                item_to_monitor: ReadValueId::value_of(s.nodes.double.clone()),
                monitoring_mode: MonitoringMode::Reporting,
                requested_parameters: MonitoringParameters::default(),
            };
            200
        ]),
    };
    for i in 0..150u64 {
        let mut c = Client::connect(&s, SecurityPolicy::None, MessageSecurityMode::None).await;
        c.create_session().await;
        c.activate_anonymous().await.unwrap();
        let sub = c.create_subscription(1000.0, 100, 10).await.subscription_id;
        let delete = DeleteSubscriptionsRequest {
            request_header: c.header(),
            subscription_ids: Some(vec![sub]),
        };
        let pause = |us| tokio::time::sleep(Duration::from_micros(us));
        let _ = tokio::join!(c.channel.send(items(&c, sub).into()), async {
            pause(i % 50 * 20).await;
            c.channel.send(delete.into()).await
        });
        let create = CreateSubscriptionRequest {
            request_header: c.header(),
            requested_publishing_interval: 100.0,
            ..Default::default()
        };
        let close = CloseSessionRequest {
            request_header: c.header(),
            delete_subscriptions: true,
        };
        let _ = tokio::join!(
            c.channel.send(create.clone().into()),
            c.channel.send(close.into()),
            c.channel.send(create.into())
        );
    }
    // the tasks end at their next publishing cycle
    tokio::time::sleep(Duration::from_secs(1)).await;
    let m = s.handle.metrics();
    assert_eq!((m.sessions, m.subscriptions, m.monitored_items), (0, 0, 0));
}

async fn transfer(c: &Client, ids: Vec<u32>) -> Vec<StatusCode> {
    let r = TransferSubscriptionsRequest {
        request_header: c.header(),
        subscription_ids: Some(ids),
        send_initial_values: false,
    };
    match c.send(r).await {
        ServiceResponse::TransferSubscriptions(r) => {
            r.results.unwrap().into_iter().map(|r| r.status_code).collect()
        }
        other => panic!("{}", other.service_result()),
    }
}

#[tokio::test]
async fn transferred_subscriptions_count_in_the_limit_of_the_session() {
    let s = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_subscriptions_per_session: 2,
            ..Default::default()
        })
    })
    .await;
    let a = Client::anonymous(&s).await;
    let b = Client::anonymous(&s).await;
    let mut ids = Vec::new();
    for c in [&a, &a, &b] {
        ids.push(c.create_subscription(1000.0, 100, 10).await.subscription_id);
    }
    let (good, too_many) = (StatusCode::GOOD, StatusCode::BAD_TOO_MANY_SUBSCRIPTIONS);
    assert_eq!(transfer(&b, ids[..2].to_vec()).await, [good, too_many]);
    // its own subscriptions are not concerned
    assert_eq!(transfer(&b, ids[2..].to_vec()).await, [good]);
}
