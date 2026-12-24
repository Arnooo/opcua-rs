//! Subscriptions, monitored items, publish engine.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::*;
use opcua_rs_server::ServerLimits;
use opcua_rs_types::*;

const SECOND: Duration = Duration::from_secs(1);

fn values(dvs: &[DataValue]) -> Vec<f64> {
    dvs.iter().map(double).collect()
}

#[tokio::test]
async fn data_changes_on_write_and_set_value() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(100.0, 300, 10).await;
    assert_eq!(s.revised_publishing_interval, 100.0);
    let m = c
        .monitor(
            s.subscription_id,
            &server.nodes.double,
            1,
            0.0,
            10,
            ExtensionObject::null(),
        )
        .await;
    assert!(m.status_code.is_good(), "{}", m.status_code);
    assert_eq!(m.revised_queue_size, 10);
    // initial value
    let initial = c.collect(1, 1, 5 * SECOND).await;
    assert_eq!(values(&initial), vec![0.0]);
    assert!(initial[0].source_timestamp.is_some() && initial[0].server_timestamp.is_some());
    // client write
    assert_eq!(
        c.write_value(&server.nodes.double, 1.5f64).await,
        StatusCode::GOOD
    );
    assert_eq!(values(&c.collect(1, 1, 5 * SECOND).await), vec![1.5]);
    // server-side set_value
    server.set_value(&server.nodes.double, 2.5f64);
    assert_eq!(values(&c.collect(1, 1, 5 * SECOND).await), vec![2.5]);
    // same value again: no notification (default filter StatusValue)
    server.set_value(&server.nodes.double, 2.5f64);
    server.set_value(&server.nodes.double, 3.5f64);
    assert_eq!(values(&c.collect(1, 1, 5 * SECOND).await), vec![3.5]);
}

/// A batch update of many watched variables under one write lock (what a device driver
/// does): every item reports the initial and the new value exactly once.
#[tokio::test]
async fn batch_update_of_many_watched_items() {
    use opcua_rs_address_space::{VariableOptions, VariableValue};
    const N: usize = 700;
    let server = start().await;
    let vars: Vec<NodeId> = {
        let mut space = server.handle.address_space().write();
        let mut n = space.namespace(server.nodes.ns);
        (0..N)
            .map(|i| {
                n.add_variable(VariableOptions {
                    browse_name: format!("Batch{i}"),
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
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(100.0, 300, 10).await;
    let items = vars
        .iter()
        .enumerate()
        .map(|(i, v)| MonitoredItemCreateRequest {
            item_to_monitor: ReadValueId::value_of(v.clone()),
            monitoring_mode: MonitoringMode::Reporting,
            requested_parameters: MonitoringParameters {
                client_handle: u32::try_from(i).unwrap(),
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

    // collects the last value of every handle until all have `expected`
    async fn until_all(c: &Client, expected: f64) -> Vec<usize> {
        let mut counts = vec![0usize; N];
        let mut done = vec![false; N];
        let mut acks = Vec::new();
        let deadline = Instant::now() + 10 * SECOND;
        while done.iter().any(|d| !d) && Instant::now() < deadline {
            let r = c.publish(std::mem::take(&mut acks)).await.unwrap();
            let m = &r.notification_message;
            if m.notification_data.as_ref().is_some_and(|d| !d.is_empty()) {
                acks.push(SubscriptionAcknowledgement {
                    subscription_id: r.subscription_id,
                    sequence_number: m.sequence_number,
                });
            }
            for d in m.notification_data.iter().flatten().filter_map(|eo| {
                eo.decode_inner::<DataChangeNotification>(&DecodingOptions::default())
                    .ok()
            }) {
                for n in d.monitored_items.unwrap_or_default() {
                    let h = n.client_handle as usize;
                    if double(&n.value) == expected {
                        counts[h] += 1;
                        done[h] = true;
                    }
                }
            }
        }
        counts
    }
    assert!(until_all(&c, 0.0).await.iter().all(|&n| n == 1), "initial values");
    {
        let mut space = server.handle.address_space().write();
        for v in &vars {
            space.set_value(v, DataValue::new_now(1.0f64));
        }
    }
    assert!(until_all(&c, 1.0).await.iter().all(|&n| n == 1), "batch update");
}

#[tokio::test]
async fn keep_alive_when_idle() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(100.0, 30, 3).await;
    assert_eq!(s.revised_max_keep_alive_count, 3);
    let t0 = Instant::now();
    // the first publishing cycle sends a keep-alive
    let first = c.publish(vec![]).await.unwrap();
    assert_eq!(first.subscription_id, s.subscription_id);
    assert!(first.notification_message.notification_data.is_none());
    assert_eq!(first.notification_message.sequence_number, 1);
    assert!(t0.elapsed() < Duration::from_millis(1000));
    // then every 3 cycles
    let t1 = Instant::now();
    let second = c.publish(vec![]).await.unwrap();
    assert!(second.notification_message.notification_data.is_none());
    assert_eq!(
        second.notification_message.sequence_number, 1,
        "keep-alives do not consume numbers"
    );
    let dt = t1.elapsed();
    assert!(
        dt >= Duration::from_millis(200) && dt < Duration::from_millis(1500),
        "{dt:?}"
    );
}

#[tokio::test]
async fn republish_and_acknowledge() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(100.0, 300, 10).await;
    c.monitor(
        s.subscription_id,
        &server.nodes.double,
        1,
        0.0,
        10,
        ExtensionObject::null(),
    )
    .await;
    let r = c.publish(vec![]).await.unwrap();
    let seq = r.notification_message.sequence_number;
    assert_eq!(data_changes(&r.notification_message, 1).len(), 1);
    assert_eq!(r.available_sequence_numbers.as_deref(), Some(&[seq][..]));
    let rep = c
        .send(RepublishRequest {
            request_header: c.header(),
            subscription_id: s.subscription_id,
            retransmit_sequence_number: seq,
        })
        .await;
    let ServiceResponse::Republish(rep) = rep else {
        panic!("{rep:?}")
    };
    assert_eq!(rep.notification_message, r.notification_message);
    // acknowledge with the next publish (a keep-alive comes back)
    server.set_value(&server.nodes.double, 9.0f64);
    let r2 = c
        .publish(vec![SubscriptionAcknowledgement {
            subscription_id: s.subscription_id,
            sequence_number: seq,
        }])
        .await
        .unwrap();
    assert_eq!(r2.results.as_deref(), Some(&[StatusCode::GOOD][..]));
    let rep = c
        .send(RepublishRequest {
            request_header: c.header(),
            subscription_id: s.subscription_id,
            retransmit_sequence_number: seq,
        })
        .await;
    assert_eq!(rep.service_result(), StatusCode::BAD_MESSAGE_NOT_AVAILABLE);
    // acknowledging twice / an unknown subscription
    let r3 = c
        .publish(vec![
            SubscriptionAcknowledgement {
                subscription_id: s.subscription_id,
                sequence_number: seq,
            },
            SubscriptionAcknowledgement {
                subscription_id: 9999,
                sequence_number: 1,
            },
        ])
        .await
        .unwrap();
    assert_eq!(
        r3.results.unwrap(),
        vec![
            StatusCode::BAD_SEQUENCE_NUMBER_UNKNOWN,
            StatusCode::BAD_SUBSCRIPTION_ID_INVALID
        ]
    );
    let rep = c
        .send(RepublishRequest {
            request_header: c.header(),
            subscription_id: 9999,
            retransmit_sequence_number: 1,
        })
        .await;
    assert_eq!(rep.service_result(), StatusCode::BAD_SUBSCRIPTION_ID_INVALID);
}

async fn write_spaced(server: &TestServer, node: &NodeId, vals: &[f64], gap: Duration) {
    for v in vals {
        server.set_value(node, *v);
        tokio::time::sleep(gap).await;
    }
}

#[tokio::test]
async fn absolute_deadband() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(50.0, 600, 10).await;
    let m = c
        .monitor(
            s.subscription_id,
            &server.nodes.double,
            1,
            0.0,
            100,
            deadband(1, 1.0),
        )
        .await;
    assert!(m.status_code.is_good());
    write_spaced(
        &server,
        &server.nodes.double,
        &[0.5, 1.5, 1.7, 0.9, 3.0],
        Duration::from_millis(80),
    )
    .await;
    let got = c.collect(1, 3, 5 * SECOND).await;
    assert_eq!(values(&got), vec![0.0, 1.5, 3.0]);
}

#[tokio::test]
async fn percent_deadband_uses_eu_range() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(50.0, 600, 10).await;
    // EURange 0..200, 10 % = 20
    let m = c
        .monitor(
            s.subscription_id,
            &server.nodes.ranged,
            1,
            0.0,
            100,
            deadband(2, 10.0),
        )
        .await;
    assert!(m.status_code.is_good(), "{}", m.status_code);
    write_spaced(
        &server,
        &server.nodes.ranged,
        &[10.0, 25.0, 40.0, 50.0],
        Duration::from_millis(80),
    )
    .await;
    assert_eq!(values(&c.collect(1, 3, 5 * SECOND).await), vec![0.0, 25.0, 50.0]);
    // no EURange
    let m = c
        .monitor(
            s.subscription_id,
            &server.nodes.double,
            2,
            0.0,
            1,
            deadband(2, 10.0),
        )
        .await;
    assert_eq!(m.status_code, StatusCode::BAD_MONITORED_ITEM_FILTER_UNSUPPORTED);
    // deadband on a String
    let m = c
        .monitor(s.subscription_id, &server.nodes.text, 3, 0.0, 1, deadband(1, 1.0))
        .await;
    assert_eq!(m.status_code, StatusCode::BAD_FILTER_NOT_ALLOWED);
    let m = c
        .monitor(
            s.subscription_id,
            &server.nodes.double,
            4,
            0.0,
            1,
            deadband(1, -1.0),
        )
        .await;
    assert_eq!(m.status_code, StatusCode::BAD_DEADBAND_FILTER_INVALID);
    // event filters are not supported
    let m = c
        .monitor(
            s.subscription_id,
            &server.nodes.double,
            5,
            0.0,
            1,
            ExtensionObject::from_value(EventFilter::default()),
        )
        .await;
    assert_eq!(m.status_code, StatusCode::BAD_MONITORED_ITEM_FILTER_UNSUPPORTED);
}

#[tokio::test]
async fn queue_overflow_sets_overflow_bit() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(1500.0, 100, 10).await;
    let m = c
        .monitor(
            s.subscription_id,
            &server.nodes.double,
            1,
            0.0,
            3,
            ExtensionObject::null(),
        )
        .await;
    assert_eq!(m.revised_queue_size, 3);
    write_spaced(
        &server,
        &server.nodes.double,
        &[1.0, 2.0, 3.0, 4.0, 5.0],
        Duration::from_millis(40),
    )
    .await;
    let r = c.publish(vec![]).await.unwrap();
    let got = data_changes(&r.notification_message, 1);
    assert_eq!(values(&got), vec![3.0, 4.0, 5.0]);
    assert_eq!(
        got[0].status().bits() & 0x0480,
        0x0480,
        "overflow bit on the oldest value"
    );
    assert_eq!(got[1].status().bits() & 0x0480, 0);
}

#[tokio::test]
async fn bound_getter_is_sampled() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(50.0, 600, 10).await;
    let m = c
        .monitor(
            s.subscription_id,
            &server.nodes.bound,
            1,
            50.0,
            1,
            ExtensionObject::null(),
        )
        .await;
    assert_eq!(m.revised_sampling_interval, 50.0);
    let counter = server.bound_counter.clone();
    let bump = tokio::spawn(async move {
        for _ in 0..20 {
            counter.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let got = c.collect(1, 4, 5 * SECOND).await;
    bump.abort();
    let v: Vec<u32> = got
        .iter()
        .map(|d| match d.value {
            Some(Variant::UInt32(v)) => v,
            _ => panic!(),
        })
        .collect();
    assert!(v.len() >= 4 && v.windows(2).all(|w| w[1] > w[0]), "{v:?}");
}

#[tokio::test]
async fn publish_without_subscription() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    assert_eq!(
        c.publish(vec![]).await.unwrap_err(),
        StatusCode::BAD_NO_SUBSCRIPTION
    );
}

#[tokio::test]
async fn too_many_publish_requests() {
    let server = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_pending_publish_per_session: 2,
            ..Default::default()
        })
    })
    .await;
    let c = Client::anonymous(&server).await;
    // slow subscription: requests stay queued
    let _s = c.create_subscription(10_000.0, 100, 100).await;
    let mut tasks = Vec::new();
    for _ in 0..3 {
        let channel = c.channel.clone();
        let req = c.publish_request(vec![]);
        tasks.push(tokio::spawn(
            async move { channel.send(req.into()).await.unwrap() },
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let first = tokio::time::timeout(2 * SECOND, tasks.remove(0))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.service_result(), StatusCode::BAD_TOO_MANY_PUBLISH_REQUESTS);
}

#[tokio::test]
async fn lifetime_expiry_sends_status_change() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(100.0, 3, 1).await;
    assert_eq!(s.revised_lifetime_count, 3);
    assert_eq!(server.handle.metrics().subscriptions, 1);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(server.handle.metrics().subscriptions, 0);
    let r = c.publish(vec![]).await.unwrap();
    assert_eq!(r.subscription_id, s.subscription_id);
    let data = r.notification_message.notification_data.unwrap();
    let status: StatusChangeNotification = data[0].decode_inner(&DecodingOptions::default()).unwrap();
    assert_eq!(status.status, StatusCode::BAD_TIMEOUT);
    assert_eq!(
        c.publish(vec![]).await.unwrap_err(),
        StatusCode::BAD_NO_SUBSCRIPTION
    );
}

#[tokio::test]
async fn modify_disable_delete_subscription() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(100.0, 300, 10).await;
    let id = s.subscription_id;
    let r = c
        .send(ModifySubscriptionRequest {
            request_header: c.header(),
            subscription_id: id,
            requested_publishing_interval: 1.0,
            requested_lifetime_count: 1,
            requested_max_keep_alive_count: 5,
            max_notifications_per_publish: 0,
            priority: 1,
        })
        .await;
    let ServiceResponse::ModifySubscription(r) = r else {
        panic!("{r:?}")
    };
    assert_eq!(r.revised_publishing_interval, 50.0, "clamped to the minimum");
    assert_eq!(r.revised_max_keep_alive_count, 5);
    assert_eq!(r.revised_lifetime_count, 15, "at least 3 keep-alive counts");

    c.monitor(id, &server.nodes.double, 1, 0.0, 10, ExtensionObject::null())
        .await;
    let r = c
        .send(SetPublishingModeRequest {
            request_header: c.header(),
            publishing_enabled: false,
            subscription_ids: Some(vec![id, 9999]),
        })
        .await;
    let ServiceResponse::SetPublishingMode(r) = r else {
        panic!()
    };
    assert_eq!(
        r.results.unwrap(),
        vec![StatusCode::GOOD, StatusCode::BAD_SUBSCRIPTION_ID_INVALID]
    );
    // publishing disabled: only keep-alives although a value is queued
    let k = c.publish(vec![]).await.unwrap();
    assert!(k.notification_message.notification_data.is_none());
    let r = c
        .send(SetPublishingModeRequest {
            request_header: c.header(),
            publishing_enabled: true,
            subscription_ids: Some(vec![id]),
        })
        .await;
    assert!(r.service_result().is_good());
    assert_eq!(values(&c.collect(1, 1, 5 * SECOND).await), vec![0.0]);

    let r = c
        .send(DeleteSubscriptionsRequest {
            request_header: c.header(),
            subscription_ids: Some(vec![id, id]),
        })
        .await;
    let ServiceResponse::DeleteSubscriptions(r) = r else {
        panic!()
    };
    assert_eq!(
        r.results.unwrap(),
        vec![StatusCode::GOOD, StatusCode::BAD_SUBSCRIPTION_ID_INVALID]
    );
    assert_eq!(server.handle.metrics().subscriptions, 0);
    assert_eq!(server.handle.metrics().monitored_items, 0);
}

#[tokio::test]
async fn monitored_item_errors_and_modes() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(50.0, 600, 10).await;
    let id = s.subscription_id;
    let r = c
        .send(CreateMonitoredItemsRequest {
            request_header: c.header(),
            subscription_id: id,
            timestamps_to_return: TimestampsToReturn::Both,
            items_to_create: Some(vec![
                MonitoredItemCreateRequest {
                    item_to_monitor: ReadValueId::value_of(NodeId::numeric(9, 9)),
                    ..Default::default()
                },
                MonitoredItemCreateRequest {
                    item_to_monitor: ReadValueId {
                        attribute_id: 999,
                        ..ReadValueId::value_of(server.nodes.double.clone())
                    },
                    ..Default::default()
                },
                MonitoredItemCreateRequest {
                    item_to_monitor: ReadValueId {
                        index_range: "a:b".into(),
                        ..ReadValueId::value_of(server.nodes.double.clone())
                    },
                    ..Default::default()
                },
                MonitoredItemCreateRequest {
                    item_to_monitor: ReadValueId::new(server.nodes.device.clone(), AttributeId::DataType),
                    ..Default::default()
                },
            ]),
        })
        .await;
    let ServiceResponse::CreateMonitoredItems(r) = r else {
        panic!("{r:?}")
    };
    let res: Vec<StatusCode> = r.results.unwrap().iter().map(|r| r.status_code).collect();
    assert_eq!(
        res,
        vec![
            StatusCode::BAD_NODE_ID_UNKNOWN,
            StatusCode::BAD_ATTRIBUTE_ID_INVALID,
            StatusCode::BAD_INDEX_RANGE_INVALID,
            StatusCode::BAD_ATTRIBUTE_ID_INVALID,
        ]
    );
    let r = c
        .send(CreateMonitoredItemsRequest {
            request_header: c.header(),
            subscription_id: 9999,
            timestamps_to_return: TimestampsToReturn::Both,
            items_to_create: Some(vec![MonitoredItemCreateRequest::default()]),
        })
        .await;
    assert_eq!(r.service_result(), StatusCode::BAD_SUBSCRIPTION_ID_INVALID);

    // a non-Value attribute (sampled): the initial value is reported once
    let r = c
        .send(CreateMonitoredItemsRequest {
            request_header: c.header(),
            subscription_id: id,
            timestamps_to_return: TimestampsToReturn::Neither,
            items_to_create: Some(vec![MonitoredItemCreateRequest {
                item_to_monitor: ReadValueId::new(server.nodes.double.clone(), AttributeId::BrowseName),
                monitoring_mode: MonitoringMode::Reporting,
                requested_parameters: MonitoringParameters {
                    client_handle: 5,
                    sampling_interval: 50.0,
                    queue_size: 1,
                    ..Default::default()
                },
            }]),
        })
        .await;
    assert!(r.service_result().is_good());
    let got = c.collect(5, 1, 5 * SECOND).await;
    assert_eq!(
        got[0].value,
        Some(Variant::from(QualifiedName::new(server.nodes.ns, "Double")))
    );
    assert!(got[0].source_timestamp.is_none() && got[0].server_timestamp.is_none());

    // monitoring mode
    let m = c
        .monitor(id, &server.nodes.double, 1, 0.0, 10, ExtensionObject::null())
        .await;
    assert_eq!(values(&c.collect(1, 1, 5 * SECOND).await), vec![0.0]);
    let set_mode = |mode| SetMonitoringModeRequest {
        request_header: c.header(),
        subscription_id: id,
        monitoring_mode: mode,
        monitored_item_ids: Some(vec![m.monitored_item_id, 9999]),
    };
    let r = c.send(set_mode(MonitoringMode::Disabled)).await;
    let ServiceResponse::SetMonitoringMode(r) = r else {
        panic!()
    };
    assert_eq!(
        r.results.unwrap(),
        vec![StatusCode::GOOD, StatusCode::BAD_MONITORED_ITEM_ID_INVALID]
    );
    server.set_value(&server.nodes.double, 1.0f64);
    assert!(c.collect(1, 1, Duration::from_millis(400)).await.is_empty());
    c.send(set_mode(MonitoringMode::Reporting)).await;
    assert_eq!(values(&c.collect(1, 1, 5 * SECOND).await), vec![1.0]);

    // modify: new client handle and queue size
    let r = c
        .send(ModifyMonitoredItemsRequest {
            request_header: c.header(),
            subscription_id: id,
            timestamps_to_return: TimestampsToReturn::Both,
            items_to_modify: Some(vec![
                MonitoredItemModifyRequest {
                    monitored_item_id: m.monitored_item_id,
                    requested_parameters: MonitoringParameters {
                        client_handle: 42,
                        sampling_interval: 100.0,
                        queue_size: 5,
                        discard_oldest: true,
                        filter: ExtensionObject::null(),
                    },
                },
                MonitoredItemModifyRequest {
                    monitored_item_id: 9999,
                    ..Default::default()
                },
            ]),
        })
        .await;
    let ServiceResponse::ModifyMonitoredItems(r) = r else {
        panic!("{r:?}")
    };
    let res = r.results.unwrap();
    assert!(res[0].status_code.is_good());
    assert_eq!(res[0].revised_queue_size, 5);
    assert_eq!(res[0].revised_sampling_interval, 100.0);
    assert_eq!(res[1].status_code, StatusCode::BAD_MONITORED_ITEM_ID_INVALID);
    server.set_value(&server.nodes.double, 2.0f64);
    assert_eq!(values(&c.collect(42, 1, 5 * SECOND).await), vec![2.0]);

    // delete
    let r = c
        .send(DeleteMonitoredItemsRequest {
            request_header: c.header(),
            subscription_id: id,
            monitored_item_ids: Some(vec![m.monitored_item_id, m.monitored_item_id]),
        })
        .await;
    let ServiceResponse::DeleteMonitoredItems(r) = r else {
        panic!()
    };
    assert_eq!(
        r.results.unwrap(),
        vec![StatusCode::GOOD, StatusCode::BAD_MONITORED_ITEM_ID_INVALID]
    );
    server.set_value(&server.nodes.double, 3.0f64);
    assert!(c.collect(42, 1, Duration::from_millis(400)).await.is_empty());
}

#[tokio::test]
async fn too_many_monitored_items() {
    let server = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_monitored_items_per_subscription: 2,
            max_monitored_items_per_call: 5,
            ..Default::default()
        })
    })
    .await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(100.0, 300, 10).await;
    let item = |h| MonitoredItemCreateRequest {
        item_to_monitor: ReadValueId::value_of(server.nodes.double.clone()),
        monitoring_mode: MonitoringMode::Reporting,
        requested_parameters: MonitoringParameters {
            client_handle: h,
            queue_size: 1,
            ..Default::default()
        },
    };
    let r = c
        .send(CreateMonitoredItemsRequest {
            request_header: c.header(),
            subscription_id: s.subscription_id,
            timestamps_to_return: TimestampsToReturn::Both,
            items_to_create: Some((0..3).map(item).collect()),
        })
        .await;
    let ServiceResponse::CreateMonitoredItems(r) = r else {
        panic!()
    };
    let res: Vec<StatusCode> = r.results.unwrap().iter().map(|r| r.status_code).collect();
    assert_eq!(
        res,
        vec![
            StatusCode::GOOD,
            StatusCode::GOOD,
            StatusCode::BAD_TOO_MANY_MONITORED_ITEMS
        ]
    );
    assert_eq!(server.handle.metrics().monitored_items, 2);
    let r = c
        .send(CreateMonitoredItemsRequest {
            request_header: c.header(),
            subscription_id: s.subscription_id,
            timestamps_to_return: TimestampsToReturn::Both,
            items_to_create: Some((0..6).map(item).collect()),
        })
        .await;
    assert_eq!(r.service_result(), StatusCode::BAD_TOO_MANY_OPERATIONS);
}

#[tokio::test]
async fn triggering_reports_sampling_items() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(50.0, 600, 10).await;
    let id = s.subscription_id;
    let trigger = c
        .monitor(id, &server.nodes.double, 1, 0.0, 10, ExtensionObject::null())
        .await;
    let r = c
        .send(CreateMonitoredItemsRequest {
            request_header: c.header(),
            subscription_id: id,
            timestamps_to_return: TimestampsToReturn::Both,
            items_to_create: Some(vec![MonitoredItemCreateRequest {
                item_to_monitor: ReadValueId::value_of(server.nodes.text.clone()),
                monitoring_mode: MonitoringMode::Sampling,
                requested_parameters: MonitoringParameters {
                    client_handle: 2,
                    queue_size: 10,
                    discard_oldest: true,
                    ..Default::default()
                },
            }]),
        })
        .await;
    let ServiceResponse::CreateMonitoredItems(r) = r else {
        panic!()
    };
    let linked = r.results.unwrap()[0].monitored_item_id;
    let r = c
        .send(SetTriggeringRequest {
            request_header: c.header(),
            subscription_id: id,
            triggering_item_id: trigger.monitored_item_id,
            links_to_add: Some(vec![linked, 9999]),
            links_to_remove: None,
        })
        .await;
    let ServiceResponse::SetTriggering(r) = r else {
        panic!("{r:?}")
    };
    assert_eq!(
        r.add_results.unwrap(),
        vec![StatusCode::GOOD, StatusCode::BAD_MONITORED_ITEM_ID_INVALID]
    );
    // drain the initial value of the trigger (which also reports the linked initial value)
    let _ = c.collect(1, 1, 5 * SECOND).await;
    server.set_value(&server.nodes.text, "changed");
    tokio::time::sleep(Duration::from_millis(200)).await;
    // the sampling item alone is not reported
    assert!(c.collect(2, 1, Duration::from_millis(300)).await.is_empty());
    server.set_value(&server.nodes.double, 7.0f64);
    let r = c.publish(vec![]).await.unwrap();
    assert_eq!(values(&data_changes(&r.notification_message, 1)), vec![7.0]);
    let linked_values = data_changes(&r.notification_message, 2);
    assert_eq!(
        linked_values.last().and_then(|d| d.value.clone()),
        Some(Variant::from("changed"))
    );
}

#[tokio::test]
async fn transfer_subscriptions() {
    let server = start().await;
    let a = Client::user(&server, "user1", PASSWORD).await;
    let s = a.create_subscription(100.0, 300, 10).await;
    a.monitor(
        s.subscription_id,
        &server.nodes.double,
        1,
        0.0,
        10,
        ExtensionObject::null(),
    )
    .await;
    assert_eq!(values(&a.collect(1, 1, 5 * SECOND).await), vec![0.0]);
    let transfer = |c: &Client| TransferSubscriptionsRequest {
        request_header: c.header(),
        subscription_ids: Some(vec![s.subscription_id, 9999]),
        send_initial_values: true,
    };
    // another user may not take it
    let other = Client::anonymous(&server).await;
    let r = other.send(transfer(&other)).await;
    let ServiceResponse::TransferSubscriptions(r) = r else {
        panic!("{r:?}")
    };
    let res = r.results.unwrap();
    assert_eq!(res[0].status_code, StatusCode::BAD_USER_ACCESS_DENIED);
    assert_eq!(res[1].status_code, StatusCode::BAD_SUBSCRIPTION_ID_INVALID);
    // a parked publish of the old session receives GoodSubscriptionTransferred
    let parked = {
        let channel = a.channel.clone();
        let req = a.publish_request(vec![]);
        tokio::spawn(async move { channel.send(req.into()).await.unwrap() })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let b = Client::user(&server, "user1", PASSWORD).await;
    let r = b.send(transfer(&b)).await;
    let ServiceResponse::TransferSubscriptions(r) = r else {
        panic!("{r:?}")
    };
    assert!(r.results.unwrap()[0].status_code.is_good());
    let ServiceResponse::Publish(p) = parked.await.unwrap() else {
        panic!()
    };
    // either the transfer notice or a keep-alive sent just before the transfer
    if let Some(data) = p.notification_message.notification_data {
        let st: StatusChangeNotification = data[0].decode_inner(&DecodingOptions::default()).unwrap();
        assert_eq!(st.status, StatusCode::GOOD_SUBSCRIPTION_TRANSFERRED);
    }
    // the new session gets the initial value again, then the changes
    assert_eq!(values(&b.collect(1, 1, 5 * SECOND).await), vec![0.0]);
    server.set_value(&server.nodes.double, 4.0f64);
    assert_eq!(values(&b.collect(1, 1, 5 * SECOND).await), vec![4.0]);
}

/// Regression (security review): a huge MinimumSamplingInterval in the address space used to
/// become the revised sampling interval and overflow the sampling timer of the subscription
/// task (`Duration::from_secs_f64` panic).
#[tokio::test]
async fn huge_minimum_sampling_interval_is_capped() {
    use opcua_rs_address_space::{VariableOptions, VariableValue};
    let server = start().await;
    let slow = {
        let mut space = server.handle.address_space().write();
        let ns = space.namespace_index(NS).unwrap();
        let getter: opcua_rs_address_space::ValueGetter = std::sync::Arc::new(|| DataValue::new(1.0f64));
        space
            .namespace(ns)
            .add_variable(VariableOptions {
                browse_name: "Slow".into(),
                organized_by: Some(ObjectId::ObjectsFolder.into()),
                data_type: DataTypeId::Double.into(),
                access_level: AccessLevelType::CURRENT_READ,
                minimum_sampling_interval: 1e300,
                value: VariableValue::Bound {
                    get: getter,
                    set: None,
                },
                ..Default::default()
            })
            .unwrap()
    };
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(100.0, 300, 10).await;
    let m = c
        .monitor(s.subscription_id, &slow, 1, 100.0, 1, ExtensionObject::null())
        .await;
    assert!(m.status_code.is_good(), "{}", m.status_code);
    let max = ServerLimits::default().max_sampling_interval.as_secs_f64() * 1000.0;
    assert_eq!(m.revised_sampling_interval, max);
    // the subscription task is still alive: the initial value is published
    assert_eq!(values(&c.collect(1, 1, 5 * SECOND).await), vec![1.0]);
}

/// Issue 25: the triggered items that do not fit in the message are sent in the next ones.
#[tokio::test]
async fn triggered_items_wait_for_the_next_message() {
    let server = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_notifications_per_publish: 1,
            ..Default::default()
        })
    })
    .await;
    let c = Client::anonymous(&server).await;
    let id = c.create_subscription(50.0, 600, 10).await.subscription_id;
    let none = ExtensionObject::null();
    let trigger = c
        .monitor(id, &server.nodes.double, 1, 0.0, 10, none.clone())
        .await;
    let linked = c.monitor(id, &server.nodes.text, 2, 0.0, 10, none).await;
    let _ = c.collect(2, 1, 5 * SECOND).await;
    c.send(SetMonitoringModeRequest {
        request_header: c.header(),
        subscription_id: id,
        monitoring_mode: MonitoringMode::Sampling,
        monitored_item_ids: Some(vec![linked.monitored_item_id]),
    })
    .await;
    c.send(SetTriggeringRequest {
        request_header: c.header(),
        subscription_id: id,
        triggering_item_id: trigger.monitored_item_id,
        links_to_add: Some(vec![linked.monitored_item_id]),
        links_to_remove: None,
    })
    .await;
    server.set_value(&server.nodes.text, "a");
    tokio::time::sleep(Duration::from_millis(100)).await;
    server.set_value(&server.nodes.text, "b");
    tokio::time::sleep(Duration::from_millis(100)).await;
    server.set_value(&server.nodes.double, 7.0f64);
    let mut got = Vec::new();
    for _ in 0..3 {
        let r = c.publish(vec![]).await.unwrap();
        got.extend(data_changes(&r.notification_message, 1));
        got.extend(data_changes(&r.notification_message, 2));
    }
    let got: Vec<Variant> = got.into_iter().filter_map(|d| d.value).collect();
    assert_eq!(got, [7.0f64.into(), Variant::from("a"), Variant::from("b")]);
    // triggered once: later samples wait for the trigger
    server.set_value(&server.nodes.text, "c");
    assert!(c.collect(2, 1, SECOND).await.is_empty());
}

/// Issue 32: Cancel answers the waiting Publish requests that have the handle.
#[tokio::test]
async fn cancel_publish() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    c.create_subscription(1000.0, 600, 100).await;
    let _ = c.publish(vec![]).await.unwrap(); // first keep-alive
    let mut request = c.publish_request(vec![]);
    request.request_header.request_handle = 4242;
    let channel = c.channel.clone();
    let parked = tokio::spawn(async move { channel.send(request.into()).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(100)).await;
    for (handle, count) in [(1, 0), (4242, 1), (4242, 0)] {
        let r = c
            .send(CancelRequest {
                request_header: c.header(),
                request_handle: handle,
            })
            .await;
        let ServiceResponse::Cancel(r) = r else {
            panic!("{r:?}")
        };
        assert_eq!(r.cancel_count, count);
    }
    assert_eq!(
        parked.await.unwrap().service_result(),
        StatusCode::BAD_REQUEST_CANCELLED_BY_CLIENT
    );
}

/// Issue 20: overlapping requests do not exceed the limits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscription_limits_hold_under_concurrency() {
    let server = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_subscriptions_per_session: 5,
            max_subscriptions: 8,
            ..Default::default()
        })
    })
    .await;
    let clients = [Client::anonymous(&server).await, Client::anonymous(&server).await];
    for _ in 0..5 {
        let mut tasks = Vec::new();
        for c in &clients {
            for _ in 0..30 {
                let request = CreateSubscriptionRequest {
                    request_header: c.header(),
                    requested_publishing_interval: 1000.0,
                    requested_lifetime_count: 100,
                    requested_max_keep_alive_count: 10,
                    publishing_enabled: true,
                    ..Default::default()
                };
                let channel = c.channel.clone();
                tasks.push(tokio::spawn(async move {
                    channel.send(request.into()).await.unwrap()
                }));
            }
        }
        let mut ids = Vec::new();
        for t in tasks {
            if let ServiceResponse::CreateSubscription(r) = t.await.unwrap() {
                ids.push(r.subscription_id);
            }
        }
        assert_eq!(ids.len(), 8);
        assert_eq!(server.handle.metrics().subscriptions, 8);
        for c in &clients {
            c.send(DeleteSubscriptionsRequest {
                request_header: c.header(),
                subscription_ids: Some(ids.clone()),
            })
            .await;
        }
        assert_eq!(server.handle.metrics().subscriptions, 0);
    }
}

/// Issue 33: ResendData is for the reporting items only.
#[tokio::test]
async fn resend_data_ignores_sampling_items() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let id = c.create_subscription(50.0, 600, 10).await.subscription_id;
    let none = ExtensionObject::null();
    c.monitor(id, &server.nodes.double, 1, 0.0, 10, none.clone())
        .await;
    let sampling = c.monitor(id, &server.nodes.text, 2, 0.0, 10, none).await;
    let _ = c.collect(2, 1, 5 * SECOND).await;
    let mode = |monitoring_mode| SetMonitoringModeRequest {
        request_header: c.header(),
        subscription_id: id,
        monitoring_mode,
        monitored_item_ids: Some(vec![sampling.monitored_item_id]),
    };
    c.send(mode(MonitoringMode::Sampling)).await;
    c.send(CallRequest {
        request_header: c.header(),
        methods_to_call: Some(vec![CallMethodRequest {
            object_id: ObjectId::Server.into(),
            method_id: MethodId::Server_ResendData.into(),
            input_arguments: Some(vec![id.into()]),
        }]),
    })
    .await;
    assert_eq!(values(&c.collect(1, 1, 5 * SECOND).await), [0.0]);
    c.send(mode(MonitoringMode::Reporting)).await;
    assert!(c.collect(2, 1, SECOND).await.is_empty());
}
