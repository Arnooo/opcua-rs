//! Crawler, proxies, alias names and aggregate filters: `opcua-rs` client against `opcua-rs` server.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::time::Duration;

use opcua_rs::address_space::{MethodOptions, ObjectOptions, VariableOptions, VariableValue};
use opcua_rs::client::crawler::Crawler;
use opcua_rs::client::proxy::NodeProxy;
use opcua_rs::client::{Client, MonitoredItemRequest, PseudoSession, Session, SubscriptionOptions};
use opcua_rs::server::history::{HistoryOptions, MemoryHistory};
use opcua_rs::server::{MessageSecurityMode, SecurityPolicy, Server, ServerHandle, ServerLimits};
use opcua_rs::types::*;

const S: Duration = Duration::from_secs(1);

struct Fixture {
    server: ServerHandle,
    session: Session,
    value: NodeId,
    bound: NodeId,
}

fn double(name: &str) -> Argument {
    Argument {
        name: name.into(),
        data_type: DataTypeId::Double.into(),
        value_rank: -1,
        ..Default::default()
    }
}

async fn start(limits: ServerLimits) -> Fixture {
    let server = Server::builder()
        .application_uri("urn:test:tools")
        .endpoint_url("opc.tcp://127.0.0.1:0/tools")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .allow_anonymous(true)
        .limits(limits)
        .build()
        .unwrap();
    let (value, bound) = {
        let mut space = server.address_space().write();
        let ns = space.register_namespace("urn:test:nodes");
        let mut n = space.namespace(ns);
        let device = n
            .add_object(ObjectOptions {
                browse_name: "Device".into(),
                organized_by: Some(ObjectId::ObjectsFolder.into()),
                ..Default::default()
            })
            .unwrap();
        let value = n
            .add_variable(VariableOptions {
                browse_name: "Value".into(),
                component_of: Some(device.clone()),
                data_type: DataTypeId::Double.into(),
                access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
                value: VariableValue::Static(DataValue::new_now(1.0)),
                ..Default::default()
            })
            .unwrap();
        let bound = n
            .add_variable(VariableOptions {
                browse_name: "Bound".into(),
                component_of: Some(device.clone()),
                data_type: DataTypeId::Double.into(),
                access_level: AccessLevelType::CURRENT_READ,
                value: VariableValue::Bound {
                    get: Arc::new(|| DataValue::new_now(3.0)),
                    set: None,
                },
                ..Default::default()
            })
            .unwrap();
        n.add_method(MethodOptions {
            browse_name: "Add".into(),
            component_of: device.clone(),
            input_arguments: vec![double("a"), double("b")],
            output_arguments: vec![double("sum")],
            handler: Arc::new(|_, args| match args.as_slice() {
                [Variant::Double(a), Variant::Double(b)] => Ok(vec![(a + b).into()]),
                _ => Err(StatusCode::BAD_INVALID_ARGUMENT),
            }),
            ..Default::default()
        })
        .unwrap();
        space
            .add_alias(
                &ObjectId::TagVariables.into(),
                QualifiedName::new(ns, "TAG-1"),
                std::slice::from_ref(&value),
            )
            .unwrap();
        (value, bound)
    };
    let server = server.start().await.unwrap();
    let client = Client::builder()
        .application_uri("urn:test:tools-client")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .build()
        .unwrap();
    let session = client
        .connect(&format!("opc.tcp://{}/tools", server.local_addr()))
        .await
        .unwrap();
    Fixture {
        server,
        session,
        value,
        bound,
    }
}

impl Fixture {
    fn set(&self, v: f64) {
        let s = self
            .server
            .address_space()
            .write()
            .set_value(&self.value, DataValue::new_now(v));
        assert!(s.is_good());
    }

    async fn stop(self) {
        self.session.close().await.unwrap();
        self.server.shutdown().await;
    }
}

/// The server limits are small: batches, continuation points.
#[tokio::test]
async fn crawl_within_the_server_limits() {
    let f = start(ServerLimits {
        max_nodes_per_browse: 7,
        max_nodes_per_read: 9,
        max_references_per_node: 3,
        max_browse_continuation_points: 2,
        ..Default::default()
    })
    .await;
    let limits = f.session.operation_limits().await.unwrap();
    assert_eq!((limits.max_nodes_per_browse, limits.max_nodes_per_read), (7, 9));
    let tree = Crawler::new(&f.session)
        .max_depth(4)
        .attributes([AttributeId::NodeClass, AttributeId::Value])
        .crawl(ObjectId::ObjectsFolder)
        .await
        .unwrap();
    assert_eq!(tree.summary.failed, 0);
    assert!(tree.len() > 200, "{}", tree.len());
    assert_eq!(tree.get(&f.value).unwrap().value(), Some(&Variant::Double(1.0)));
    f.stop().await;
}

#[tokio::test]
async fn proxies_and_aliases() {
    let f = start(ServerLimits::default()).await;
    let device = NodeProxy::from_path(&f.session, "/Objects/2:Device")
        .await
        .unwrap();
    let add = device.method("Add").await.unwrap();
    let out = add.call(&[("b", 2.0.into()), ("a", 1.0.into())]).await.unwrap();
    assert_eq!(out.get("sum"), Some(&Variant::Double(3.0)));
    let value = device.variable("Value").await.unwrap();
    let sub = f
        .session
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(50),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut changes = value.monitor(&sub).await.unwrap();
    changes.recv().await.unwrap();
    value.set(5.5).await.unwrap();
    let change = tokio::time::timeout(5 * S, changes.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(change.value.value, Some(Variant::Double(5.5)));

    let found = f.session.find_alias(ObjectId::Aliases, "TAG%").await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(
        f.session.resolve_alias("TAG-1").await.unwrap(),
        std::slice::from_ref(&f.value)
    );
    let e = f.session.resolve_alias("TAG-2").await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_NO_MATCH);
    let e = f.session.find_alias(ObjectId::Aliases, "[").await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_INVALID_ARGUMENT);
    f.stop().await;
}

#[tokio::test]
async fn aggregate_filters() {
    let f = start(ServerLimits::default()).await;
    let sub = f
        .session
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(100),
            ..Default::default()
        })
        .await
        .unwrap();
    let start = DateTime::from_unix_millis(DateTime::now().to_unix_millis() / 1000 * 1000 - 10_000);
    let ms = Duration::from_millis;
    let request = |node: &NodeId, a: ObjectId| {
        MonitoredItemRequest::aggregate(node.clone(), a, ms(500))
            .aggregate_start(start)
            .sampling_interval(ms(50))
    };
    let mut items = sub
        .monitor(vec![
            request(&f.value, ObjectId::AggregateFunction_Maximum),
            request(&f.bound, ObjectId::AggregateFunction_Count),
        ])
        .await
        .unwrap();
    assert!(
        items.items.iter().all(|i| i.status.is_good()),
        "{:?}",
        items.items
    );
    let revised = items.items[0].aggregate.clone().unwrap();
    assert_eq!(revised.revised_processing_interval, 500.0);
    assert!(revised.revised_start_time > start);
    assert_eq!(
        (revised.revised_start_time.ticks() - start.ticks()) % (500 * DateTime::TICKS_PER_MILLISECOND),
        0
    );
    let handles = items.handles();
    let mut results = [Vec::new(), Vec::new()];
    for i in 0..40u32 {
        f.set(f64::from(i));
        tokio::time::sleep(ms(50)).await;
    }
    while results[0].len() < 3 || results[1].len() < 3 {
        let c = tokio::time::timeout(5 * S, items.recv()).await.unwrap().unwrap();
        let i = handles.iter().position(|h| *h == c.item).unwrap();
        results[i].push(c.value);
    }
    for r in &results {
        for pair in r.windows(2) {
            let step = pair[1].source_timestamp.unwrap().ticks() - pair[0].source_timestamp.unwrap().ticks();
            assert_eq!(step, 500 * DateTime::TICKS_PER_MILLISECOND);
        }
    }
    let number = |d: &DataValue| match d.value {
        Some(Variant::Double(x)) => x,
        Some(Variant::Int32(x)) => f64::from(x),
        _ => panic!("{d:?}"),
    };
    // increasing maxima, some of the 40 values each
    assert!(number(&results[0][2]) > number(&results[0][1]));
    // about 10 samples per interval of 500 ms
    let count = number(&results[1][1]);
    assert!((3.0..=12.0).contains(&count), "{count}");

    // back to a data change filter
    let r = sub
        .modify_items(&handles[..1], |i| i.aggregate_filter = None)
        .await
        .unwrap();
    assert!(r[0].status_code.is_good());
    f.set(1234.5);
    tokio::time::timeout(5 * S, async {
        while items.recv().await.unwrap().value.value != Some(Variant::Double(1234.5)) {}
    })
    .await
    .unwrap();
    f.stop().await;
}

#[tokio::test]
async fn refused_aggregate_filters() {
    let f = start(ServerLimits::default()).await;
    let sub = f
        .session
        .create_subscription(SubscriptionOptions::default())
        .await
        .unwrap();
    let mut on_name = MonitoredItemRequest::aggregate(f.value.clone(), ObjectId::AggregateFunction_Count, S);
    on_name.attribute_id = AttributeId::BrowseName;
    let items = sub
        .monitor(vec![
            on_name,
            MonitoredItemRequest::aggregate(f.value.clone(), ObjectId::Server, S),
            MonitoredItemRequest::aggregate(f.value.clone(), ObjectId::AggregateFunction_Average, S)
                .aggregate_configuration(AggregateConfiguration {
                    percent_data_good: 200,
                    ..Default::default()
                }),
            // String[]
            MonitoredItemRequest::aggregate(
                VariableId::Server_NamespaceArray,
                ObjectId::AggregateFunction_Average,
                S,
            ),
            MonitoredItemRequest::aggregate(
                VariableId::Server_NamespaceArray,
                ObjectId::AggregateFunction_End,
                S,
            ),
        ])
        .await
        .unwrap();
    let status: Vec<StatusCode> = items.items.iter().map(|i| i.status).collect();
    assert_eq!(
        status,
        [
            StatusCode::BAD_FILTER_NOT_ALLOWED,
            StatusCode::BAD_AGGREGATE_NOT_SUPPORTED,
            StatusCode::BAD_AGGREGATE_INVALID_INPUTS,
            StatusCode::BAD_NOT_SUPPORTED,
            StatusCode::GOOD,
        ]
    );
    f.stop().await;
}

#[tokio::test]
async fn history_configuration_of_a_variable() {
    let f = start(ServerLimits::default()).await;
    {
        let mut space = f.server.address_space().write();
        let options = HistoryOptions::new(MemoryHistory::with_capacity(100)).stepped(true);
        f.server.history().install(&mut space, &f.value, options).unwrap();
    }
    let c = f.session.history_configuration(&f.value).await.unwrap().unwrap();
    assert_eq!(c.stepped, Some(true));
    assert_eq!(c.aggregate_configuration.unwrap().percent_data_bad, 100);
    assert_eq!(c.aggregate_functions.len(), 36);
    f.stop().await;
}
