//! Historical access end to end: opcua-rs client and server over TCP.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use opcua_rs::address_space::WellKnownRole;
use opcua_rs::client::{HistoryRange, ProcessedRead};
use opcua_rs::prelude::*;
use opcua_rs::server::history::{
    AggregateOptions, HistoryEventPage, HistoryEventQuery, HistoryEventSource, HistoryLimits, HistoryOptions,
    HistoryStorage, MemoryHistory, RawPage, RawQuery,
};
use opcua_rs::types::{
    Annotation, ExtensionObject, HistoryData, HistoryEvent, HistoryEventFieldList, HistoryReadResult,
    HistoryReadValueId, HistoryUpdateType, PerformUpdateType, PermissionType, ReadEventDetails,
    ReadProcessedDetails, ReadRawModifiedDetails, ReferenceTypeId, RolePermissionType, TimestampsToReturn,
};

/// 2024-01-01T00:00:00Z + `s` seconds.
fn t(s: i64) -> DateTime {
    DateTime::from_unix_millis(1_704_067_200_000 + s * 1000)
}

fn dv(s: i64, v: impl Into<Variant>) -> DataValue {
    DataValue::new(v)
        .with_source_timestamp(t(s))
        .with_server_timestamp(t(s))
}

struct Bench {
    server: ServerHandle,
    session: Session,
    node: NodeId,
    _dir: tempfile::TempDir,
}

async fn start(data_type: DataTypeId, options: HistoryOptions, limits: HistoryLimits) -> Bench {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::builder()
        .endpoint_url("opc.tcp://127.0.0.1:0")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .allow_anonymous(true)
        .build()
        .unwrap();
    server.history().set_limits(limits);
    let node = {
        let mut space = server.address_space().write();
        let ns = space.register_namespace("urn:history");
        let node = space
            .namespace(ns)
            .add_variable(VariableOptions {
                browse_name: "V".into(),
                organized_by: Some(ObjectId::ObjectsFolder.into()),
                data_type: data_type.into(),
                value_rank: -2,
                access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
                ..Default::default()
            })
            .unwrap();
        server.history().install(&mut space, &node, options).unwrap();
        node
    };
    let server = server.start().await.unwrap();
    let client = Client::builder()
        .application_name("history test")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .pki_dir(dir.path())
        .build()
        .unwrap();
    let session = client
        .connect(&format!("opc.tcp://127.0.0.1:{}", server.local_addr().port()))
        .await
        .unwrap();
    Bench {
        server,
        session,
        node,
        _dir: dir,
    }
}

impl Bench {
    /// `0..n`: value `i` at second `i`.
    fn fill(&self, n: i32) {
        let mut space = self.server.address_space().write();
        for i in 0..n {
            space.set_value(&self.node, dv(i64::from(i), f64::from(i)));
        }
    }

    async fn stop(self) {
        self.session.close().await.unwrap();
        self.server.shutdown().await;
    }

    async fn raw(&self, range: &HistoryRange) -> Vec<f64> {
        doubles(
            &self
                .session
                .history_read_raw(&self.node, range, usize::MAX)
                .await
                .unwrap()
                .values,
        )
    }

    async fn read_one(
        &self,
        details: ExtensionObject,
        continuation: Option<&HistoryReadResult>,
    ) -> HistoryReadResult {
        self.session
            .history_read(
                details,
                TimestampsToReturn::Both,
                false,
                vec![HistoryReadValueId {
                    node_id: self.node.clone(),
                    continuation_point: continuation
                        .map(|r| r.continuation_point.clone())
                        .unwrap_or_default(),
                    ..Default::default()
                }],
            )
            .await
            .unwrap()
            .remove(0)
    }
}

fn doubles(v: &[DataValue]) -> Vec<f64> {
    v.iter()
        .map(|v| match v.value {
            Some(Variant::Double(d)) => d,
            None => f64::NEG_INFINITY,
            ref other => panic!("{other:?}"),
        })
        .collect()
}

fn floats(range: impl Iterator<Item = i32>) -> Vec<f64> {
    range.map(f64::from).collect()
}

fn small_pages() -> HistoryLimits {
    HistoryLimits {
        max_return_values: 7,
        max_continuation_points: 2,
        ..Default::default()
    }
}

fn raw_details(start: DateTime, end: DateTime, n: u32) -> ExtensionObject {
    ExtensionObject::from_value(ReadRawModifiedDetails {
        start_time: start,
        end_time: end,
        num_values_per_node: n,
        ..Default::default()
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_reads() {
    let b = start(DataTypeId::Double, HistoryOptions::default(), small_pages()).await;
    b.fill(50);
    let r = HistoryRange::between;
    // end excluded, several pages, both directions
    assert_eq!(b.raw(&r(t(0), t(50))).await, floats(0..50));
    assert_eq!(b.raw(&r(t(10), t(20))).await, floats(10..20));
    assert_eq!(b.raw(&r(t(20), t(10))).await, floats((11..21).rev()));
    assert_eq!(b.raw(&r(t(10), t(20)).page_size(3)).await, floats(10..20));
    assert_eq!(b.raw(&r(t(12), t(12))).await, [12.0]);
    assert!(b.raw(&r(t(100), t(200))).await.is_empty());
    // one time and a number of values: no more than asked, even in several pages
    assert_eq!(b.raw(&HistoryRange::first_from(t(5), 3)).await, [5.0, 6.0, 7.0]);
    assert_eq!(b.raw(&HistoryRange::first_from(t(5), 20)).await, floats(5..25));
    assert_eq!(
        b.raw(&HistoryRange::last_before(t(1000), 9)).await,
        floats((41..50).rev())
    );
    // bounds
    let half = |s: i64| DateTime::from_ticks(t(s).ticks() + 5_000_000);
    assert_eq!(b.raw(&r(half(10), half(13)).with_bounds()).await, floats(10..15));
    assert_eq!(b.raw(&r(t(10), t(12)).with_bounds()).await, [10.0, 11.0, 12.0]);
    assert_eq!(
        b.raw(&r(half(13), half(10)).with_bounds()).await,
        floats((10..15).rev())
    );
    assert_eq!(b.raw(&r(t(12), t(12)).with_bounds()).await, [12.0, 13.0]);
    let v = b
        .session
        .history_read_raw(&b.node, &r(t(-10), t(100)).with_bounds(), 1000)
        .await
        .unwrap()
        .values;
    assert_eq!(v.len(), 52);
    for (v, at) in [(&v[0], t(-10)), (&v[51], t(100))] {
        assert_eq!(v.status(), StatusCode::BAD_BOUND_NOT_FOUND);
        assert_eq!(v.source_timestamp, Some(at));
    }
    // limits of the helpers, and release of the continuation point
    let v = b
        .session
        .history_read_raw(&b.node, &r(t(0), t(50)), 10)
        .await
        .unwrap();
    assert_eq!((v.values.len(), v.truncated), (10, true));
    let v = b
        .session
        .history_read_raw(&b.node, &r(t(0), t(10)), 10)
        .await
        .unwrap();
    assert_eq!((v.values.len(), v.truncated), (10, false));
    // streams: complete, and dropped (more often than the number of continuation points)
    let all: Vec<_> = b
        .session
        .history_stream_raw(&b.node, &r(t(0), t(50)))
        .collect()
        .await;
    assert_eq!(all.len(), 50);
    for _ in 0..5 {
        let first: Vec<_> = b
            .session
            .history_stream_raw(&b.node, &r(t(0), t(50)))
            .take(2)
            .collect()
            .await;
        assert_eq!(first[1].as_ref().unwrap().value, Some(Variant::Double(1.0)));
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    // timestamps
    let mut range = r(t(3), t(4));
    for (ttr, source, server) in [
        (TimestampsToReturn::Source, true, false),
        (TimestampsToReturn::Server, false, true),
        (TimestampsToReturn::Both, true, true),
    ] {
        range.timestamps = ttr;
        let v = b
            .session
            .history_read_raw(&b.node, &range, 9)
            .await
            .unwrap()
            .values;
        assert_eq!(
            (v[0].source_timestamp.is_some(), v[0].server_timestamp.is_some()),
            (source, server)
        );
    }
    range.timestamps = TimestampsToReturn::Neither;
    let e = b.session.history_read_raw(&b.node, &range, 9).await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_TIMESTAMPS_TO_RETURN_INVALID);
    b.stop().await;
}

/// OPC 10000-11 §4.6 Table 1 "Bounding Value examples". Values at 5:00, 5:02, 5:03, 5:05, 5:06;
/// FIRST and LAST are `BadBoundNotFound`.
#[tokio::test(flavor = "multi_thread")]
async fn bounding_values_table() {
    let b = start(
        DataTypeId::Double,
        HistoryOptions::default(),
        HistoryLimits::default(),
    )
    .await;
    // minutes since 4:00
    let minute = |m: i64| t(m * 60);
    {
        let mut space = b.server.address_space().write();
        for m in [60, 62, 63, 65, 66] {
            space.set_value(&b.node, dv(m * 60, m as f64));
        }
    }
    const FIRST: i64 = -1;
    const LAST: i64 = -2;
    type Row = (Option<i64>, Option<i64>, u32, bool, &'static [i64]);
    let table: &[Row] = &[
        (Some(60), Some(65), 0, true, &[60, 62, 63, 65]),
        (Some(60), Some(65), 0, false, &[60, 62, 63]),
        (Some(61), Some(64), 0, true, &[60, 62, 63, 65]),
        (Some(61), Some(64), 0, false, &[62, 63]),
        (Some(65), Some(60), 0, true, &[65, 63, 62, 60]),
        (Some(65), Some(60), 0, false, &[65, 63, 62]),
        (Some(64), Some(61), 0, true, &[65, 63, 62, 60]),
        (Some(64), Some(61), 0, false, &[63, 62]),
        (Some(59), Some(65), 0, true, &[FIRST, 60, 62, 63, 65]),
        (Some(59), Some(65), 0, false, &[60, 62, 63]),
        (Some(61), Some(67), 0, true, &[60, 62, 63, 65, 66, LAST]),
        (Some(61), Some(67), 0, false, &[62, 63, 65, 66]),
        (Some(60), Some(65), 3, true, &[60, 62, 63]),
        (Some(60), Some(65), 3, false, &[60, 62, 63]),
        (Some(61), Some(64), 3, true, &[60, 62, 63]),
        (Some(61), Some(64), 3, false, &[62, 63]),
        (Some(65), Some(60), 3, true, &[65, 63, 62]),
        (Some(65), Some(60), 3, false, &[65, 63, 62]),
        (Some(64), Some(61), 3, true, &[65, 63, 62]),
        (Some(64), Some(61), 3, false, &[63, 62]),
        (Some(59), Some(65), 3, true, &[FIRST, 60, 62]),
        (Some(59), Some(65), 3, false, &[60, 62, 63]),
        (Some(61), Some(67), 3, true, &[60, 62, 63]),
        (Some(61), Some(67), 3, false, &[62, 63, 65]),
        (Some(60), None, 3, true, &[60, 62, 63]),
        (Some(60), None, 3, false, &[60, 62, 63]),
        (Some(60), None, 6, true, &[60, 62, 63, 65, 66, LAST]),
        (Some(60), None, 6, false, &[60, 62, 63, 65, 66]),
        (Some(67), None, 6, true, &[66, LAST]),
        (Some(67), None, 6, false, &[]),
        (None, Some(66), 3, true, &[66, 65, 63]),
        (None, Some(66), 3, false, &[66, 65, 63]),
        (None, Some(66), 6, true, &[66, 65, 63, 62, 60, FIRST]),
        (None, Some(66), 6, false, &[66, 65, 63, 62, 60]),
        (None, Some(48), 6, true, &[60, FIRST]),
        (None, Some(48), 6, false, &[]),
        (Some(48), Some(48), 0, true, &[FIRST, 60]),
        (Some(48), Some(48), 0, false, &[]),
        (Some(48), Some(48), 1, true, &[FIRST]),
        (Some(48), Some(48), 1, false, &[]),
        (Some(48), Some(48), 2, true, &[FIRST, 60]),
        (Some(60), Some(60), 0, true, &[60, 62]),
        (Some(60), Some(60), 0, false, &[60]),
        (Some(60), Some(60), 1, true, &[60]),
        (Some(60), Some(60), 1, false, &[60]),
        (Some(61), Some(61), 0, true, &[60, 62]),
        (Some(61), Some(61), 0, false, &[]),
        (Some(61), Some(61), 1, true, &[60]),
        (Some(61), Some(61), 1, false, &[]),
    ];
    for row in table {
        let (start, end, n, bounds, expected) = *row;
        let time = |m: Option<i64>| m.map_or(DateTime::MIN, minute);
        // one response, as in the table
        let r = b
            .read_one(
                ExtensionObject::from_value(ReadRawModifiedDetails {
                    is_read_modified: false,
                    start_time: time(start),
                    end_time: time(end),
                    num_values_per_node: n,
                    return_bounds: bounds,
                }),
                None,
            )
            .await;
        let HistoryData { data_values } = r.history_data.into_inner().unwrap();
        let values = data_values.unwrap();
        let mut previous = None;
        assert_eq!(values.len(), expected.len(), "{row:?}: {values:?}");
        for (v, e) in values.iter().zip(expected) {
            let at = v.source_timestamp.unwrap();
            if *e < 0 {
                assert_eq!(v.status(), StatusCode::BAD_BOUND_NOT_FOUND, "{row:?}");
                let limit = if *e == FIRST { start } else { end };
                let synthetic = previous.map(|p: DateTime| {
                    let s = if *e == FIRST { -1 } else { 1 };
                    DateTime::from_ticks(p.ticks() + s * DateTime::TICKS_PER_SECOND)
                });
                assert_eq!(Some(at), limit.map(minute).or(synthetic), "{row:?}");
            } else {
                assert_eq!(at, minute(*e), "{row:?}");
            }
            previous = Some(at);
        }
        if expected.is_empty() {
            assert_eq!(r.status_code, StatusCode::GOOD_NO_DATA, "{row:?}");
        }
    }
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn continuation_points() {
    let limits = HistoryLimits {
        continuation_point_lifetime: Duration::from_millis(400),
        ..small_pages()
    };
    let b = start(DataTypeId::Double, HistoryOptions::default(), limits).await;
    b.fill(50);
    let details = || raw_details(t(0), t(50), 5);
    let a = b.read_one(details(), None).await;
    let c = b.read_one(details(), None).await;
    assert!(a.status_code.is_good() && c.status_code.is_good());
    assert!(!a.continuation_point.is_null());
    // bounded per session
    assert_eq!(
        b.read_one(details(), None).await.status_code,
        StatusCode::BAD_NO_CONTINUATION_POINTS
    );
    // used once
    let a2 = b.read_one(details(), Some(&a)).await;
    let HistoryData { data_values } = a2.history_data.clone().into_inner().unwrap();
    assert_eq!(doubles(&data_values.unwrap()), floats(5..10));
    let invalid = StatusCode::BAD_CONTINUATION_POINT_INVALID;
    assert_eq!(b.read_one(details(), Some(&a)).await.status_code, invalid);
    // of another kind of read
    let processed = ExtensionObject::from_value(ReadProcessedDetails {
        start_time: t(0),
        end_time: t(1),
        aggregate_type: Some(vec![ObjectId::AggregateFunction_Count.into()]),
        ..Default::default()
    });
    assert_eq!(b.read_one(processed, Some(&a2)).await.status_code, invalid);
    // released
    let release = |p: &HistoryReadResult| {
        let session = b.session.clone();
        let node = HistoryReadValueId {
            node_id: b.node.clone(),
            continuation_point: p.continuation_point.clone(),
            ..Default::default()
        };
        async move {
            session
                .history_read(
                    raw_details(t(0), t(50), 5),
                    TimestampsToReturn::Both,
                    true,
                    vec![node],
                )
                .await
                .unwrap()
                .remove(0)
                .status_code
        }
    };
    assert_eq!(release(&c).await, StatusCode::GOOD);
    assert_eq!(release(&c).await, invalid);
    // expired
    let a = b.read_one(details(), None).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(b.read_one(details(), Some(&a)).await.status_code, invalid);
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_requests() {
    let b = start(DataTypeId::Double, HistoryOptions::default(), small_pages()).await;
    b.fill(5);
    let status = |details| {
        let b = &b;
        async move { b.read_one(details, None).await.status_code }
    };
    let nul = DateTime::MIN;
    let invalid = StatusCode::BAD_HISTORY_OPERATION_INVALID;
    assert_eq!(status(raw_details(t(0), nul, 0)).await, invalid);
    assert_eq!(status(raw_details(nul, nul, 5)).await, invalid);
    assert_eq!(
        status(ExtensionObject::from_value(Annotation::default())).await,
        invalid
    );
    assert_eq!(status(ExtensionObject::default()).await, invalid);
    assert_eq!(
        status(raw_details(t(100), t(200), 0)).await,
        StatusCode::GOOD_NO_DATA
    );
    // node without history, unknown node, too many nodes
    let read = |nodes: Vec<NodeId>| {
        let session = b.session.clone();
        async move {
            session
                .history_read(
                    raw_details(t(0), t(5), 0),
                    TimestampsToReturn::Both,
                    false,
                    nodes
                        .into_iter()
                        .map(|node_id| HistoryReadValueId {
                            node_id,
                            ..Default::default()
                        })
                        .collect(),
                )
                .await
        }
    };
    let r = read(vec![
        VariableId::Server_ServerStatus.into(),
        ObjectId::Server.into(),
        NodeId::numeric(1, 987_654),
        b.node.clone(),
    ])
    .await
    .unwrap();
    let r: Vec<_> = r.iter().map(|r| r.status_code).collect();
    assert_eq!(
        r,
        [
            StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED,
            StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED,
            StatusCode::BAD_NODE_ID_UNKNOWN,
            StatusCode::GOOD
        ]
    );
    let e = read(vec![b.node.clone(); 101]).await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_TOO_MANY_OPERATIONS);
    // aggregates
    let processed = |aggregates: Vec<NodeId>, start, end, interval| {
        ExtensionObject::from_value(ReadProcessedDetails {
            start_time: start,
            end_time: end,
            processing_interval: interval,
            aggregate_type: Some(aggregates),
            aggregate_configuration: opcua_rs::types::AggregateConfiguration {
                use_server_capabilities_defaults: true,
                ..Default::default()
            },
        })
    };
    let average = || vec![ObjectId::AggregateFunction_Average.into()];
    let argument = StatusCode::BAD_INVALID_ARGUMENT;
    for (d, expected) in [
        (processed(average(), t(0), t(0), 1.0), argument),
        (processed(average(), nul, t(5), 1.0), argument),
        (processed(average(), t(0), t(5), -1.0), argument),
        (processed(average(), t(0), t(5), f64::NAN), argument),
        (
            processed(vec![ObjectId::Server.into()], t(0), t(5), 1.0),
            StatusCode::BAD_AGGREGATE_NOT_SUPPORTED,
        ),
    ] {
        assert_eq!(status(d).await, expected);
    }
    let e = b
        .session
        .history_read(
            processed(vec![], t(0), t(5), 1.0),
            TimestampsToReturn::Source,
            false,
            vec![HistoryReadValueId {
                node_id: b.node.clone(),
                ..Default::default()
            }],
        )
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_AGGREGATE_LIST_MISMATCH);
    // a tiny interval over a huge range: bounded answers, resumable
    let r = b
        .read_one(processed(average(), t(0), DateTime::MAX, 0.001), None)
        .await;
    assert!(r.status_code.is_good() && !r.continuation_point.is_null());
    let HistoryData { data_values } = r.history_data.into_inner().unwrap();
    assert_eq!(data_values.unwrap().len(), 7);
    // read only history
    let e = b
        .session
        .history_update_data(&b.node, PerformUpdateType::Insert, vec![dv(9, 9.0)])
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED);
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn at_time_and_processed() {
    // few values loaded at once: the aggregates are computed in several rounds
    let limits = HistoryLimits {
        max_aggregate_values: 25,
        ..small_pages()
    };
    let b = start(DataTypeId::Double, HistoryOptions::default(), limits).await;
    b.fill(100);
    let half = |s: i64| DateTime::from_ticks(t(s).ticks() + 5_000_000);
    let v = b
        .session
        .history_read_at_time(&b.node, &[t(3), half(3), t(-5), half(99), half(50)], false)
        .await
        .unwrap();
    assert_eq!(doubles(&v), [3.0, 3.5, f64::NEG_INFINITY, 99.0, 50.5], "{v:?}");
    assert_eq!(v[0].status(), StatusCode::GOOD);
    assert_eq!(v[1].status().bits(), 0x0000_0402, "interpolated");
    assert_eq!(v[2].status(), StatusCode::BAD_NO_DATA);
    assert_eq!(v[3].status().code(), StatusCode::UNCERTAIN_DATA_SUB_NORMAL);
    assert_eq!(v[1].source_timestamp, Some(half(3)));

    let read = |aggregate: ObjectId, start, end, processing_interval| {
        let (session, node) = (b.session.clone(), b.node.clone());
        async move {
            let r = ProcessedRead {
                start,
                end,
                processing_interval,
                aggregate: aggregate.into(),
                configuration: None,
            };
            let v = session.history_read_processed(&node, &r, usize::MAX).await?;
            Ok::<_, ClientError>(doubles(&v.values))
        }
    };
    use ObjectId as O;
    let v = read(O::AggregateFunction_Average, t(0), t(100), 10_000.0)
        .await
        .unwrap();
    assert_eq!(v, (0..10).map(|i| f64::from(i) * 10.0 + 4.5).collect::<Vec<_>>());
    let v = read(O::AggregateFunction_Maximum, t(100), t(0), 20_000.0)
        .await
        .unwrap();
    assert_eq!(v, [99.0, 80.0, 60.0, 40.0, 20.0]);
    let v = read(O::AggregateFunction_TimeAverage, t(0), t(90), 5_000.0)
        .await
        .unwrap();
    assert_eq!(v.len(), 18);
    assert_eq!((v[0], v[17]), (2.5, 87.5));
    // more values than allowed in one interval
    let e = read(O::AggregateFunction_Average, t(0), t(100), 50_000.0)
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_RESOURCE_UNAVAILABLE);
    let e = read(O::AggregateFunction_AnnotationCount, t(0), t(100), 0.0)
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_AGGREGATE_NOT_SUPPORTED);
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn updates_and_modified_values() {
    let options = HistoryOptions::default().writable(true);
    let b = start(DataTypeId::Double, options, small_pages()).await;
    b.fill(10);
    let s = &b.session;
    use PerformUpdateType as P;
    let half = |s: i64, v: f64| {
        DataValue::new(v).with_source_timestamp(DateTime::from_ticks(t(s).ticks() + 5_000_000))
    };
    let r = s
        .history_update_data(
            &b.node,
            P::Insert,
            vec![half(1, 1.5), dv(2, 0.0), dv(3, "text"), DataValue::new(1.0)],
        )
        .await
        .unwrap();
    assert_eq!(
        r,
        [
            StatusCode::GOOD_ENTRY_INSERTED,
            StatusCode::BAD_ENTRY_EXISTS,
            StatusCode::BAD_TYPE_MISMATCH,
            StatusCode::BAD_INVALID_TIMESTAMP
        ]
    );
    let r = s
        .history_update_data(&b.node, P::Replace, vec![dv(2, 2.2), dv(77, 0.0)])
        .await
        .unwrap();
    assert_eq!(
        r,
        [StatusCode::GOOD_ENTRY_REPLACED, StatusCode::BAD_NO_ENTRY_EXISTS]
    );
    let r = s
        .history_update_data(&b.node, P::Update, vec![dv(2, 2.4), dv(10, 10.0)])
        .await
        .unwrap();
    assert_eq!(
        r,
        [StatusCode::GOOD_ENTRY_REPLACED, StatusCode::GOOD_ENTRY_INSERTED]
    );
    let e = s
        .history_update_data(&b.node, P::Remove, vec![dv(2, 2.4)])
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_INVALID_ARGUMENT);
    // [4, 6) deleted, then 8
    let r = s.history_delete_range(&b.node, t(4), t(6), false).await.unwrap();
    assert_eq!(r, StatusCode::GOOD);
    let r = s.history_delete_range(&b.node, t(4), t(6), false).await.unwrap();
    assert_eq!(r, StatusCode::GOOD_NO_DATA);
    let r = s.history_delete_at_time(&b.node, &[t(8), t(8)]).await.unwrap();
    assert_eq!(r, [StatusCode::GOOD, StatusCode::BAD_NO_ENTRY_EXISTS]);
    let all = HistoryRange::between(t(0), t(100));
    assert_eq!(b.raw(&all).await, [0.0, 1.0, 1.5, 2.4, 3.0, 6.0, 7.0, 9.0, 10.0]);
    // modified values: old values except for the insertions; pages of 7 values and less
    for page in [0, 3] {
        let m = s
            .history_read_modified(&b.node, &all.clone().page_size(page), 100)
            .await
            .unwrap();
        let m: Vec<_> = m
            .values
            .iter()
            .map(|m| (doubles(std::slice::from_ref(&m.value))[0], m.info.update_type))
            .collect();
        use HistoryUpdateType as U;
        assert_eq!(
            m,
            [
                (1.5, U::Insert),
                (2.2, U::Update),
                (2.0, U::Replace),
                (4.0, U::Delete),
                (5.0, U::Delete),
                (8.0, U::Delete),
                (10.0, U::Insert),
            ]
        );
    }
    let e = s
        .history_read_modified(&b.node, &all.clone().with_bounds(), 100)
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_INVALID_ARGUMENT);
    s.history_delete_range(&b.node, t(0), t(100), true).await.unwrap();
    assert!(
        s.history_read_modified(&b.node, &all, 100)
            .await
            .unwrap()
            .values
            .is_empty()
    );
    // permissions: read and insert only
    b.server
        .address_space()
        .write()
        .set_role_permissions(
            &b.node,
            Some(vec![RolePermissionType {
                role_id: WellKnownRole::Anonymous.node_id(),
                permissions: PermissionType::READ_HISTORY | PermissionType::INSERT_HISTORY,
            }]),
        )
        .unwrap();
    let r = s
        .history_update_data(&b.node, P::Insert, vec![dv(20, 20.0)])
        .await
        .unwrap();
    assert_eq!(r, [StatusCode::GOOD_ENTRY_INSERTED]);
    let denied = StatusCode::BAD_USER_ACCESS_DENIED;
    for op in [P::Replace, P::Update] {
        let e = s
            .history_update_data(&b.node, op, vec![dv(20, 20.0)])
            .await
            .unwrap_err();
        assert_eq!(e.status_code(), denied);
    }
    let e = s.history_delete_at_time(&b.node, &[t(1)]).await.unwrap_err();
    assert_eq!(e.status_code(), denied);
    b.server
        .address_space()
        .write()
        .set_role_permissions(&b.node, Some(vec![]))
        .unwrap();
    let e = s
        .history_read_raw(&b.node, &HistoryRange::between(t(0), t(1)), 9)
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), denied);
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn collection_arrays_and_annotations() {
    let options = HistoryOptions {
        aggregate_options: AggregateOptions {
            stepped: true,
            percent_data_good: 80,
            ..Default::default()
        },
        annotations: true,
        ..HistoryOptions::default().writable(true)
    };
    let b = start(DataTypeId::Double, options, HistoryLimits::default()).await;
    // values written by a client are recorded too, all of them
    for i in 0..20 {
        let s = b
            .session
            .write_value(&b.node, vec![f64::from(i), f64::from(i) + 0.5])
            .await
            .unwrap();
        assert_eq!(s, StatusCode::GOOD);
    }
    let mut range = HistoryRange::last_before(DateTime::now(), 100);
    range.index_range = "1".into();
    let v = b
        .session
        .history_read_raw(&b.node, &range, 100)
        .await
        .unwrap()
        .values;
    assert_eq!(v.len(), 20);
    assert_eq!(v[0].value, Some(Variant::from(vec![19.5])));
    range.index_range = "5".into();
    let v = b
        .session
        .history_read_raw(&b.node, &range, 100)
        .await
        .unwrap()
        .values;
    assert_eq!(v[0].status(), StatusCode::BAD_INDEX_RANGE_NO_DATA);

    // address space: attributes, configuration, capabilities
    let s = &b.session;
    let v = s
        .read_attributes(
            &b.node,
            &[
                AttributeId::Historizing,
                AttributeId::AccessLevel,
                AttributeId::UserAccessLevel,
            ],
        )
        .await
        .unwrap();
    let v: Vec<_> = v.into_iter().filter_map(|v| v.value).collect();
    assert_eq!(
        v,
        [Variant::Boolean(true), Variant::Byte(0x0F), Variant::Byte(0x0F)]
    );
    let config = s
        .translate_browse_path_from(&b.node, "<HasHistoricalConfiguration>HA Configuration")
        .await;
    let config = match config {
        Ok(c) => c,
        Err(_) => {
            // relative path syntax without reference names: browse
            let refs = s
                .browse(&opcua_rs::client::BrowseDescription {
                    node_id: b.node.clone(),
                    reference_type_id: ReferenceTypeId::HasHistoricalConfiguration.into(),
                    result_mask: 63,
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(refs.len(), 1);
            refs[0].node_id.node_id.clone()
        }
    };
    for (path, expected) in [
        ("/Stepped", Variant::Boolean(true)),
        ("/AggregateConfiguration/PercentDataGood", Variant::Byte(80)),
        (
            "/AggregateConfiguration/TreatUncertainAsBad",
            Variant::Boolean(true),
        ),
    ] {
        let id = s.translate_browse_path_from(&config, path).await.unwrap();
        assert_eq!(s.read_value(&id).await.unwrap().value, Some(expected), "{path}");
    }
    let id = s
        .translate_browse_path_from(&config, "/AggregateFunctions/TimeAverage2")
        .await
        .unwrap();
    assert_eq!(id, ObjectId::AggregateFunction_TimeAverage2.node_id());
    let functions = s
        .browse_children(&ObjectId::HistoryServerCapabilities_AggregateFunctions.into())
        .await
        .unwrap();
    assert_eq!(functions.len(), 37);
    for (id, expected) in [
        (
            VariableId::HistoryServerCapabilities_AccessHistoryDataCapability,
            Variant::Boolean(true),
        ),
        (
            VariableId::HistoryServerCapabilities_AccessHistoryEventsCapability,
            Variant::Boolean(false),
        ),
        (
            VariableId::HistoryServerCapabilities_MaxReturnDataValues,
            Variant::UInt32(10_000),
        ),
        (
            VariableId::Server_ServerCapabilities_OperationLimits_MaxNodesPerHistoryReadData,
            Variant::UInt32(100),
        ),
    ] {
        assert_eq!(s.read_value(&id.into()).await.unwrap().value, Some(expected));
    }

    // annotations: a structured history of its own
    let annotations = s
        .translate_browse_path_from(&b.node, "/Annotations")
        .await
        .unwrap();
    let note = |s: i64, text: &str| {
        dv(
            s,
            Variant::from_structure(Annotation {
                message: text.into(),
                user_name: "operator".into(),
                annotation_time: t(1000),
            }),
        )
    };
    use PerformUpdateType as P;
    let r = s
        .history_update_structure_data(
            &annotations,
            P::Insert,
            vec![note(1, "a"), note(2, "b"), dv(3, 1.0)],
        )
        .await
        .unwrap();
    assert_eq!(
        r,
        [
            StatusCode::GOOD_ENTRY_INSERTED,
            StatusCode::GOOD_ENTRY_INSERTED,
            StatusCode::BAD_TYPE_MISMATCH
        ]
    );
    let r = s
        .history_update_structure_data(&annotations, P::Remove, vec![note(1, "a"), note(5, "")])
        .await
        .unwrap();
    assert_eq!(r, [StatusCode::GOOD, StatusCode::BAD_NO_ENTRY_EXISTS]);
    let v = s
        .history_read_raw(&annotations, &HistoryRange::between(t(0), t(10)), 10)
        .await
        .unwrap()
        .values;
    assert_eq!(v.len(), 1);
    let Some(Variant::ExtensionObject(eo)) = &v[0].value else {
        panic!("{v:?}")
    };
    assert_eq!(eo.inner_as::<Annotation>().unwrap().message.as_str(), "b");
    let now = DateTime::now();
    let r = ProcessedRead {
        start: t(0),
        end: DateTime::from_ticks(now.ticks() + 10_000_000),
        processing_interval: 0.0,
        aggregate: ObjectId::AggregateFunction_AnnotationCount.into(),
        configuration: None,
    };
    let v = s.history_read_processed(&b.node, &r, 10).await.unwrap().values;
    assert_eq!(v[0].value, Some(Variant::Int32(1)));
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn response_size_is_bounded() {
    let limits = HistoryLimits {
        max_response_bytes: 10_000,
        ..Default::default()
    };
    let b = start(DataTypeId::String, HistoryOptions::default(), limits).await;
    {
        let mut space = b.server.address_space().write();
        for i in 0..30 {
            space.set_value(&b.node, dv(i, "x".repeat(1_000)));
        }
    }
    let r = b.read_one(raw_details(t(0), t(100), 0), None).await;
    let HistoryData { data_values } = r.history_data.into_inner().unwrap();
    let n = data_values.unwrap().len();
    assert!((5..10).contains(&n), "{n}");
    let v = b
        .session
        .history_read_raw(&b.node, &HistoryRange::between(t(0), t(100)), 100)
        .await
        .unwrap();
    assert_eq!(v.values.len(), 30);
    // the same value asked many times
    let v = b
        .session
        .history_read_at_time(&b.node, &[t(3); 50], false)
        .await
        .unwrap();
    assert_eq!(v.len(), 50);
    // not a numeric variable
    let r = ProcessedRead {
        start: t(0),
        end: t(10),
        processing_interval: 0.0,
        aggregate: ObjectId::AggregateFunction_Average.into(),
        configuration: None,
    };
    let e = b
        .session
        .history_read_processed(&b.node, &r, 1)
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_AGGREGATE_NOT_SUPPORTED);
    b.stop().await;
}

/// A slow storage: written by a thread, seen by the reads that follow, not lost at shutdown.
#[derive(Debug, Default)]
struct Slow(MemoryHistory);

impl HistoryStorage for Slow {
    fn append(&self, values: &[(NodeId, DataValue)]) -> Result<(), opcua_rs::server::history::HistoryError> {
        std::thread::sleep(Duration::from_millis(20));
        self.0.append(values)
    }

    fn read_raw(
        &self,
        node: &NodeId,
        q: &RawQuery,
    ) -> Result<RawPage, opcua_rs::server::history::HistoryError> {
        self.0.read_raw(node, q)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_storage() {
    let storage = Arc::new(Slow::default());
    let options = HistoryOptions::shared(storage.clone()).writable(true);
    let b = start(DataTypeId::Double, options, HistoryLimits::default()).await;
    let started = std::time::Instant::now();
    b.fill(2_000);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(
        b.raw(&HistoryRange::between(t(0), t(2_000))).await,
        floats(0..2_000)
    );
    // optional operations of the storage
    let e = b
        .session
        .history_update_data(&b.node, PerformUpdateType::Insert, vec![dv(-1, 1.0)])
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED);
    b.fill(3_000);
    let node = b.node.clone();
    assert_eq!(b.server.history().lost_values(), 0);
    b.stop().await;
    assert_eq!(storage.0.len(&node), 3_000);
}

#[derive(Debug)]
struct Events;

impl HistoryEventSource for Events {
    fn read(&self, _node: &NodeId, q: &HistoryEventQuery<'_>) -> Result<HistoryEventPage, StatusCode> {
        let first = q.continuation.map_or(0, |c| usize::from(c[0]));
        let events = (first..5)
            .take(q.limit)
            .map(|i| HistoryEventFieldList {
                event_fields: Some(vec![Variant::Int32(i32::try_from(i).unwrap())]),
            })
            .collect::<Vec<_>>();
        let next = first + events.len();
        Ok(HistoryEventPage {
            events,
            continuation: (next < 5).then(|| vec![u8::try_from(next).unwrap()]),
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn event_source() {
    let limits = HistoryLimits {
        max_return_events: 2,
        ..Default::default()
    };
    let b = start(DataTypeId::Double, HistoryOptions::default(), limits).await;
    let read = |point| {
        let s = b.session.clone();
        async move {
            s.history_read(
                ExtensionObject::from_value(ReadEventDetails {
                    start_time: t(0),
                    end_time: t(1),
                    ..Default::default()
                }),
                TimestampsToReturn::Both,
                false,
                vec![HistoryReadValueId {
                    node_id: ObjectId::Server.into(),
                    continuation_point: point,
                    ..Default::default()
                }],
            )
            .await
            .unwrap()
            .remove(0)
        }
    };
    assert_eq!(
        read(Default::default()).await.status_code,
        StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED
    );
    b.server
        .history()
        .set_event_source(
            &mut b.server.address_space().write(),
            &ObjectId::Server.into(),
            Arc::new(Events),
        )
        .unwrap();
    let mut point = Default::default();
    let mut n = 0;
    loop {
        let r = read(point).await;
        assert_eq!(r.status_code, StatusCode::GOOD);
        let HistoryEvent { events } = r.history_data.into_inner().unwrap();
        n += events.unwrap().len();
        point = r.continuation_point;
        if point.is_null() {
            break;
        }
    }
    assert_eq!(n, 5);
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn uninstall() {
    let b = start(
        DataTypeId::Double,
        HistoryOptions::default(),
        HistoryLimits::default(),
    )
    .await;
    b.fill(3);
    let nodes = b.server.address_space().read().node_count();
    {
        let mut space = b.server.address_space().write();
        let h = b.server.history();
        assert!(h.install(&mut space, &b.node, HistoryOptions::default()).is_err());
        h.uninstall(&mut space, &b.node).unwrap();
        assert!(h.uninstall(&mut space, &b.node).is_err());
        assert!(space.node_count() < nodes);
        h.install(&mut space, &b.node, HistoryOptions::default()).unwrap();
        assert_eq!(space.node_count(), nodes);
        h.uninstall(&mut space, &b.node).unwrap();
    }
    let e = b
        .session
        .history_read_raw(&b.node, &HistoryRange::between(t(0), t(9)), 9)
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED);
    b.stop().await;
}

#[cfg(feature = "history-sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_storage() {
    use opcua_rs::server::history::{SqliteHistory, SqliteHistoryOptions};
    let dir = tempfile::tempdir().unwrap();
    let open = || SqliteHistory::open(dir.path().join("h.db"), SqliteHistoryOptions::default()).unwrap();
    let options = HistoryOptions::new(open()).writable(true);
    let b = start(DataTypeId::Double, options, small_pages()).await;
    b.fill(100);
    let all = HistoryRange::between(t(0), t(1000));
    assert_eq!(b.raw(&all).await, floats(0..100));
    let r = b
        .session
        .history_update_data(&b.node, PerformUpdateType::Replace, vec![dv(5, 55.0)])
        .await
        .unwrap();
    assert_eq!(r, [StatusCode::GOOD_ENTRY_REPLACED]);
    b.fill(0);
    b.server
        .address_space()
        .write()
        .set_value(&b.node, dv(100, 100.0));
    b.stop().await;
    // kept by the file, including the value written just before the shutdown
    let b = start(DataTypeId::Double, HistoryOptions::new(open()), small_pages()).await;
    let v = b.raw(&all).await;
    assert_eq!((v.len(), v[5], v[100]), (101, 55.0, 100.0));
    b.stop().await;
}
