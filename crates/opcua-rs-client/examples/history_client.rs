//! Historical access from a client: raw values page by page, values at given times,
//! aggregates, updates.
//!
//! ```text
//! cargo run -p opcua-rs-client --example history_client -- opc.tcp://127.0.0.1:4840/UA/History
//! ```
//!
//! Reads the dataset of `history_server` (or of the node-opcua server of
//! `tests/interop/scenarios/history`) and prints one line per value:
//! `scenario <tab> index <tab> time (ms since 1970) <tab> value <tab> status#bits`, or
//! `scenario <tab> error <tab> status`. The interop scenario compares these lines with those of
//! the node-opcua client.

use std::error::Error;

use futures::TryStreamExt;
use opcua_rs_client::{Client, ClientResult, HistoryRange, ProcessedRead, Session};
use opcua_rs_client::{MessageSecurityMode, NodeId, ObjectId, SecurityPolicy, StatusCode, Variant};
use opcua_rs_types::{DataValue, DateTime, PerformUpdateType};

/// 2024-01-01T12:00:00Z.
const START_MS: i64 = 1_704_110_400_000;

fn at(ms: i64) -> DateTime {
    DateTime::from_unix_millis(START_MS + ms)
}

fn show(scenario: &str, values: ClientResult<Vec<DataValue>>) {
    let values = match values {
        Ok(v) => v,
        Err(e) => {
            println!("{scenario}\terror\t{}", name(e.status_code()));
            return;
        }
    };
    for (i, v) in values.iter().enumerate() {
        let time = v.source_timestamp.unwrap_or_default().to_unix_millis();
        let value = match &v.value {
            Some(Variant::Double(d)) => format!("{d:.6}"),
            Some(Variant::Int32(d)) => format!("{d}.000000"),
            Some(Variant::UInt32(d)) => format!("{d}.000000"),
            Some(Variant::StatusCode(s)) => name(*s),
            None | Some(Variant::Empty) => "-".into(),
            Some(other) => format!("{other}"),
        };
        println!(
            "{scenario}\t{i}\t{time}\t{value}\t{}#{}",
            name(v.status()),
            v.status().info_bits() & 0x1F
        );
    }
    println!("{scenario}\tcount\t{}", values.len());
}

fn name(s: StatusCode) -> String {
    s.name().map_or_else(|| s.to_string(), str::to_owned)
}

async fn raw(session: &Session, node: &NodeId, range: HistoryRange) -> ClientResult<Vec<DataValue>> {
    Ok(session.history_read_raw(node, &range, 100_000).await?.values)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "opc.tcp://127.0.0.1:4840/UA/History".into());
    let client = Client::builder()
        .application_name("opcua-rs history client")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .build()?;
    let session = client.connect(&url).await?;
    let namespaces = session.read_namespace_array().await?;
    let ns = namespaces
        .iter()
        .position(|u| u == "urn:opcua-rs:history")
        .and_then(|i| u16::try_from(i).ok())
        .ok_or("no history namespace")?;
    let clean = NodeId::string(ns, "Clean");
    let historian = NodeId::string(ns, "Historian1");

    // the whole archive, 1000 values per response, as a stream
    let range = HistoryRange::between(at(0), at(2_500_000)).page_size(1_000);
    let all: ClientResult<Vec<DataValue>> = session.history_stream_raw(&clean, &range).try_collect().await;
    show("raw-paged", all);
    let r = HistoryRange::between(at(100_000), at(50_000));
    show("raw-backwards", raw(&session, &clean, r).await);
    let r = HistoryRange::last_before(at(2_000_000), 10);
    show("raw-last-10", raw(&session, &clean, r).await);
    let r = HistoryRange::between(at(10_500), at(20_500)).with_bounds();
    show("raw-bounds", raw(&session, &clean, r).await);

    let times = [at(10_000), at(10_500), at(12_250), at(3_000_000)];
    show(
        "at-time",
        session.history_read_at_time(&clean, &times, false).await,
    );

    use ObjectId as O;
    for (label, node, interval, end) in [
        ("clean", &clean, 60_000.0, 2_500_000),
        ("historian1", &historian, 16_000.0, 100_000),
    ] {
        for (aggregate, id) in [
            ("Interpolative", O::AggregateFunction_Interpolative),
            ("Average", O::AggregateFunction_Average),
            ("Minimum", O::AggregateFunction_Minimum),
            ("Maximum", O::AggregateFunction_Maximum),
            ("Count", O::AggregateFunction_Count),
            ("DurationGood", O::AggregateFunction_DurationGood),
            ("DurationBad", O::AggregateFunction_DurationBad),
            ("PercentGood", O::AggregateFunction_PercentGood),
            ("PercentBad", O::AggregateFunction_PercentBad),
            ("TimeAverage", O::AggregateFunction_TimeAverage),
            ("Total2", O::AggregateFunction_Total2),
            ("Range", O::AggregateFunction_Range),
            ("Delta", O::AggregateFunction_Delta),
            (
                "StandardDeviationSample",
                O::AggregateFunction_StandardDeviationSample,
            ),
            ("VariancePopulation", O::AggregateFunction_VariancePopulation),
        ] {
            let read = ProcessedRead {
                start: at(0),
                end: at(end),
                processing_interval: interval,
                aggregate: id.into(),
                configuration: None,
            };
            let r = session.history_read_processed(node, &read, 100_000).await;
            show(&format!("{label}-{aggregate}"), r.map(|v| v.values));
        }
    }

    // updates, far after the dataset
    let new = |ms, v: f64| DataValue::new(v).with_source_timestamp(at(ms));
    let steps = [
        (
            "update-insert",
            PerformUpdateType::Insert,
            vec![new(9_000_000, 1.0), new(9_001_000, 2.0)],
        ),
        (
            "update-insert-again",
            PerformUpdateType::Insert,
            vec![new(9_000_000, 1.0)],
        ),
        (
            "update-replace",
            PerformUpdateType::Replace,
            vec![new(9_000_000, 10.0), new(9_005_000, 5.0)],
        ),
    ];
    for (label, operation, values) in steps {
        match session.history_update_data(&clean, operation, values).await {
            Ok(r) => println!(
                "{label}\t{}",
                r.iter().map(|s| name(*s)).collect::<Vec<_>>().join(",")
            ),
            Err(e) => println!("{label}\terror\t{}", name(e.status_code())),
        }
    }
    let r = HistoryRange::between(at(9_000_000), at(9_010_000));
    show("update-result", raw(&session, &clean, r).await);
    match session
        .history_delete_range(&clean, at(9_000_000), at(9_010_000), false)
        .await
    {
        Ok(s) => println!("update-delete\t{}", name(s)),
        Err(e) => println!("update-delete\terror\t{}", name(e.status_code())),
    }
    session.close().await?;
    Ok(())
}
