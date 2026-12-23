//! A server with historical access (raw, modified, at time, aggregates, updates, annotations).
//!
//! ```text
//! cargo run -p opcua-rs-server --example history_server -- [--port 4840]
//! cargo run -p opcua-rs-server --features history-sqlite --example history_server -- --sqlite history.db
//! ```
//!
//! Security `None`, anonymous: demonstration and interoperability tests only, listens on
//! 127.0.0.1. Namespace `urn:opcua-rs:history`, under `Objects`:
//!
//! * `s=Clean` (Double): 2 500 good values, one per second from 2024-01-01T12:00:00Z (the
//!   dataset of `tests/interop/scenarios/history`);
//! * `s=Historian1` (Double): the first example of OPC 10000-13 Annex A;
//! * `s=Live` (Double): recorded while the server runs, writable, with annotations.

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use opcua_rs_address_space::VariableOptions;
use opcua_rs_server::history::{
    AggregateOptions, HistoryOptions, HistoryStorage, MemoryHistory, MemoryHistoryOptions,
};
use opcua_rs_server::{MessageSecurityMode, SecurityPolicy, Server};
use opcua_rs_types::{AccessLevelType, DataTypeId, DataValue, DateTime, NodeId, ObjectId, StatusCode};

/// 2024-01-01T12:00:00Z.
const START_MS: i64 = 1_704_110_400_000;

fn dv(ms: i64, value: Option<f64>, status: StatusCode) -> DataValue {
    let time = DateTime::from_unix_millis(START_MS + ms);
    DataValue {
        value: value.map(Into::into),
        ..DataValue::from_status(status)
    }
    .with_source_timestamp(time)
    .with_server_timestamp(time)
}

fn clean() -> Vec<DataValue> {
    (0..2_500u32)
        .map(|i| {
            let v = 100.0 * (f64::from(i) / 50.0).sin() + f64::from(i % 7);
            dv(i64::from(i) * 1_000, Some(v), StatusCode::GOOD)
        })
        .collect()
}

fn historian1() -> Vec<DataValue> {
    let (good, bad) = (StatusCode::GOOD, StatusCode::BAD);
    [
        (None, StatusCode::BAD_NO_DATA),
        (Some(10.0), good),
        (Some(20.0), good),
        (Some(30.0), good),
        (Some(40.0), bad),
        (Some(50.0), good),
        (Some(60.0), good),
        (Some(70.0), StatusCode::UNCERTAIN),
        (Some(80.0), good),
        (Some(90.0), good),
    ]
    .into_iter()
    .zip(0..)
    .map(|((v, s), i)| dv(i * 10_000, v, s))
    .collect()
}

fn storage(sqlite: Option<&str>) -> Result<Arc<dyn HistoryStorage>, Box<dyn Error>> {
    match sqlite {
        #[cfg(feature = "history-sqlite")]
        Some(path) => Ok(Arc::new(opcua_rs_server::history::SqliteHistory::open(
            path,
            Default::default(),
        )?)),
        #[cfg(not(feature = "history-sqlite"))]
        Some(_) => Err("build with --features history-sqlite".into()),
        None => Ok(Arc::new(MemoryHistory::new(MemoryHistoryOptions {
            max_values: 100_000,
            ..Default::default()
        }))),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let (mut port, mut sqlite) = (4840u16, None);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--port" => port = args.next().ok_or("--port needs a number")?.parse()?,
            "--sqlite" => sqlite = Some(args.next().ok_or("--sqlite needs a file")?),
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    let server = Server::builder()
        .application_name("opcua-rs history server")
        .application_uri("urn:opcua-rs:history-server")
        .endpoint_url(format!("opc.tcp://127.0.0.1:{port}/UA/History"))
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .allow_anonymous(true)
        .build()?;
    let storage = storage(sqlite.as_deref())?;
    let live = {
        let mut space = server.address_space().write();
        let ns = space.register_namespace("urn:opcua-rs:history");
        let mut add = |name: &str, values: Vec<DataValue>, options: HistoryOptions| {
            let id = NodeId::string(ns, name);
            space.namespace(ns).add_variable(VariableOptions {
                node_id: Some(id.clone()),
                browse_name: name.into(),
                organized_by: Some(ObjectId::ObjectsFolder.into()),
                data_type: DataTypeId::Double.into(),
                access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
                ..Default::default()
            })?;
            let values: Vec<_> = values.into_iter().map(|v| (id.clone(), v)).collect();
            storage.append(&values)?;
            server.history().install(&mut space, &id, options)?;
            Ok::<_, Box<dyn Error>>(id)
        };
        let options = HistoryOptions::shared(storage.clone());
        add(
            "Clean",
            clean(),
            HistoryOptions {
                record: false,
                ..options.clone().writable(true)
            },
        )?;
        add(
            "Historian1",
            historian1(),
            HistoryOptions {
                record: false,
                aggregate_options: AggregateOptions {
                    treat_uncertain_as_bad: false,
                    ..Default::default()
                },
                ..options.clone()
            },
        )?;
        add("Live", Vec::new(), options.writable(true).annotations(true))?
    };
    let handle = server.start().await?;
    println!("READY {}", handle.endpoint_url());
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut n = 0.0f64;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tick.tick() => {
                n += 1.0;
                handle
                    .address_space()
                    .write()
                    .set_value(&live, DataValue::new_now((n / 10.0).sin() * 10.0));
            }
        }
    }
    handle.shutdown().await;
    Ok(())
}
