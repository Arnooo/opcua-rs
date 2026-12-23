//! Events and alarms from the client side: filter, limit alarm lifecycle, acknowledge, confirm,
//! refresh. Prints `PASS` / `FAIL` per step; exit code 1 when a step failed.
//!
//! ```text
//! cargo run -p opcua-rs --example alarms_client -- opc.tcp://127.0.0.1:4840/UA/Alarms
//! ```
//!
//! Works with `alarms_server` and with the node-opcua server of
//! `tests/interop/scenarios/events/node_server.mjs`: both have a `Tank` with a `Level`, a
//! `LevelAlarm` (exclusive limits 10, 20, 80, 90, with Confirm and shelving) and an `Emit` method.

use std::error::Error;
use std::time::Duration;

use opcua_rs::client::events::{field, of_type};
use opcua_rs::client::{ClientResult, EventData, EventFilterBuilder, EventItems};
use opcua_rs::prelude::*;
use opcua_rs::types::{ByteString, ObjectTypeId, VariantTypeId};

#[derive(Default)]
struct Report {
    failed: usize,
}

impl Report {
    fn check(&mut self, name: &str, ok: bool, details: impl std::fmt::Debug) {
        if ok {
            println!("PASS {name}");
        } else {
            self.failed += 1;
            println!("FAIL {name}: {details:?}");
        }
    }
}

async fn next(items: &mut EventItems) -> Option<EventData> {
    let n = tokio::time::timeout(Duration::from_secs(5), items.recv()).await;
    n.ok().flatten().map(|n| n.event)
}

/// The next event of the alarm accepted by `f`.
async fn wait(items: &mut EventItems, alarm: &NodeId, f: impl Fn(&EventData) -> bool) -> Option<EventData> {
    while let Some(e) = next(items).await {
        if e.condition_id().as_ref() == Some(alarm) && f(&e) {
            return Some(e);
        }
    }
    None
}

fn code(r: &ClientResult<()>) -> StatusCode {
    match r {
        Ok(()) => StatusCode::GOOD,
        Err(e) => e.status_code(),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let url = std::env::args().nth(1).ok_or("usage: alarms_client <url>")?;
    let session = Client::builder().build()?.connect(&url).await?;
    let ns = session
        .read_namespace_array()
        .await?
        .iter()
        .position(|u| u == "urn:opcua-rs:tank")
        .ok_or("the server has no tank")?;
    let ns = u16::try_from(ns)?;
    let id = |name: &str| NodeId::string(ns, name);
    let (tank, level, alarm) = (id("Tank"), id("Tank.Level"), id("Tank.LevelAlarm"));
    let mut report = Report::default();
    session.write_value(&level, 50.0).await?;

    let sub = session
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(50),
            ..Default::default()
        })
        .await?;
    let emit = |message: &'static str, severity: u16| {
        let (session, tank, method) = (&session, &tank, id("Tank.Emit"));
        async move {
            let args = vec![Variant::from(message), Variant::from(severity)];
            session.call(tank, &method, args).await
        }
    };

    // ---- where clauses: each filter selects among the same three events
    let basic = || EventFilterBuilder::basic().select(&format!("{ns}:Counter"));
    let filters = [
        ("no filter", basic(), vec!["alpha", "beta", "gamma"]),
        (
            "GreaterThanOrEqual",
            basic().filter(field("Severity").ge(500u16)),
            vec!["beta", "gamma"],
        ),
        (
            "And, Not",
            basic().filter(field("Severity").ge(500u16) & !field("Severity").gt(700u16)),
            vec!["beta"],
        ),
        (
            "Or, Equals",
            basic().filter(field("Severity").eq(100u16) | field("Severity").eq(900u16)),
            vec!["alpha", "gamma"],
        ),
        (
            "Between",
            basic().filter(field("Severity").between(50u16, 600u16)),
            vec!["alpha", "beta"],
        ),
        ("OfType", basic().of_type(ObjectTypeId::ConditionType), Vec::new()),
        (
            "Not(OfType)",
            basic().filter(!of_type(ObjectTypeId::ConditionType)),
            vec!["alpha", "beta", "gamma"],
        ),
    ];
    let mut streams = Vec::new();
    for (name, filter, expected) in filters {
        let r = MonitoredItemRequest::events_of(tank.clone(), filter);
        let items = sub.monitor_events(vec![r]).await?;
        let status = items.items.first().map(|i| i.status);
        report.check(
            &format!("create item: {name}"),
            status == Some(StatusCode::GOOD),
            status,
        );
        streams.push((name, items, expected));
    }
    for (message, severity) in [("alpha", 100), ("beta", 600), ("gamma", 900)] {
        let r = emit(message, severity).await?;
        report.check(&format!("emit {message}"), r.status_code.is_good(), r.status_code);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    for (name, mut items, expected) in streams {
        let handles = items.handles();
        sub.unmonitor(&handles).await?;
        let mut got = Vec::new();
        while let Some(n) = items.recv().await {
            got.push(n.event.message().text.as_str().to_owned());
            if name == "no filter" {
                let counter = n.event.get(&format!("{ns}:Counter")).cloned();
                let ok = counter
                    .as_ref()
                    .is_some_and(|v| v.type_id() == VariantTypeId::UInt32);
                report.check("custom field", ok, counter);
            }
        }
        report.check(&format!("where clause: {name}"), got == expected, &got);
    }

    // ---- limit alarm lifecycle
    let filter = EventFilterBuilder::conditions()
        .select("LimitState.CurrentState")
        .filter(of_type(ObjectTypeId::AlarmConditionType));
    let mut items = sub
        .monitor_events(vec![MonitoredItemRequest::events(filter)])
        .await?;
    session.write_value(&level, 85.0).await?;
    let active = |e: &EventData| e.boolean("ActiveState.Id") == Some(true);
    let e = wait(&mut items, &alarm, active).await.ok_or("no alarm event")?;
    report.check(
        "alarm active",
        e.boolean("AckedState.Id") == Some(false) && e.boolean("Retain") == Some(true),
        &e,
    );
    let state = match e.get("LimitState.CurrentState") {
        Some(Variant::LocalizedText(t)) => t.text.as_str().to_owned(),
        _ => String::new(),
    };
    report.check("limit state High", state == "High", state);

    // ---- refresh: another subscription only
    let other = session
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(50),
            ..Default::default()
        })
        .await?;
    let request = MonitoredItemRequest::events(EventFilterBuilder::conditions());
    let mut fresh = other.monitor_events(vec![request]).await?;
    other.condition_refresh().await?;
    let mut refreshed = Vec::new();
    while let Some(e) = next(&mut fresh).await {
        let end = e.is_refresh_end();
        refreshed.push(e);
        if end {
            break;
        }
    }
    let first = refreshed.first().is_some_and(EventData::is_refresh_start);
    let last = refreshed.last().is_some_and(EventData::is_refresh_end);
    let has_alarm = refreshed
        .iter()
        .any(|e| e.condition_id().as_ref() == Some(&alarm));
    report.check("condition refresh", first && last && has_alarm, &refreshed);
    other.delete().await?;

    // ---- acknowledge, confirm
    let unknown = ByteString::from(vec![1u8, 2, 3, 4]);
    let r = session.acknowledge(&alarm, &unknown, "unknown").await;
    report.check(
        "acknowledge: unknown EventId",
        code(&r) == StatusCode::BAD_EVENT_ID_UNKNOWN,
        code(&r),
    );
    let r = session.acknowledge(&alarm, &e.event_id(), "seen").await;
    report.check("acknowledge", r.is_ok(), code(&r));
    let acked = wait(&mut items, &alarm, |e| e.boolean("AckedState.Id") == Some(true)).await;
    report.check("acked event", acked.is_some(), &acked);
    let last = acked.unwrap_or(e);
    let r = session.acknowledge(&alarm, &last.event_id(), "again").await;
    report.check(
        "acknowledge: already acknowledged",
        code(&r) == StatusCode::BAD_CONDITION_BRANCH_ALREADY_ACKED,
        code(&r),
    );
    let r = session.add_comment(&alarm, &last.event_id(), "comment").await;
    report.check("add comment", r.is_ok(), code(&r));
    // some servers (node-opcua) only accept the EventId of the last event of the condition
    let commented = wait(
        &mut items,
        &alarm,
        |e| matches!(e.get("Comment"), Some(Variant::LocalizedText(t)) if t.text == "comment"),
    )
    .await;
    report.check("comment event", commented.is_some(), &commented);
    let last = commented.unwrap_or(last);
    let r = session.confirm(&alarm, &last.event_id(), "done").await;
    report.check("confirm", r.is_ok(), code(&r));
    let confirmed = wait(&mut items, &alarm, |e| {
        e.boolean("ConfirmedState.Id") == Some(true) && e.boolean("AckedState.Id") == Some(true)
    })
    .await;
    report.check("confirmed event", confirmed.is_some(), confirmed);

    // ---- shelving
    let r = session.one_shot_shelve(&alarm).await;
    report.check("one shot shelve", r.is_ok(), code(&r));
    let r = session.unshelve(&alarm).await;
    report.check("unshelve", r.is_ok(), code(&r));
    let r = session.unshelve(&alarm).await;
    report.check(
        "unshelve: not shelved",
        code(&r) == StatusCode::BAD_CONDITION_NOT_SHELVED,
        code(&r),
    );

    session.write_value(&level, 50.0).await?;
    let inactive = |e: &EventData| e.boolean("ActiveState.Id") == Some(false);
    let e = wait(&mut items, &alarm, inactive).await;
    // Retain is not checked: node-opcua always sets it on its "Back to normal" event
    let acked = e.as_ref().and_then(|e| e.boolean("AckedState.Id"));
    report.check("alarm inactive", acked == Some(true), e);

    session.close().await?;
    println!(
        "{}",
        if report.failed == 0 {
            "ALL PASSED"
        } else {
            "FAILED"
        }
    );
    std::process::exit(i32::from(report.failed != 0));
}
