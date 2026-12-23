//! `subscribe`, `events`.

use std::future::Future;
use std::time::Duration;

use opcua_rs_client::events::field;
use opcua_rs_client::{
    EventFilterBuilder, MonitoredItemRequest, NodeId, SessionEvent, Subscription, SubscriptionOptions,
};
use opcua_rs_types::{ObjectId, ObjectTypeId};

use super::{finish, value_members};
use crate::args::{EventsArgs, Global, StopArgs, SubscribeArgs};
use crate::connect::{connect, format_value, resolve, resolve_all};
use crate::error::CliError;
use crate::output::{Json, Output};
use crate::value::{format_variant, millis};

/// Decides when a stream of notifications ends: count, duration, Ctrl-C.
struct Stop {
    remaining: Option<u64>,
    deadline: Option<tokio::time::Instant>,
}

impl Stop {
    fn new(args: StopArgs) -> Self {
        Self {
            remaining: args.count,
            deadline: args
                .duration
                .and_then(|s| tokio::time::Instant::now().checked_add(Duration::from_secs(s))),
        }
    }

    /// The next notification, `None` at the end.
    async fn next<T>(&mut self, notification: impl Future<Output = Option<T>>) -> Option<T> {
        if self.remaining == Some(0) {
            return None;
        }
        let deadline = async {
            match self.deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        let next = tokio::select! {
            n = notification => n,
            () = deadline => None,
            _ = tokio::signal::ctrl_c() => None,
        };
        if let (Some(_), Some(n)) = (&next, &mut self.remaining) {
            *n -= 1;
        }
        next
    }
}

/// The connection was lost while waiting for notifications.
async fn lost(events: &mut tokio::sync::broadcast::Receiver<SessionEvent>) {
    loop {
        match events.recv().await {
            Ok(SessionEvent::ConnectionLost | SessionEvent::Closed) => return,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            _ => {}
        }
    }
}

/// The aggregate function with this name (also for `history`).
pub(crate) fn aggregate_function(name: &str) -> Result<NodeId, CliError> {
    ObjectId::from_name(&format!("AggregateFunction_{name}"))
        .map(NodeId::from)
        .ok_or_else(|| CliError::usage(format!("unknown aggregate {name:?} (Average, Minimum, Count...)")))
}

async fn subscription(session: &opcua_rs_client::Session, interval: u64) -> Result<Subscription, CliError> {
    Ok(session
        .create_subscription(SubscriptionOptions {
            publishing_interval: millis(interval),
            ..Default::default()
        })
        .await?)
}

pub(crate) async fn subscribe(
    global: &Global,
    args: &SubscribeArgs,
    out: &mut Output,
) -> Result<(), CliError> {
    let function = args.aggregate.as_deref().map(aggregate_function).transpose()?;
    let session = connect(global, &args.url).await?;
    let mut state = session.state_events();
    finish(&session, async {
        let nodes = resolve_all(&session, &args.nodes).await?;
        let sub = subscription(&session, args.interval).await?;
        let requests = nodes
            .iter()
            .map(|n| {
                let mut r = match &function {
                    Some(f) => MonitoredItemRequest::aggregate(n.clone(), f.clone(), millis(args.processing)),
                    None => MonitoredItemRequest::value(n.clone()).queue_size(100),
                };
                r.sampling_interval = args.sampling.map(millis);
                r
            })
            .collect();
        let mut items = sub.monitor(requests).await?;
        for (item, node) in items.items.iter().zip(&nodes) {
            if item.status.is_bad() {
                eprintln!("{}", crate::output::sanitize(&format!("{node}: {}", item.status)));
                return Err(item.status.into());
            }
            if function.is_some()
                && item
                    .aggregate
                    .as_ref()
                    .is_none_or(|a| a.revised_processing_interval <= 0.0)
            {
                eprintln!("warning: the server does not confirm the aggregate; it may send plain values");
            }
        }
        let mut stop = Stop::new(args.stop);
        loop {
            let change = tokio::select! {
                c = stop.next(items.recv()) => c,
                () = lost(&mut state) => return Err(opcua_rs_client::ClientError::Closed.into()),
            };
            let Some(change) = change else { return Ok(()) };
            let node = items.node_id(change.item).cloned().unwrap_or_default();
            if out.is_json() {
                let mut m = vec![("nodeId", Json::text(&node))];
                m.extend(value_members(&change.value));
                if change.overflow {
                    m.push(("overflow", Json::Bool(true)));
                }
                out.json(&Json::Object(m))?;
            } else {
                let time = change.value.source_timestamp.or(change.value.server_timestamp);
                let value = format_value(&session, &change.value).await;
                out.line(format!(
                    "{}  {node}  {value}",
                    time.map(|t| t.to_string()).unwrap_or_default()
                ))?;
            }
            out.flush()?;
        }
    })
    .await
}

pub(crate) async fn events(global: &Global, args: &EventsArgs, out: &mut Output) -> Result<(), CliError> {
    let session = connect(global, &args.url).await?;
    let mut state = session.state_events();
    finish(&session, async {
        let node = resolve(&session, &args.node).await?;
        let mut filter = if args.conditions {
            EventFilterBuilder::conditions()
        } else {
            EventFilterBuilder::basic()
        };
        if let Some(s) = args.severity {
            filter = filter.filter(field("Severity").ge(s));
        }
        let sub = subscription(&session, 500).await?;
        let mut events = sub
            .monitor_events(vec![MonitoredItemRequest::events_of(node, filter)])
            .await?;
        if let Some(i) = events.items.iter().find(|i| i.status.is_bad()) {
            return Err(i.status.into());
        }
        if args.conditions {
            sub.condition_refresh().await?;
        }
        let mut stop = Stop::new(args.stop);
        loop {
            let next = async {
                loop {
                    let n = events.recv().await?;
                    if !(n.event.is_refresh_start() || n.event.is_refresh_end()) {
                        return Some(n);
                    }
                }
            };
            let n = tokio::select! {
                n = stop.next(next) => n,
                () = lost(&mut state) => return Err(opcua_rs_client::ClientError::Closed.into()),
            };
            let Some(n) = n else { return Ok(()) };
            let e = &n.event;
            let event_type = e.event_type();
            let type_name = event_type
                .as_ns0_numeric()
                .and_then(|n| ObjectTypeId(n).name())
                .map_or_else(|| event_type.to_string(), str::to_owned);
            if out.is_json() {
                let fields = e
                    .fields()
                    .map(|(name, v)| Json::Object(vec![("name", Json::text(name)), ("value", Json::ua(v))]))
                    .collect();
                out.json(&Json::Object(vec![
                    ("time", e.time().map_or(Json::Null, Json::text)),
                    ("eventType", Json::Str(type_name)),
                    ("severity", Json::Int(i64::from(e.severity()))),
                    ("sourceName", Json::text(e.source_name())),
                    ("message", Json::text(e.message())),
                    ("fields", Json::Array(fields)),
                ]))?;
            } else {
                out.line(format!(
                    "{}  {:>4}  {type_name}  {}: {}",
                    e.time().map(|t| t.to_string()).unwrap_or_default(),
                    e.severity(),
                    e.source_name(),
                    e.message()
                ))?;
                if args.conditions {
                    for (name, v) in e.fields().filter(|(n, v)| n.ends_with(".Id") && !v.is_empty()) {
                        out.line(format!("    {name} = {}", format_variant(v)))?;
                    }
                }
            }
            out.flush()?;
        }
    })
    .await
}
