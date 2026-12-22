//! opcua-rs load client: drives `bench_server` (Rust) or `bench/node_server.mjs` (node-opcua)
//! with the same opcua-rs client and prints one `RESULT ...` line per run.
//!
//! ```text
//! load read      --url URL [--sessions 4] [--in-flight 4] [--nodes 1] [--duration 10]
//! load subscribe --url URL [--sessions 4] [--items 1000] [--publish-ms 100] [--sampling-ms 0]
//!                [--update-ms 100] [--duration 15]
//! load connect   --url URL [--security none|sign-encrypt] [--concurrency 8] [--duration 10]
//! load hold      --url URL [--security none|sign-encrypt] [--sessions 1000] [--concurrency 16]
//!                [--hold 5]
//! common:        [--pid <server pid>] [--threads N] [--warmup 2] [--pki-client ./pki-load]
//! ```
//!
//! * `read`: `sessions` × `in-flight` tasks each sending Read requests of `nodes` Value
//!   attributes (`ns=1;s=V0..`) back to back; reads/s, values/s, round-trip latency.
//! * `subscribe`: one subscription per session with `items` monitored items
//!   (`ns=1;s=V0..`, queue size 1); notifications/s received and latency = receive time −
//!   source timestamp (set by the server when it updates the value).
//! * `connect`: `concurrency` tasks each running GetEndpoints + OpenSecureChannel +
//!   CreateSession + ActivateSession (anonymous) + CloseSession in a loop; sessions/s.
//! * `hold`: opens `sessions` sessions (`concurrency` at a time), keeps them `hold` seconds;
//!   reports the server RSS growth per session.
//! * `--pid`: server process sampled from `/proc` (CPU %, RSS) during the measurement window.
//! * measurements start after `warmup` seconds (read, subscribe).

use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures::StreamExt;
use opcua_rs_bench::{Flags, Latencies, ProcSampler, mib, proc_stats};
use opcua_rs_client::{
    Client, IdentityToken, MessageSecurityMode, MonitoredItemRequest, ReconnectPolicy, SecurityPolicy,
    Session, SubscriptionOptions,
};
use opcua_rs_types::{DateTime, NodeId, ReadValueId};

type BoxResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

fn main() -> BoxResult<()> {
    let flags = Flags::parse(std::env::args().skip(1));
    let threads: usize = flags.get("threads", 0)?;
    let mut rt = tokio::runtime::Builder::new_multi_thread();
    rt.enable_all();
    if threads > 0 {
        rt.worker_threads(threads);
    }
    rt.build()?.block_on(async move {
        match flags.positional.first().map(String::as_str) {
            Some("read") => read(&flags).await,
            Some("subscribe") => subscribe(&flags).await,
            Some("connect") => connect(&flags).await,
            Some("hold") => hold(&flags).await,
            _ => Err("usage: load read|subscribe|connect|hold --url URL [flags] (see the source)".into()),
        }
    })
}

fn client(flags: &Flags) -> BoxResult<Client> {
    let (policy, mode) = match flags.string("security", "none").as_str() {
        "none" => (SecurityPolicy::None, MessageSecurityMode::None),
        "sign-encrypt" => (
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        ),
        other => return Err(format!("unknown --security {other} (none | sign-encrypt)").into()),
    };
    let items: usize = flags.get("items", 1000)?;
    Ok(Client::builder()
        .application_name("opcua-rs load client")
        .application_uri("urn:localhost:opcua-rs:load-client")
        .pki_dir(flags.string("pki-client", "pki-load"))
        .security(policy, mode)
        .identity(IdentityToken::Anonymous)
        .trust_server_certificate_on_first_use(true)
        .verify_server_host_name(false)
        .request_timeout(Duration::from_secs(30))
        .session_timeout(Duration::from_secs(120))
        .reconnect(ReconnectPolicy::disabled())
        .data_change_queue_size((items * 8).max(1024))
        .build()?)
}

fn url(flags: &Flags) -> BoxResult<String> {
    let u = flags.string("url", "");
    if u.is_empty() {
        return Err("--url is required".into());
    }
    Ok(u)
}

fn sampler(flags: &Flags) -> BoxResult<Option<ProcSampler>> {
    let pid: u32 = flags.get("pid", 0)?;
    Ok(if pid == 0 { None } else { ProcSampler::start(pid) })
}

fn report(sampler: Option<ProcSampler>) -> String {
    sampler.map(|s| s.stop().to_string()).unwrap_or_default()
}

async fn sessions(client: &Client, url: &str, n: usize) -> BoxResult<Vec<Session>> {
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(client.connect(url).await?);
    }
    Ok(out)
}

async fn close_all(sessions: Vec<Session>) {
    futures::future::join_all(sessions.iter().map(|s| s.close())).await;
}

fn node(i: usize) -> NodeId {
    NodeId::string(1, format!("V{i}"))
}

#[allow(clippy::cast_precision_loss)]
fn per_sec(n: u64, d: Duration) -> f64 {
    n as f64 / d.as_secs_f64()
}

async fn read(flags: &Flags) -> BoxResult<()> {
    let url = url(flags)?;
    let n_sessions: usize = flags.get("sessions", 4)?;
    let in_flight: usize = flags.get("in-flight", 4)?;
    let nodes: usize = flags.get("nodes", 1)?;
    let duration = Duration::from_secs_f64(flags.get("duration", 10.0)?);
    let warmup = Duration::from_secs_f64(flags.get("warmup", 2.0)?);
    let client = client(flags)?;
    let all = sessions(&client, &url, n_sessions).await?;
    let ids: Arc<Vec<ReadValueId>> = Arc::new((0..nodes).map(|i| ReadValueId::value_of(node(i))).collect());

    let t0 = Instant::now();
    let measure_from = t0 + warmup;
    let end = measure_from + duration;
    let errors = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for s in &all {
        for _ in 0..in_flight {
            let (s, ids, errors) = (s.clone(), ids.clone(), errors.clone());
            tasks.push(tokio::spawn(async move {
                let mut lat = Latencies::default();
                let mut count = 0u64;
                loop {
                    let start = Instant::now();
                    if start >= end {
                        break;
                    }
                    match s.read(&ids).await {
                        Ok(r) if r.len() == ids.len() && r.iter().all(|v| v.status().is_good()) => {}
                        _ => {
                            errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    if start >= measure_from {
                        count += 1;
                        #[allow(clippy::cast_possible_truncation)]
                        lat.0.push(start.elapsed().as_micros() as u64);
                    }
                }
                (count, lat)
            }));
        }
    }
    tokio::time::sleep_until(measure_from.into()).await;
    let proc = sampler(flags)?;
    let mut total = 0u64;
    let mut lat = Latencies::default();
    for t in tasks {
        let (c, l) = t.await?;
        total += c;
        lat.merge(l);
    }
    let window = duration;
    let server = report(proc);
    close_all(all).await;
    println!(
        "RESULT read sessions={n_sessions} in_flight={in_flight} nodes={nodes} reads_per_s={:.0} values_per_s={:.0} {} errors={} {server}",
        per_sec(total, window),
        per_sec(total * nodes as u64, window),
        lat.summary(),
        errors.load(Ordering::Relaxed),
    );
    Ok(())
}

async fn subscribe(flags: &Flags) -> BoxResult<()> {
    let url = url(flags)?;
    let n_sessions: usize = flags.get("sessions", 4)?;
    let items: usize = flags.get("items", 1000)?;
    let publish_ms: u64 = flags.get("publish-ms", 100)?;
    let sampling_ms: f64 = flags.get("sampling-ms", 0.0)?;
    let update_ms: f64 = flags.get("update-ms", 100.0)?;
    let duration = Duration::from_secs_f64(flags.get("duration", 15.0)?);
    let warmup = Duration::from_secs_f64(flags.get("warmup", 3.0)?);
    let client = client(flags)?;
    let all = sessions(&client, &url, n_sessions).await?;

    let t_setup = Instant::now();
    let mut streams = Vec::new();
    let mut revised = f64::NAN;
    for s in &all {
        let sub = s
            .create_subscription(SubscriptionOptions {
                publishing_interval: Duration::from_millis(publish_ms),
                lifetime_count: 600,
                max_keep_alive_count: 10,
                ..Default::default()
            })
            .await?;
        // one monitor call per 1000 items (the default per-call limit of both servers)
        for start in (0..items).step_by(1000) {
            let reqs = (start..(start + 1000).min(items))
                .map(|i| {
                    MonitoredItemRequest::value(node(i))
                        .sampling_interval(Duration::from_secs_f64(sampling_ms / 1000.0))
                        .queue_size(1)
                })
                .collect();
            let m = sub.monitor(reqs).await?;
            if let Some(bad) = m.items.iter().find(|i| !i.status.is_good()) {
                return Err(format!("monitored item {} failed: {}", bad.node_id, bad.status).into());
            }
            revised = m.items.first().map_or(revised, |i| i.revised_sampling_interval);
            streams.push(m);
        }
    }
    let setup = t_setup.elapsed();

    let t0 = Instant::now();
    let measure_from = t0 + warmup;
    let end = measure_from + duration;
    let mut tasks = Vec::new();
    for mut m in streams {
        tasks.push(tokio::spawn(async move {
            let mut lat = Latencies::default();
            let mut count = 0u64;
            loop {
                let next = tokio::time::timeout_at(end.into(), m.next()).await;
                let Ok(Some(change)) = next else { break };
                let now = Instant::now();
                if now >= measure_from {
                    count += 1;
                    if let Some(src) = change.value.source_timestamp {
                        let ticks = DateTime::now().ticks() - src.ticks();
                        lat.0.push(u64::try_from(ticks / 10).unwrap_or(0));
                    }
                }
            }
            (count, lat, m.stream().dropped())
        }));
    }
    tokio::time::sleep_until(measure_from.into()).await;
    let proc = sampler(flags)?;
    let mut total = 0u64;
    let mut dropped = 0u64;
    let mut lat = Latencies::default();
    for t in tasks {
        let (c, l, d) = t.await?;
        total += c;
        dropped += d;
        lat.merge(l);
    }
    let server = report(proc);
    close_all(all).await;
    #[allow(clippy::cast_precision_loss)]
    let expected = (n_sessions * items) as f64 * 1000.0 / update_ms;
    println!(
        "RESULT subscribe sessions={n_sessions} items={items} publish_ms={publish_ms} revised_sampling_ms={revised} setup_s={:.2} notifications_per_s={:.0} expected_per_s={expected:.0} latency_{} client_dropped={dropped} {server}",
        setup.as_secs_f64(),
        per_sec(total, duration),
        lat.summary(),
    );
    Ok(())
}

async fn connect(flags: &Flags) -> BoxResult<()> {
    let url = url(flags)?;
    let concurrency: usize = flags.get("concurrency", 8)?;
    let duration = Duration::from_secs_f64(flags.get("duration", 10.0)?);
    let client = client(flags)?;
    // first connection: creates the client certificate and trusts the server certificate
    client.connect(&url).await?.close().await?;
    let proc = sampler(flags)?;
    let t0 = Instant::now();
    let end = t0 + duration;
    let errors = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for _ in 0..concurrency {
        let (client, url, errors) = (client.clone(), url.clone(), errors.clone());
        tasks.push(tokio::spawn(async move {
            let mut lat = Latencies::default();
            let mut count = 0u64;
            while Instant::now() < end {
                let start = Instant::now();
                match client.connect(&url).await {
                    Ok(s) => {
                        #[allow(clippy::cast_possible_truncation)]
                        lat.0.push(start.elapsed().as_micros() as u64);
                        count += 1;
                        if s.close().await.is_err() {
                            errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(_) => {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            (count, lat)
        }));
    }
    let mut total = 0u64;
    let mut lat = Latencies::default();
    for t in tasks {
        let (c, l) = t.await?;
        total += c;
        lat.merge(l);
    }
    let elapsed = t0.elapsed();
    println!(
        "RESULT connect security={} concurrency={concurrency} sessions_per_s={:.1} connect_{} errors={} {}",
        flags.string("security", "none"),
        per_sec(total, elapsed),
        lat.summary(),
        errors.load(Ordering::Relaxed),
        report(proc),
    );
    Ok(())
}

async fn hold(flags: &Flags) -> BoxResult<()> {
    let url = url(flags)?;
    let target: usize = flags.get("sessions", 1000)?;
    let concurrency: usize = flags.get("concurrency", 16)?;
    let hold_s: f64 = flags.get("hold", 5.0)?;
    let pid: u32 = flags.get("pid", 0)?;
    let client = client(flags)?;
    client.connect(&url).await?.close().await?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = proc_stats(pid);
    let t0 = Instant::now();
    let next = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for _ in 0..concurrency {
        let (client, url, next) = (client.clone(), url.clone(), next.clone());
        tasks.push(tokio::spawn(async move {
            let mut mine = Vec::new();
            let mut first_error = None;
            while next.fetch_add(1, Ordering::Relaxed) < target as u64 {
                match client.connect(&url).await {
                    Ok(s) => mine.push(s),
                    Err(e) => {
                        first_error = Some(e.to_string());
                        break;
                    }
                }
            }
            (mine, first_error)
        }));
    }
    let mut held = Vec::new();
    let mut first_error = None;
    for t in tasks {
        let (mine, e) = t.await?;
        held.extend(mine);
        first_error = first_error.or(e);
    }
    let established = t0.elapsed();
    tokio::time::sleep(Duration::from_secs_f64(hold_s)).await;
    let alive = held.iter().filter(|s| s.is_connected()).count();
    let after = proc_stats(pid);
    let n = held.len();
    let mem = match (before, after) {
        (Some(b), Some(a)) if n > 0 => {
            #[allow(clippy::cast_precision_loss)]
            let per = (a.rss_kib.saturating_sub(b.rss_kib)) as f64 / n as f64;
            format!(
                "server_rss_before={:.1}MiB server_rss_after={:.1}MiB per_session_kib={per:.1} server_threads={}",
                mib(b.rss_kib),
                mib(a.rss_kib),
                a.threads
            )
        }
        _ => String::new(),
    };
    close_all(held).await;
    println!(
        "RESULT hold security={} target={target} established={n} alive_after_hold={alive} establish_s={:.2} {mem} first_error={:?}",
        flags.string("security", "none"),
        established.as_secs_f64(),
        first_error.unwrap_or_default(),
    );
    Ok(())
}
