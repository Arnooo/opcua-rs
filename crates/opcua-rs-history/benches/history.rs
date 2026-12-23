//! Raw reads and aggregates over 1M points: `cargo bench -p opcua-rs-history --features sqlite`.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use opcua_rs_history::aggregate::{AggregateOptions, AggregateType, Series, compute};
use opcua_rs_history::{HistoryStorage, MemoryHistory, RawQuery};
use opcua_rs_types::{DataValue, DateTime, NodeId};

const N: i64 = 1_000_000;

fn points() -> Vec<DataValue> {
    (0..N)
        .map(|i| {
            #[allow(clippy::cast_precision_loss)]
            let v = (i as f64 / 1000.0).sin() * 100.0;
            DataValue::new(v).with_source_timestamp(DateTime::from_unix_millis(i * 1000))
        })
        .collect()
}

fn read_all(s: &dyn HistoryStorage, node: &NodeId, page: usize) -> usize {
    let mut from = DateTime::MIN;
    let mut n = 0;
    loop {
        let p = s
            .read_raw(node, &RawQuery::new(from, DateTime::MAX, page))
            .unwrap();
        n += p.values.len();
        match p.values.last().and_then(|v| v.source_timestamp) {
            Some(t) if p.more => from = DateTime::from_ticks(t.ticks() + 1),
            _ => return n,
        }
    }
}

fn storage(c: &mut Criterion, name: &str, s: &dyn HistoryStorage, points: &[DataValue]) {
    let node = NodeId::numeric(1, 1);
    let batch: Vec<_> = points.iter().map(|v| (node.clone(), v.clone())).collect();
    let started = std::time::Instant::now();
    for chunk in batch.chunks(1_000) {
        s.append(chunk).unwrap();
    }
    let elapsed = started.elapsed();
    println!(
        "{name}: append of 1M values in batches of 1000: {:.2} s ({:.0} values/s)",
        elapsed.as_secs_f64(),
        1e6 / elapsed.as_secs_f64()
    );
    let mut g = c.benchmark_group(name);
    g.throughput(Throughput::Elements(1_000_000));
    g.bench_function("read_raw_1M_pages_of_10k", |b| {
        b.iter(|| black_box(read_all(s, &node, 10_000)));
    });
    g.throughput(Throughput::Elements(1_000));
    let middle = DateTime::from_unix_millis(N * 500);
    g.bench_function("read_raw_1000_in_the_middle", |b| {
        b.iter(|| s.read_raw(&node, &RawQuery::new(middle, DateTime::MAX, 1_000)));
    });
    g.finish();
}

fn benches(c: &mut Criterion) {
    let points = points();
    storage(c, "memory", &MemoryHistory::with_capacity(usize::MAX), &points);
    #[cfg(feature = "sqlite")]
    {
        let dir = tempfile::tempdir().unwrap();
        let s =
            opcua_rs_history::SqliteHistory::open(dir.path().join("bench.db"), Default::default()).unwrap();
        storage(c, "sqlite", &s, &points);
    }

    let series = Series::new(&points);
    let (start, end) = (
        DateTime::from_unix_millis(0),
        DateTime::from_unix_millis(N * 1000),
    );
    let mut g = c.benchmark_group("aggregate_1M_points_1000_intervals");
    g.throughput(Throughput::Elements(1_000_000));
    for a in [
        AggregateType::Average,
        AggregateType::Minimum,
        AggregateType::TimeAverage,
        AggregateType::TimeAverage2,
        AggregateType::DurationGood,
        AggregateType::StandardDeviationSample,
    ] {
        g.bench_function(a.name(), |b| {
            b.iter(|| compute(a, &series, start, end, 1_000_000.0, &AggregateOptions::default()));
        });
    }
    g.finish();
}

criterion_group! {
    name = history;
    config = Criterion::default().sample_size(10).measurement_time(Duration::from_secs(3));
    targets = benches
}
criterion_main!(history);
