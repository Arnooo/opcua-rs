//! Binary codec micro-benchmarks (compare with `bench/codec.mjs` for node-opcua).
//!
//! `cargo bench -p opcua-rs-types --bench codec`
//!
//! * `encode/*`: encode into a reused buffer (cleared, capacity kept), like node-opcua's
//!   `obj.encode(stream)` on a pre-allocated `BinaryStream`;
//! * `decode/*`: decode a complete message from a byte slice (default `DecodingOptions`);
//! * `byte_len/*`: exact encoded size (node-opcua `binaryStoreSize`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::cast_possible_truncation)]

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use opcua_rs_types::*;

fn request_header() -> RequestHeader {
    RequestHeader {
        authentication_token: NodeId::opaque(0, vec![0x42; 32]),
        timestamp: DateTime::now(),
        request_handle: 1234,
        timeout_hint: 10_000,
        ..Default::default()
    }
}

/// `n` Value reads of `ns=1;s=V<i>`.
fn read_request(n: usize) -> ReadRequest {
    ReadRequest {
        request_header: request_header(),
        max_age: 0.0,
        timestamps_to_return: TimestampsToReturn::Both,
        nodes_to_read: Some(
            (0..n)
                .map(|i| ReadValueId::value_of(NodeId::string(1, format!("V{i}"))))
                .collect(),
        ),
    }
}

/// `n` Double results with source and server timestamps.
fn read_response(n: usize) -> ReadResponse {
    let now = DateTime::now();
    ReadResponse {
        response_header: ResponseHeader::for_handle(1234, StatusCode::GOOD),
        results: Some(
            (0..n)
                .map(|i| {
                    DataValue::new(i as f64 * 1.5)
                        .with_source_timestamp(now)
                        .with_server_timestamp(now)
                })
                .collect(),
        ),
        diagnostic_infos: None,
    }
}

/// One DataChangeNotification with `n` Double values (source timestamp only).
fn publish_response(n: usize) -> PublishResponse {
    let now = DateTime::now();
    let dcn = DataChangeNotification {
        monitored_items: Some(
            (0..n)
                .map(|i| MonitoredItemNotification {
                    client_handle: i as u32,
                    value: DataValue::new(i as f64).with_source_timestamp(now),
                })
                .collect(),
        ),
        diagnostic_infos: None,
    };
    PublishResponse {
        response_header: ResponseHeader::for_handle(7, StatusCode::GOOD),
        subscription_id: 1,
        available_sequence_numbers: Some(vec![1]),
        more_notifications: false,
        notification_message: NotificationMessage {
            sequence_number: 1,
            publish_time: now,
            notification_data: Some(vec![ExtensionObject::from_value(dcn)]),
        },
        results: Some(vec![]),
        diagnostic_infos: None,
    }
}

fn bench_message<T: BinaryEncode + BinaryDecode>(c: &mut Criterion, name: &str, param: usize, value: &T) {
    let opts = DecodingOptions::default();
    let bytes = encode_to_vec(value).unwrap();
    let mut buf = Vec::with_capacity(bytes.len());
    let mut g = c.benchmark_group(name);
    g.throughput(Throughput::Bytes(bytes.len() as u64));
    g.bench_with_input(BenchmarkId::new("encode", param), value, |b, v| {
        b.iter(|| {
            buf.clear();
            black_box(v).encode(&mut buf).unwrap();
            black_box(buf.len())
        })
    });
    g.bench_with_input(BenchmarkId::new("byte_len", param), value, |b, v| {
        b.iter(|| black_box(v).byte_len())
    });
    g.bench_with_input(BenchmarkId::new("decode", param), &bytes, |b, bytes| {
        b.iter(|| decode_from_slice::<T>(black_box(bytes), &opts).unwrap())
    });
    g.finish();
}

fn messages(c: &mut Criterion) {
    for n in [1usize, 100] {
        bench_message(c, "ReadRequest", n, &read_request(n));
        bench_message(c, "ReadResponse", n, &read_response(n));
    }
    bench_message(c, "PublishResponse", 1000, &publish_response(1000));
    let doubles = Variant::from((0..1000).map(|i| i as f64).collect::<Vec<f64>>());
    bench_message(c, "VariantDoubleArray", 1000, &doubles);
}

fn node_id(c: &mut Criterion) {
    let mut g = c.benchmark_group("NodeId");
    for s in [
        "i=2258",
        "ns=1;s=Demo.Static.Scalar.Double",
        "ns=2;g=72962B91-FA75-4AE6-8D28-B404DC7DAF63",
    ] {
        g.bench_with_input(BenchmarkId::new("parse", s), s, |b, s| {
            b.iter(|| black_box(s).parse::<NodeId>().unwrap())
        });
    }
    let id = NodeId::string(1, "Demo.Static.Scalar.Double");
    g.bench_function("to_string/ns=1;s=Demo.Static.Scalar.Double", |b| {
        b.iter(|| black_box(&id).to_string())
    });
    let mut buf = Vec::with_capacity(64);
    g.bench_function("encode/ns=1;s=Demo.Static.Scalar.Double", |b| {
        b.iter(|| {
            buf.clear();
            black_box(&id).encode(&mut buf).unwrap();
            black_box(buf.len())
        })
    });
    g.finish();
}

criterion_group!(benches, messages, node_id);
criterion_main!(benches);
