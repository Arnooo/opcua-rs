//! Throughput of symmetric chunk security (sign + encrypt, decrypt + verify).
//!
//! `cargo bench -p opcua-rs-secure-channel --bench chunk_crypto`

#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::{BufMut, BytesMut};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use opcua_rs_crypto::{MessageSecurityMode, SecurityPolicy, random_nonce};
use opcua_rs_secure_channel::chunk::{
    ChunkInfo, SYMMETRIC_HEADROOM, open_symmetric, seal_symmetric, symmetric_max_body_size,
};
use opcua_rs_transport::{ChunkType, MessageType};

fn bench(c: &mut Criterion) {
    let info = ChunkInfo {
        message_type: MessageType::Message,
        chunk_type: ChunkType::Final,
        channel_id: 1,
        token_id: 1,
        sequence_number: 1,
        request_id: 1,
    };
    for (policy, mode) in [
        (
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        ),
        (SecurityPolicy::Basic256Sha256, MessageSecurityMode::Sign),
    ] {
        let keys = policy.derive_keys(&random_nonce(policy), &random_nonce(policy));
        let mut group = c.benchmark_group(format!("{}-{:?}", policy.name(), mode));
        for chunk_size in [8192usize, 65536] {
            let body_len = symmetric_max_body_size(policy, mode, chunk_size);
            let body = vec![0x5au8; body_len];
            group.throughput(Throughput::Bytes(body_len as u64));
            let mut buf = BytesMut::with_capacity(chunk_size + 64);
            group.bench_with_input(BenchmarkId::new("seal", chunk_size), &body, |b, body| {
                b.iter(|| {
                    buf.clear();
                    buf.put_bytes(0, SYMMETRIC_HEADROOM);
                    buf.extend_from_slice(body);
                    seal_symmetric(&mut buf, &info, policy, mode, &keys).unwrap();
                });
            });
            let mut sealed = BytesMut::with_capacity(chunk_size + 64);
            sealed.put_bytes(0, SYMMETRIC_HEADROOM);
            sealed.extend_from_slice(&body);
            seal_symmetric(&mut sealed, &info, policy, mode, &keys).unwrap();
            assert!(sealed.len() <= chunk_size);
            group.bench_with_input(BenchmarkId::new("open", chunk_size), &sealed, |b, sealed| {
                b.iter(|| {
                    // copy: opening decrypts in place
                    let chunk = BytesMut::from(&sealed[..]);
                    open_symmetric(chunk, policy, mode, &keys).unwrap()
                });
            });
        }
        group.finish();
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
