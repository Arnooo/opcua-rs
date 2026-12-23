//! Throughput of symmetric chunk security (sign + encrypt, decrypt + verify) and cost of an
//! OpenSecureChannel handshake (RSA-2048 vs ECC P-256 / P-384).
//!
//! `cargo bench -p opcua-rs-secure-channel --bench chunk_crypto`

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use bytes::{BufMut, BytesMut};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use opcua_rs_crypto::{
    Certificate, EphemeralKey, KeyType, MessageSecurityMode, OwnCertificateParams, PrivateKey,
    SecurityPolicy, create_self_signed_certificate_for, random_bytes, random_nonce,
};
use opcua_rs_secure_channel::chunk::{
    AsymmetricSeal, AsymmetricSecurityHeader, ChunkInfo, SYMMETRIC_HEADROOM, open_asymmetric_zeroizing,
    open_symmetric, seal_asymmetric, seal_symmetric, symmetric_max_body_size,
};
use opcua_rs_transport::{ChunkType, MessageType, SECURE_MESSAGE_HEADER_SIZE};

fn bench_symmetric(c: &mut Criterion) {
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
        (SecurityPolicy::EccNistP256, MessageSecurityMode::SignAndEncrypt),
        (SecurityPolicy::EccNistP384, MessageSecurityMode::SignAndEncrypt),
    ] {
        let keys = if policy.is_ecc() {
            let curve = policy.ecc_curve().unwrap();
            let (a, b) = (
                EphemeralKey::generate(curve).unwrap(),
                EphemeralKey::generate(curve).unwrap(),
            );
            let secret = a.shared_secret(b.public_key()).unwrap();
            policy
                .derive_ecc_keys(mode, &secret, a.public_key(), b.public_key())
                .unwrap()
                .0
        } else {
            policy.derive_keys(&random_nonce(policy), &random_nonce(policy))
        };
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

type Identity = (Certificate, PrivateKey);

fn identity(name: &str, key_type: KeyType) -> Identity {
    let mut p = OwnCertificateParams::new(format!("urn:bench:{name}"), name);
    p.dns_names = vec!["localhost".into()];
    create_self_signed_certificate_for(&p, key_type).unwrap()
}

fn open(policy: SecurityPolicy, chunk: BytesMut, key: &PrivateKey, sender: &Certificate) -> Vec<u8> {
    let (_, header_len) = AsymmetricSecurityHeader::decode(&chunk[SECURE_MESSAGE_HEADER_SIZE..]).unwrap();
    let opened = open_asymmetric_zeroizing(
        chunk,
        SECURE_MESSAGE_HEADER_SIZE + header_len,
        policy,
        Some(key),
        Some(sender),
    )
    .unwrap();
    opened.body.to_vec()
}

fn seal<'a>(policy: SecurityPolicy, sender: &'a Identity, receiver: &'a Identity) -> AsymmetricSeal<'a> {
    AsymmetricSeal {
        channel_id: 1,
        sequence_number: 1,
        request_id: 1,
        policy,
        sender_certificate: Some(&sender.0),
        sender_key: Some(&sender.1),
        receiver_certificate: Some(&receiver.0),
    }
}

/// One OpenSecureChannel exchange as both sides compute it: the client seals the request
/// (sign + RSA encrypt, or ECDSA sign), the server opens it (decrypt + verify), makes its
/// nonce and keys, seals the response, the client opens it and derives its keys. Certificate
/// validation (PKI) is not included.
fn handshake(policy: SecurityPolicy, client: &Identity, server: &Identity) {
    let mode = MessageSecurityMode::SignAndEncrypt;
    let body = vec![0x33u8; 120];
    // client: nonce
    let client_eph = policy.ecc_curve().map(|c| EphemeralKey::generate(c).unwrap());
    let client_nonce = client_eph.as_ref().map_or_else(
        || random_bytes(policy.nonce_length()),
        |k| k.public_key().to_vec(),
    );
    let request = seal_asymmetric(&seal(policy, client, server), &body, 65536).unwrap();
    // server
    let _ = open(policy, request, &server.1, &client.0);
    let server_nonce = match policy.ecc_curve() {
        Some(curve) => {
            let k = EphemeralKey::generate(curve).unwrap();
            let secret = k.shared_secret(&client_nonce).unwrap();
            let _ = policy
                .derive_ecc_keys(mode, &secret, &client_nonce, k.public_key())
                .unwrap();
            k.public_key().to_vec()
        }
        None => {
            let n = random_bytes(policy.nonce_length());
            let _ = (
                policy.derive_keys(&n, &client_nonce),
                policy.derive_keys(&client_nonce, &n),
            );
            n
        }
    };
    let response = seal_asymmetric(&seal(policy, server, client), &body, 65536).unwrap();
    // client
    let _ = open(policy, response, &client.1, &server.0);
    match &client_eph {
        Some(k) => {
            let secret = k.shared_secret(&server_nonce).unwrap();
            let _ = policy
                .derive_ecc_keys(mode, &secret, &client_nonce, &server_nonce)
                .unwrap();
        }
        None => {
            let _ = (
                policy.derive_keys(&server_nonce, &client_nonce),
                policy.derive_keys(&client_nonce, &server_nonce),
            );
        }
    }
}

fn bench_handshake(c: &mut Criterion) {
    let mut group = c.benchmark_group("opn-handshake");
    for (name, policy, key_type) in [
        (
            "Basic256Sha256-RSA2048",
            SecurityPolicy::Basic256Sha256,
            KeyType::Rsa,
        ),
        (
            "Aes256Sha256RsaPss-RSA2048",
            SecurityPolicy::Aes256Sha256RsaPss,
            KeyType::Rsa,
        ),
        (
            "ECC_nistP256",
            SecurityPolicy::EccNistP256,
            SecurityPolicy::EccNistP256.key_type().unwrap(),
        ),
        (
            "ECC_nistP384",
            SecurityPolicy::EccNistP384,
            SecurityPolicy::EccNistP384.key_type().unwrap(),
        ),
    ] {
        let client = identity("client", key_type);
        let server = identity("server", key_type);
        group.bench_function(name, |b| b.iter(|| handshake(policy, &client, &server)));
    }
    group.finish();
}

criterion_group!(benches, bench_symmetric, bench_handshake);
criterion_main!(benches);
