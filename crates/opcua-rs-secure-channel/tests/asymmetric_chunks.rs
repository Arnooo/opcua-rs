//! OpenSecureChannel chunks: padding (with and without ExtraPaddingSize), signature and
//! sizes for every policy and key size.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use bytes::BytesMut;
use opcua_rs_crypto::{
    Certificate, OwnCertificateParams, PrivateKey, SecurityPolicy, create_self_signed_certificate,
};
use opcua_rs_secure_channel::chunk::*;
use opcua_rs_transport::SECURE_MESSAGE_HEADER_SIZE;
use opcua_rs_types::StatusCode;

fn identity(bits: usize) -> (Certificate, PrivateKey) {
    let mut p = OwnCertificateParams::new(format!("urn:test:{bits}"), format!("test{bits}"));
    p.key_bits = bits;
    create_self_signed_certificate(&p).unwrap()
}

const POLICIES: [SecurityPolicy; 3] = [
    SecurityPolicy::Basic256Sha256,
    SecurityPolicy::Aes128Sha256RsaOaep,
    SecurityPolicy::Aes256Sha256RsaPss,
];

fn header_len(chunk: &[u8]) -> usize {
    let (_, len) = AsymmetricSecurityHeader::decode(&chunk[SECURE_MESSAGE_HEADER_SIZE..]).unwrap();
    SECURE_MESSAGE_HEADER_SIZE + len
}

#[test]
fn round_trips_all_policies_and_key_sizes() {
    let ids: Vec<(usize, (Certificate, PrivateKey))> =
        [2048, 3072, 4096].into_iter().map(|b| (b, identity(b))).collect();
    for policy in POLICIES {
        for (sender_bits, (sender_cert, sender_key)) in &ids {
            for (receiver_bits, (receiver_cert, receiver_key)) in &ids {
                let sizes = AsymmetricSizes::new(policy, *sender_bits, *receiver_bits);
                assert_eq!(sizes.extra_padding, *receiver_bits > 2048);
                for body_len in [0usize, 1, 100, 213, 214, 215, 500, 1000] {
                    let body: Vec<u8> = (0..body_len).map(|i| (i * 13) as u8).collect();
                    let seal = AsymmetricSeal {
                        channel_id: 42,
                        sequence_number: 7,
                        request_id: 3,
                        policy,
                        sender_certificate: Some(sender_cert),
                        sender_key: Some(sender_key),
                        receiver_certificate: Some(receiver_cert),
                    };
                    let chunk = seal_asymmetric(&seal, &body, 65536).unwrap();
                    let hl = header_len(&chunk);
                    assert_eq!(chunk.len(), hl + sizes.cipher_len(body_len));
                    assert_eq!((chunk.len() - hl) % (receiver_bits / 8), 0);
                    assert_eq!(
                        u32::from_le_bytes(chunk[4..8].try_into().unwrap()) as usize,
                        chunk.len()
                    );
                    assert_eq!(&chunk[..4], b"OPNF");
                    let opened =
                        open_asymmetric(chunk.clone(), hl, policy, Some(receiver_key), Some(sender_cert))
                            .unwrap();
                    assert_eq!(opened.sequence_number, 7);
                    assert_eq!(opened.request_id, 3);
                    assert_eq!(
                        &opened.body[..],
                        &body[..],
                        "{policy} {sender_bits}->{receiver_bits} {body_len}"
                    );
                }
            }
        }
    }
}

#[test]
fn tampering_and_wrong_keys_detected() {
    let (c1, k1) = identity(2048);
    let (c2, k2) = identity(2048);
    for policy in POLICIES {
        let seal = AsymmetricSeal {
            channel_id: 1,
            sequence_number: 1,
            request_id: 1,
            policy,
            sender_certificate: Some(&c1),
            sender_key: Some(&k1),
            receiver_certificate: Some(&c2),
        };
        let chunk = seal_asymmetric(&seal, b"open secure channel request body", 8192).unwrap();
        let hl = header_len(&chunk);
        // every header byte (signed) and some cipher text bytes
        for i in (0..hl).chain((hl..chunk.len()).step_by(37)) {
            let mut t = chunk.clone();
            t[i] ^= 0x10;
            let r = open_asymmetric(t, hl, policy, Some(&k2), Some(&c1));
            assert_eq!(
                r.unwrap_err().status_code(),
                StatusCode::BAD_SECURITY_CHECKS_FAILED,
                "{policy} byte {i}"
            );
        }
        // wrong receiver key, wrong sender certificate
        assert!(open_asymmetric(chunk.clone(), hl, policy, Some(&k1), Some(&c1)).is_err());
        assert!(open_asymmetric(chunk.clone(), hl, policy, Some(&k2), Some(&c2)).is_err());
        // truncated
        let t = BytesMut::from(&chunk[..chunk.len() - 256]);
        assert!(open_asymmetric(t, hl, policy, Some(&k2), Some(&c1)).is_err());
    }
}

#[test]
fn size_limit_and_policy_none() {
    let (c, k) = identity(2048);
    let seal = AsymmetricSeal {
        channel_id: 1,
        sequence_number: 1,
        request_id: 1,
        policy: SecurityPolicy::Basic256Sha256,
        sender_certificate: Some(&c),
        sender_key: Some(&k),
        receiver_certificate: Some(&c),
    };
    let err = seal_asymmetric(&seal, &[0; 10_000], 8192).unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_ENCODING_LIMITS_EXCEEDED);
    let hl = SECURE_MESSAGE_HEADER_SIZE
        + AsymmetricSecurityHeader {
            security_policy_uri: SecurityPolicy::Basic256Sha256.uri().into(),
            sender_certificate: Some(c.to_der()),
            receiver_certificate_thumbprint: Some(vec![0; 20]),
        }
        .byte_len();
    let sizes = AsymmetricSizes::new(SecurityPolicy::Basic256Sha256, 2048, 2048);
    let max = sizes.max_body_size(hl, 8192);
    assert!(seal_asymmetric(&seal, &vec![0; max], 8192).is_ok());
    assert!(seal_asymmetric(&seal, &vec![0; max + 1], 8192).is_err());

    let none = AsymmetricSeal {
        policy: SecurityPolicy::None,
        sender_certificate: None,
        sender_key: None,
        receiver_certificate: None,
        ..seal
    };
    let chunk = seal_asymmetric(&none, b"abc", 8192).unwrap();
    let hl = header_len(&chunk);
    // policy URI + null certificate + null thumbprint, like node-opcua
    assert_eq!(hl, 12 + 4 + SecurityPolicy::None.uri().len() + 4 + 4);
    assert_eq!(&chunk[hl - 8..hl], &[0xff; 8]);
    let opened = open_asymmetric(chunk, hl, SecurityPolicy::None, None, None).unwrap();
    assert_eq!(&opened.body[..], b"abc");
}
