//! (e') ECC OpenSecureChannel parsing (ECC_nistP256 / ECC_nistP384, OPC 10000-6 §6.8): security
//! header, sender certificate (EC key, curve), ECDSA signature of the signed-only chunk; then,
//! as the server does, the request body and the ECDH agreement of the client nonce (an
//! untrusted point) with the fixed server ephemeral key and the HKDF channel keys.
//! Input: a complete OPN chunk.
#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use opcua_rs_crypto::{Certificate, MessageSecurityMode, SecurityPolicy};
use opcua_rs_fuzz::ecc_server_ephemeral;
use opcua_rs_secure_channel::chunk::{AsymmetricSecurityHeader, open_asymmetric_zeroizing};
use opcua_rs_transport::SECURE_MESSAGE_HEADER_SIZE;
use opcua_rs_types::{DecodingOptions, ServiceRequest, decode_from_slice};

/// What the server does with the body of an OPN request of an ECC policy.
fn key_agreement(policy: SecurityPolicy, body: &[u8]) {
    let Some(curve) = policy.ecc_curve() else {
        return;
    };
    let Ok(ServiceRequest::OpenSecureChannel(r)) =
        decode_from_slice::<ServiceRequest>(body, &DecodingOptions::default())
    else {
        return;
    };
    let client_nonce = r.client_nonce.as_bytes();
    let server = ecc_server_ephemeral(curve);
    if let Ok(secret) = server.shared_secret(client_nonce) {
        assert_eq!(secret.len(), curve.coordinate_size());
        for mode in [MessageSecurityMode::Sign, MessageSecurityMode::SignAndEncrypt] {
            let (c, s) = policy
                .derive_ecc_keys(mode, &secret, client_nonce, server.public_key())
                .expect("keys from a valid shared secret");
            assert_eq!(c.signing_key().len(), policy.symmetric_signing_key_length());
            assert_eq!(s.can_encrypt(), mode == MessageSecurityMode::SignAndEncrypt);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some(after) = data.get(SECURE_MESSAGE_HEADER_SIZE..) else {
        return;
    };
    let Ok((header, header_len)) = AsymmetricSecurityHeader::decode(after) else {
        return;
    };
    // every input is read as an ECC chunk: the URI picks the curve, P-256 by default
    let policy = match SecurityPolicy::from_uri(&header.security_policy_uri) {
        Some(p) if p.is_ecc() => p,
        _ => SecurityPolicy::EccNistP256,
    };
    let sender = match header.sender_certificate.as_deref() {
        Some(der) => match Certificate::chain_from_der(der) {
            Ok(chain) => chain.into_iter().next(),
            Err(_) => return,
        },
        None => None,
    };
    if let Some(cert) = &sender {
        let _ = policy.check_certificate(cert);
        let _ = cert.ecc_curve();
        let _ = cert.ec_point();
    }
    let total = SECURE_MESSAGE_HEADER_SIZE + header_len;
    if let Ok(opened) = open_asymmetric_zeroizing(BytesMut::from(data), total, policy, None, sender.as_ref())
    {
        assert!(opened.body.len() + total <= data.len());
        key_agreement(policy, &opened.body);
    }
    // the body of an unsigned or mutated chunk still reaches the decoder in a real server
    // only after the signature check; exercise the agreement on it anyway
    if let Some(body) = data.get(total + 8..) {
        key_agreement(policy, body);
    }
});
