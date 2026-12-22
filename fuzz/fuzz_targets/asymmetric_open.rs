//! (e) Asymmetric OpenSecureChannel parsing with a fixed server key: security header,
//! sender certificate chain, RSA decryption, signature and padding checks.
//! Input: a complete OPN chunk (message header + channel id + security header + cipher text).
#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use opcua_rs_crypto::{Certificate, SecurityPolicy};
use opcua_rs_fuzz::server_identity;
use opcua_rs_secure_channel::chunk::{AsymmetricSecurityHeader, open_asymmetric};
use opcua_rs_transport::SECURE_MESSAGE_HEADER_SIZE;
use opcua_rs_types::{DecodingOptions, ServiceRequest, decode_from_slice};

fuzz_target!(|data: &[u8]| {
    let Some(after) = data.get(SECURE_MESSAGE_HEADER_SIZE..) else {
        return;
    };
    let Ok((header, header_len)) = AsymmetricSecurityHeader::decode(after) else {
        return;
    };
    let Some(policy) = SecurityPolicy::from_uri(&header.security_policy_uri) else {
        return;
    };
    let (_, key) = server_identity();
    let sender = match header.sender_certificate.as_deref() {
        Some(der) => match Certificate::chain_from_der(der) {
            Ok(chain) => chain.into_iter().next(),
            Err(_) => return,
        },
        None => None,
    };
    if let Some(cert) = &sender {
        // what the server reads before the PKI decides
        let _ = cert.application_uri();
        let _ = cert.thumbprint();
        let _ = cert.key_bits();
        let _ = cert.dns_names();
        let _ = cert.ip_addresses();
        let _ = cert.not_after();
    }
    let total = SECURE_MESSAGE_HEADER_SIZE + header_len;
    if let Ok(opened) = open_asymmetric(BytesMut::from(data), total, policy, Some(key), sender.as_ref()) {
        let _ = decode_from_slice::<ServiceRequest>(&opened.body, &DecodingOptions::default());
    }
});
