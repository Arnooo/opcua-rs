//! (d) Secure channel symmetric `open` path (MSG / CLO chunks) with fixed keys: parsing,
//! decryption, signature and padding checks must fail cleanly, never panic.
//! Input: 1 byte (policy / mode) followed by the chunk.
#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use opcua_rs_fuzz::{combination, symmetric_keys};
use opcua_rs_secure_channel::chunk::{SYMMETRIC_HEADROOM, open_symmetric, symmetric_token_id};
use opcua_rs_types::{DecodingOptions, ServiceRequest, decode_from_slice};

fuzz_target!(|data: &[u8]| {
    let Some((&selector, chunk)) = data.split_first() else {
        return;
    };
    let (policy, mode) = combination(selector);
    let keys = symmetric_keys(policy);
    let _ = symmetric_token_id(chunk);
    if let Ok(opened) = open_symmetric(BytesMut::from(chunk), policy, mode, &keys) {
        assert!(opened.body.len() + SYMMETRIC_HEADROOM <= chunk.len());
        let _ = decode_from_slice::<ServiceRequest>(&opened.body, &DecodingOptions::default());
    }
});
