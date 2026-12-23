//! Additional headers of CreateSession / ActivateSession (`ECDHPolicyUri` of a request,
//! `ECDHKey` of a response), then the signature check of the ephemeral key. Input: one byte
//! selecting the limits, then an encoded ExtensionObject.
#![no_main]

use libfuzzer_sys::fuzz_target;
use opcua_rs_crypto::{SecurityPolicy, verify_ephemeral_key};
use opcua_rs_fuzz::ecc_identity;
use opcua_rs_types::additional_header::{
    EcdhKey, ecdh_key_header, ecdh_policy_uri_header, read_ecdh_key, read_ecdh_policy_uri,
};
use opcua_rs_types::{DecodingOptions, ExtensionObject, decode_from_slice};

fuzz_target!(|data: &[u8]| {
    let Some((limits, body)) = data.split_first() else {
        return;
    };
    let mut options = DecodingOptions::default();
    if limits & 1 != 0 {
        options.max_string_length = 64;
        options.max_byte_string_length = 128;
        options.max_array_length = 8;
        options.max_recursion_depth = 4;
    }
    let Ok(header) = decode_from_slice::<ExtensionObject>(body, &options) else {
        return;
    };
    if let Some(uri) = read_ecdh_policy_uri(&header, &options) {
        let _ = SecurityPolicy::from_uri(uri.as_str());
        let again = read_ecdh_policy_uri(&ecdh_policy_uri_header(uri.as_str()), &options);
        assert_eq!(again, Some(uri));
    }
    if let Some(key) = read_ecdh_key(&header, &options) {
        if let EcdhKey::Key {
            public_key,
            signature,
        } = &key
        {
            let (cert, _) = ecc_identity();
            let _ = verify_ephemeral_key(
                SecurityPolicy::EccNistP256,
                cert,
                public_key.as_bytes(),
                signature.as_bytes(),
            );
        }
        assert_eq!(read_ecdh_key(&ecdh_key_header(key.clone()), &options), Some(key));
    }
});
