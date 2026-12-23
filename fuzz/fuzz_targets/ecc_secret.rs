//! (e'') `EccEncryptedSecret` (OPC 10000-4 §7.41.2.5) decoding with the fixed receiver
//! ephemeral key and the fixed sender certificate: header, lengths, signer certificate,
//! ECDSA signature, ECDH with the sender key, AES-CBC, padding and nonce checks.
//! Input: the encrypted secret (the `password` of a UserNameIdentityToken).
#![no_main]

use libfuzzer_sys::fuzz_target;
use opcua_rs_crypto::{EccCurve, SecurityPolicy, decrypt_ecc_user_secret};
use opcua_rs_fuzz::{ecc_identity, ecc_server_ephemeral};

fuzz_target!(|data: &[u8]| {
    let (cert, _) = ecc_identity();
    let receiver = ecc_server_ephemeral(EccCurve::NistP256);
    if let Ok(secret) =
        decrypt_ecc_user_secret(SecurityPolicy::EccNistP256, &receiver, cert, data, &[0x5c; 32])
    {
        assert!(secret.len() < data.len());
    }
});
