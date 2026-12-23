//! The `TrustListDataType` uploaded by an administrator (OPC 10000-12 §7.8.2.5 CloseAndUpdate):
//! decoding with the limits of the server, certificates and CRLs, then the checks of the resulting
//! trust list and the verification of a certificate against it. Nothing is written.
//! Input: the content of the file.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use opcua_rs_crypto::{CertificateManager, PkiOptions, TrustListContent, VerifyContext};
use opcua_rs_fuzz::ecc_identity;
use opcua_rs_server::push::apply_update;

const MAX_SIZE: u32 = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    static PKI: OnceLock<CertificateManager> = OnceLock::new();
    let pki = PKI.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("opcua-rs-fuzz-{}", std::process::id()));
        let pki = CertificateManager::new(&dir, PkiOptions::default()).expect("PKI");
        let _ = std::fs::remove_dir_all(dir);
        pki
    });
    let (own, _) = ecc_identity();
    let current = TrustListContent {
        trusted_certificates: vec![own.clone()],
        ..Default::default()
    };
    let Ok(new) = apply_update(&current, data, MAX_SIZE) else {
        return;
    };
    let all = new.trusted_certificates.iter().chain(&new.issuer_certificates);
    let size: usize = all.map(|c| c.as_der().len()).sum();
    assert!(size <= MAX_SIZE as usize);
    let checked = pki.check_trust_list(&new);
    let verified = pki.verify_with(&new, own, &VerifyContext::default());
    if verified.is_ok() {
        assert!(new.trusted_certificates.contains(own) || own.is_self_signed());
    }
    if checked.is_ok() {
        for c in new.trusted_certificates.iter().chain(&new.issuer_certificates) {
            let _ = pki.trust_list_without(&new, &c.thumbprint(), true);
            let _ = pki.trust_list_without(&new, &c.thumbprint(), false);
        }
    }
});
