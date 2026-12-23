//! TrustListDataType: encoding of the trust list, and decoding of the one sent by a client.

use opcua_rs_crypto::{Certificate, TrustListContent};
use opcua_rs_types::{ByteString, DecodingOptions, StatusCode, TrustListDataType, decode_from_slice};

/// Bits of `SpecifiedLists` (TrustListMasks).
const TRUSTED_CERTIFICATES: u32 = 1;
const TRUSTED_CRLS: u32 = 2;
const ISSUER_CERTIFICATES: u32 = 4;
const ISSUER_CRLS: u32 = 8;
pub(super) const ALL: u32 = 15;

/// Entries accepted in each list: the PKI does not load more than 10 000 files per folder.
const MAX_ENTRIES: usize = 5_000;

/// The lists selected by `masks`.
pub(super) fn to_wire(content: &TrustListContent, masks: u32) -> TrustListDataType {
    let certificates = |mask, list: &[Certificate]| {
        (masks & mask != 0).then(|| list.iter().map(|c| ByteString::from(c.to_der())).collect())
    };
    let crls = |mask, list: &[Vec<u8>]| {
        (masks & mask != 0).then(|| list.iter().map(|c| ByteString::from(c.clone())).collect())
    };
    TrustListDataType {
        specified_lists: masks,
        trusted_certificates: certificates(TRUSTED_CERTIFICATES, &content.trusted_certificates),
        trusted_crls: crls(TRUSTED_CRLS, &content.trusted_crls),
        issuer_certificates: certificates(ISSUER_CERTIFICATES, &content.issuer_certificates),
        issuer_crls: crls(ISSUER_CRLS, &content.issuer_crls),
    }
}

/// Size of the encoded trust list.
pub(super) fn encoded_size(content: &TrustListContent) -> usize {
    let certificates = content
        .trusted_certificates
        .iter()
        .chain(&content.issuer_certificates)
        .map(|c| c.as_der().len());
    let crls = content
        .trusted_crls
        .iter()
        .chain(&content.issuer_crls)
        .map(Vec::len);
    // SpecifiedLists and the 4 array lengths, then the length of each element
    certificates
        .chain(crls)
        .fold(20usize, |n, l| n.saturating_add(4).saturating_add(l))
}

fn parse_certificates(list: Option<Vec<ByteString>>) -> Result<Vec<Certificate>, StatusCode> {
    let mut out: Vec<Certificate> = Vec::new();
    for der in list.unwrap_or_default() {
        let c = Certificate::from_der(der.as_bytes()).map_err(|_| StatusCode::BAD_CERTIFICATE_INVALID)?;
        if !out.contains(&c) {
            out.push(c);
        }
    }
    Ok(out)
}

fn unique(list: Option<Vec<ByteString>>) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for item in list.unwrap_or_default() {
        let item = item.into_inner().unwrap_or_default();
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

/// `current` updated with the encoded TrustListDataType `bytes` sent by a client: the lists not
/// selected by its mask are kept. The result still has to be checked with
/// `CertificateManager::check_trust_list`.
///
/// Public for the fuzz target only.
pub fn apply_update(
    current: &TrustListContent,
    bytes: &[u8],
    max_size: u32,
) -> Result<TrustListContent, StatusCode> {
    let max_size = usize::try_from(max_size).unwrap_or(usize::MAX);
    if bytes.len() > max_size {
        return Err(StatusCode::BAD_REQUEST_TOO_LARGE);
    }
    let options = DecodingOptions {
        max_message_size: max_size,
        max_byte_string_length: max_size,
        max_array_length: MAX_ENTRIES,
        ..Default::default()
    };
    let update: TrustListDataType =
        decode_from_slice(bytes, &options).map_err(|_| StatusCode::BAD_INVALID_ARGUMENT)?;
    let mask = update.specified_lists;
    if mask & !ALL != 0 {
        return Err(StatusCode::BAD_INVALID_ARGUMENT);
    }
    let mut new = current.clone();
    if mask & TRUSTED_CERTIFICATES != 0 {
        new.trusted_certificates = parse_certificates(update.trusted_certificates)?;
    }
    if mask & ISSUER_CERTIFICATES != 0 {
        new.issuer_certificates = parse_certificates(update.issuer_certificates)?;
    }
    if mask & TRUSTED_CRLS != 0 {
        new.trusted_crls = unique(update.trusted_crls);
    }
    if mask & ISSUER_CRLS != 0 {
        new.issuer_crls = unique(update.issuer_crls);
    }
    if encoded_size(&new) > max_size {
        return Err(StatusCode::BAD_REQUEST_TOO_LARGE);
    }
    Ok(new)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use opcua_rs_crypto::{EccCurve, KeyType, OwnCertificateParams, create_self_signed_certificate_for};
    use opcua_rs_types::BinaryEncode;

    fn certificate(name: &str) -> Certificate {
        let params = OwnCertificateParams::new(format!("urn:{name}"), name);
        create_self_signed_certificate_for(&params, KeyType::Ecc(EccCurve::NistP256))
            .unwrap()
            .0
    }

    fn encoded(list: &TrustListDataType) -> Vec<u8> {
        let mut buf = Vec::new();
        list.encode(&mut buf).unwrap();
        buf
    }

    #[test]
    fn updates() {
        let (a, b) = (certificate("a"), certificate("b"));
        let current = TrustListContent {
            trusted_certificates: vec![a.clone()],
            trusted_crls: vec![vec![1, 2, 3]],
            ..Default::default()
        };
        let all = encoded(&to_wire(&current, ALL));
        assert_eq!(all.len(), encoded_size(&current));
        assert_eq!(
            apply_update(&TrustListContent::default(), &all, 10_000).unwrap(),
            current
        );
        // only what the mask selects
        let mut wire = to_wire(&current, ALL);
        wire.specified_lists = ISSUER_CERTIFICATES;
        wire.issuer_certificates = Some(vec![b.to_der().into(), b.to_der().into()]);
        wire.trusted_certificates = None;
        let new = apply_update(&current, &encoded(&wire), 10_000).unwrap();
        assert_eq!(new.trusted_certificates, vec![a]);
        assert_eq!(new.trusted_crls, current.trusted_crls);
        assert_eq!(new.issuer_certificates, vec![b]);
        // the result is bounded too, not only the upload
        let max = u32::try_from(encoded_size(&new) - 1).unwrap();
        assert_eq!(
            apply_update(&current, &encoded(&wire), max),
            Err(StatusCode::BAD_REQUEST_TOO_LARGE)
        );
    }

    #[test]
    fn invalid_updates() {
        let current = TrustListContent::default();
        let invalid = Err(StatusCode::BAD_INVALID_ARGUMENT);
        assert_eq!(apply_update(&current, b"", 1000), invalid);
        assert_eq!(apply_update(&current, &[0; 21], 1000), invalid);
        // unknown mask, huge array, not a certificate
        let mut wire = TrustListDataType {
            specified_lists: 16,
            ..Default::default()
        };
        assert_eq!(apply_update(&current, &encoded(&wire), 1000), invalid);
        assert_eq!(
            apply_update(&current, &[1, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f], 1000),
            invalid
        );
        wire.specified_lists = TRUSTED_CERTIFICATES;
        wire.trusted_certificates = Some(vec![ByteString::from(vec![0x30, 0])]);
        assert_eq!(
            apply_update(&current, &encoded(&wire), 1000),
            Err(StatusCode::BAD_CERTIFICATE_INVALID)
        );
    }
}
