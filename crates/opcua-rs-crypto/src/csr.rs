//! PKCS #10 certificate requests (OPC 10000-12 §7.10.10 CreateSigningRequest).

use std::net::IpAddr;

use rcgen::{CertificateParams, DistinguishedName, DnType, DnValue, Ia5String, PrintableString};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::pki::{EXTENDED_KEY_USAGES, key_usages, rcgen_err, rcgen_key_pair, subject_alt_names};
use crate::{Certificate, CryptoError, PrivateKey};

const MAX_SUBJECT_LENGTH: usize = 1024;
const MAX_SUBJECT_FIELDS: usize = 16;

/// Subject of a certificate request.
#[derive(Debug, Clone, Copy)]
pub enum RequestSubject<'a> {
    /// The subject of this certificate.
    Of(&'a Certificate),
    /// Name value pairs separated by `/`, e.g. `CN=MyServer/O=ACME/C=FR` (OPC 10000-12 §7.9.4). A
    /// value holding a `/` is between double quotes. Names: CN, O, OU, L, S or ST, C, DC, E.
    Name(&'a str),
}

/// Content of a certificate request.
#[derive(Debug, Clone)]
pub struct CertificateRequestParams<'a> {
    /// Subject.
    pub subject: RequestSubject<'a>,
    /// Application URI (SAN URI).
    pub application_uri: &'a str,
    /// DNS names (SAN).
    pub dns_names: &'a [String],
    /// IP addresses (SAN).
    pub ip_addresses: &'a [IpAddr],
}

/// Creates a PKCS #10 request (DER) for the public key of `key`, signed with it. It holds the
/// subjectAltName, keyUsage and extKeyUsage of an application instance certificate.
pub fn create_certificate_request(
    params: &CertificateRequestParams<'_>,
    key: &PrivateKey,
) -> Result<Vec<u8>, CryptoError> {
    let mut p = CertificateParams::default();
    p.distinguished_name = match params.subject {
        RequestSubject::Of(cert) => subject_of(cert)?,
        RequestSubject::Name(name) => parse_subject(name)?,
    };
    p.subject_alt_names = subject_alt_names(params.application_uri, params.dns_names, params.ip_addresses)?;
    p.key_usages = key_usages(key.key_type());
    p.extended_key_usages = EXTENDED_KEY_USAGES.to_vec();
    let request = p.serialize_request(&rcgen_key_pair(key)?).map_err(rcgen_err)?;
    Ok(request.der().to_vec())
}

fn invalid() -> CryptoError {
    CryptoError::InvalidArgument("invalid subject name")
}

fn push(dn: &mut DistinguishedName, ty: DnType, value: &str) -> Result<(), CryptoError> {
    let value = match &ty {
        DnType::CountryName => {
            DnValue::PrintableString(PrintableString::try_from(value.to_owned()).map_err(|_| invalid())?)
        }
        // domainComponent, emailAddress
        DnType::CustomDnType(_) => match Ia5String::try_from(value.to_owned()) {
            Ok(v) => DnValue::Ia5String(v),
            Err(_) => DnValue::Utf8String(value.to_owned()),
        },
        _ => DnValue::Utf8String(value.to_owned()),
    };
    dn.push(ty, value);
    Ok(())
}

fn subject_of(cert: &Certificate) -> Result<DistinguishedName, CryptoError> {
    let (_, x509) = X509Certificate::from_der(cert.as_der()).map_err(|_| invalid())?;
    let mut dn = DistinguishedName::new();
    for attribute in x509.subject().iter_attributes() {
        let oid: Vec<u64> = attribute.attr_type().iter().ok_or_else(invalid)?.collect();
        let value = attribute.as_str().map_err(|_| invalid())?;
        push(&mut dn, DnType::from_oid(&oid), value)?;
    }
    Ok(dn)
}

fn parse_subject(name: &str) -> Result<DistinguishedName, CryptoError> {
    if name.len() > MAX_SUBJECT_LENGTH || name.chars().any(char::is_control) {
        return Err(invalid());
    }
    let mut dn = DistinguishedName::new();
    let mut fields = 0;
    let mut rest = name.trim().trim_start_matches('/');
    while !rest.is_empty() {
        let (key, after) = rest.split_once('=').ok_or_else(invalid)?;
        let value;
        (value, rest) = match after.strip_prefix('"') {
            Some(quoted) => {
                let (value, after) = quoted.split_once('"').ok_or_else(invalid)?;
                match after.strip_prefix('/') {
                    Some(next) => (value, next),
                    None if after.is_empty() => (value, ""),
                    None => return Err(invalid()),
                }
            }
            None => after.split_once('/').unwrap_or((after, "")),
        };
        let ty = match key.trim().to_ascii_uppercase().as_str() {
            "CN" => DnType::CommonName,
            "O" => DnType::OrganizationName,
            "OU" => DnType::OrganizationalUnitName,
            "L" => DnType::LocalityName,
            "S" | "ST" => DnType::StateOrProvinceName,
            "C" => DnType::CountryName,
            "DC" => DnType::CustomDnType(vec![0, 9, 2342, 19_200_300, 100, 1, 25]),
            "E" | "EMAILADDRESS" => DnType::CustomDnType(vec![1, 2, 840, 113_549, 1, 9, 1]),
            _ => return Err(invalid()),
        };
        // a repeated name would silently replace the previous one
        if value.is_empty() || dn.get(&ty).is_some() || fields >= MAX_SUBJECT_FIELDS {
            return Err(invalid());
        }
        push(&mut dn, ty, value)?;
        fields += 1;
    }
    if fields == 0 {
        return Err(invalid());
    }
    Ok(dn)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn subject_names() {
        let dn = parse_subject("/CN=My Server/O=\"ACME/Lab\"/C=FR/DC=example").unwrap();
        assert_eq!(dn.iter().count(), 4);
        assert_eq!(
            dn.get(&DnType::OrganizationName),
            Some(&DnValue::Utf8String("ACME/Lab".into()))
        );
        for bad in [
            "",
            "/",
            "CN",
            "CN=",
            "XX=a",
            "CN=a/CN=b",
            "O=\"a",
            "O=\"a\"b",
            "CN=a\nb",
            "C=é",
        ] {
            assert!(parse_subject(bad).is_err(), "{bad}");
        }
        assert!(parse_subject(&format!("CN={}", "a".repeat(2000))).is_err());
    }
}
