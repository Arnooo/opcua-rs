//! X.509 certificates.

use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
use x509_parser::public_key::PublicKey as X509PublicKey;

use crate::encoding::{MAX_INPUT_LEN, pem_decode_all, pem_encode};
use crate::{CryptoError, EccCurve, KeyType};

/// Maximum size of a DER certificate accepted by [`Certificate::from_der`] (64 KiB).
pub const MAX_CERTIFICATE_SIZE: usize = 64 * 1024;

const OID_SHA256_RSA: &str = "1.2.840.113549.1.1.11";
const OID_SHA384_RSA: &str = "1.2.840.113549.1.1.12";
const OID_SHA512_RSA: &str = "1.2.840.113549.1.1.13";
const OID_SHA1_RSA: &str = "1.2.840.113549.1.1.5";
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";
const OID_ECDSA_SHA1: &str = "1.2.840.10045.4.1";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";

/// Key usage bits of a certificate (RFC 5280 §4.2.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyUsage {
    /// digitalSignature
    pub digital_signature: bool,
    /// nonRepudiation / contentCommitment
    pub non_repudiation: bool,
    /// keyEncipherment
    pub key_encipherment: bool,
    /// dataEncipherment
    pub data_encipherment: bool,
    /// keyCertSign
    pub key_cert_sign: bool,
    /// cRLSign
    pub crl_sign: bool,
    /// keyAgreement (ECC application certificates)
    pub key_agreement: bool,
}

/// Extended key usage purposes relevant for OPC UA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExtendedKeyUsage {
    /// id-kp-serverAuth
    pub server_auth: bool,
    /// id-kp-clientAuth
    pub client_auth: bool,
    /// anyExtendedKeyUsage
    pub any: bool,
}

/// An X.509 v3 certificate. Owns its DER encoding; the fields used by OPC UA are extracted once
/// at construction.
#[derive(Clone)]
pub struct Certificate {
    der: Vec<u8>,
    thumbprint: [u8; 20],
    subject: String,
    issuer: String,
    subject_raw: Vec<u8>,
    issuer_raw: Vec<u8>,
    common_name: Option<String>,
    application_uri: Option<String>,
    dns_names: Vec<String>,
    ip_addresses: Vec<IpAddr>,
    not_before: SystemTime,
    not_after: SystemTime,
    key_bits: usize,
    is_rsa: bool,
    ecc_curve: Option<EccCurve>,
    ec_point: Vec<u8>,
    spki: Vec<u8>,
    serial: Vec<u8>,
    is_ca: bool,
    path_length: Option<u32>,
    key_usage: Option<KeyUsage>,
    extended_key_usage: Option<ExtendedKeyUsage>,
    signature_algorithm: String,
    tbs: Vec<u8>,
    signature: Vec<u8>,
    self_signed: bool,
}

impl std::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificate")
            .field("subject", &self.subject)
            .field("issuer", &self.issuer)
            .field("thumbprint", &self.thumbprint_hex())
            .finish_non_exhaustive()
    }
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.der == other.der
    }
}
impl Eq for Certificate {}

fn asn1_to_system_time(ts: i64) -> SystemTime {
    if ts >= 0 {
        let secs = u64::try_from(ts).unwrap_or(0);
        UNIX_EPOCH
            .checked_add(Duration::from_secs(secs))
            .unwrap_or(UNIX_EPOCH)
    } else {
        let secs = ts.unsigned_abs();
        UNIX_EPOCH
            .checked_sub(Duration::from_secs(secs))
            .unwrap_or(UNIX_EPOCH)
    }
}

fn invalid(msg: impl Into<String>) -> CryptoError {
    CryptoError::CertificateInvalid(msg.into())
}

/// Maps a certificate / CRL signature algorithm OID and the key of the issuer to an aws-lc
/// verification algorithm (RSA PKCS#1 v1.5 or ECDSA with SHA-256/384/512; SHA-1 is refused).
pub(crate) fn signature_algorithm_for(
    oid: &str,
    issuer: &Certificate,
) -> Result<&'static dyn VerificationAlgorithm, CryptoError> {
    check_signature_algorithm(oid)?;
    match (oid, issuer.is_rsa, issuer.ecc_curve) {
        (OID_SHA256_RSA, true, _) => Ok(&signature::RSA_PKCS1_2048_8192_SHA256),
        (OID_SHA384_RSA, true, _) => Ok(&signature::RSA_PKCS1_2048_8192_SHA384),
        (OID_SHA512_RSA, true, _) => Ok(&signature::RSA_PKCS1_2048_8192_SHA512),
        (OID_ECDSA_SHA256, false, Some(EccCurve::NistP256)) => Ok(&signature::ECDSA_P256_SHA256_ASN1),
        (OID_ECDSA_SHA384, false, Some(EccCurve::NistP256)) => Ok(&signature::ECDSA_P256_SHA384_ASN1),
        (OID_ECDSA_SHA512, false, Some(EccCurve::NistP256)) => Ok(&signature::ECDSA_P256_SHA512_ASN1),
        (OID_ECDSA_SHA256, false, Some(EccCurve::NistP384)) => Ok(&signature::ECDSA_P384_SHA256_ASN1),
        (OID_ECDSA_SHA384, false, Some(EccCurve::NistP384)) => Ok(&signature::ECDSA_P384_SHA384_ASN1),
        (OID_ECDSA_SHA512, false, Some(EccCurve::NistP384)) => Ok(&signature::ECDSA_P384_SHA512_ASN1),
        _ => Err(CryptoError::CertificatePolicyCheckFailed(
            "signature algorithm does not match the issuer key",
        )),
    }
}

/// Checks that a certificate / CRL signature algorithm OID is one this crate accepts.
pub(crate) fn check_signature_algorithm(oid: &str) -> Result<(), CryptoError> {
    match oid {
        OID_SHA256_RSA | OID_SHA384_RSA | OID_SHA512_RSA | OID_ECDSA_SHA256 | OID_ECDSA_SHA384
        | OID_ECDSA_SHA512 => Ok(()),
        OID_SHA1_RSA | OID_ECDSA_SHA1 => Err(CryptoError::CertificatePolicyCheckFailed(
            "SHA-1 signed certificates are not accepted",
        )),
        _ => Err(CryptoError::CertificatePolicyCheckFailed(
            "unsupported certificate signature algorithm",
        )),
    }
}

impl Certificate {
    /// Parses a DER encoded certificate. Trailing data is rejected.
    pub fn from_der(der: &[u8]) -> Result<Self, CryptoError> {
        if der.len() > MAX_CERTIFICATE_SIZE {
            return Err(invalid("certificate too large"));
        }
        let (rest, x509) = X509Certificate::from_der(der).map_err(|_| invalid("malformed certificate"))?;
        if !rest.is_empty() {
            return Err(invalid("trailing data after certificate"));
        }
        let mut application_uri = None;
        let mut dns_names = Vec::new();
        let mut ip_addresses = Vec::new();
        if let Some(san) = x509
            .subject_alternative_name()
            .map_err(|_| invalid("malformed subjectAltName"))?
        {
            for name in &san.value.general_names {
                match name {
                    GeneralName::URI(uri) => {
                        if application_uri.is_none() {
                            application_uri = Some((*uri).to_owned());
                        }
                    }
                    GeneralName::DNSName(dns) => dns_names.push((*dns).to_owned()),
                    GeneralName::IPAddress(ip) => {
                        if let Ok(v4) = <[u8; 4]>::try_from(*ip) {
                            ip_addresses.push(IpAddr::from(v4));
                        } else if let Ok(v6) = <[u8; 16]>::try_from(*ip) {
                            ip_addresses.push(IpAddr::from(v6));
                        }
                    }
                    _ => {}
                }
            }
        }
        let key_usage = x509
            .key_usage()
            .map_err(|_| invalid("malformed keyUsage"))?
            .map(|ku| KeyUsage {
                digital_signature: ku.value.digital_signature(),
                non_repudiation: ku.value.non_repudiation(),
                key_encipherment: ku.value.key_encipherment(),
                data_encipherment: ku.value.data_encipherment(),
                key_cert_sign: ku.value.key_cert_sign(),
                crl_sign: ku.value.crl_sign(),
                key_agreement: ku.value.key_agreement(),
            });
        let extended_key_usage = x509
            .extended_key_usage()
            .map_err(|_| invalid("malformed extKeyUsage"))?
            .map(|eku| ExtendedKeyUsage {
                server_auth: eku.value.server_auth,
                client_auth: eku.value.client_auth,
                any: eku.value.any,
            });
        let constraints = x509
            .basic_constraints()
            .map_err(|_| invalid("malformed basicConstraints"))?;
        let is_ca = constraints.as_ref().is_some_and(|bc| bc.value.ca);
        let path_length = constraints.and_then(|bc| bc.value.path_len_constraint);
        let spki = x509.public_key();
        let (key_bits, is_rsa, ecc_curve, ec_point) = match spki.parsed() {
            Ok(X509PublicKey::RSA(rsa)) => (rsa.key_size(), true, None, Vec::new()),
            Ok(X509PublicKey::EC(point)) => {
                let curve = (spki.algorithm.algorithm.to_id_string() == OID_EC_PUBLIC_KEY)
                    .then_some(spki.algorithm.parameters.as_ref())
                    .flatten()
                    .and_then(|p| p.as_oid().ok())
                    .and_then(|oid| EccCurve::from_oid(&oid.to_id_string()));
                let data = point.data();
                // only uncompressed points of a supported curve are usable
                match curve {
                    Some(c) if data.len() == 1 + c.public_key_size() && data.first() == Some(&0x04) => {
                        (c.bits(), false, Some(c), data.to_vec())
                    }
                    _ => (point.key_size(), false, None, Vec::new()),
                }
            }
            Ok(other) => (other.key_size(), false, None, Vec::new()),
            Err(_) => return Err(invalid("malformed public key")),
        };
        let common_name = x509
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(str::to_owned);
        let thumbprint_digest = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, der);
        let mut thumbprint = [0u8; 20];
        thumbprint.copy_from_slice(thumbprint_digest.as_ref());

        let mut cert = Self {
            der: der.to_vec(),
            thumbprint,
            subject: x509.subject().to_string(),
            issuer: x509.issuer().to_string(),
            subject_raw: x509.subject().as_raw().to_vec(),
            issuer_raw: x509.issuer().as_raw().to_vec(),
            common_name,
            application_uri,
            dns_names,
            ip_addresses,
            not_before: asn1_to_system_time(x509.validity().not_before.timestamp()),
            not_after: asn1_to_system_time(x509.validity().not_after.timestamp()),
            key_bits,
            is_rsa,
            ecc_curve,
            ec_point,
            spki: spki.raw.to_vec(),
            serial: x509.raw_serial().to_vec(),
            is_ca,
            path_length,
            key_usage,
            extended_key_usage,
            signature_algorithm: x509.signature_algorithm.algorithm.to_id_string(),
            tbs: x509.tbs_certificate.as_ref().to_vec(),
            signature: x509.signature_value.data.to_vec(),
            self_signed: false,
        };
        cert.self_signed = cert.subject_raw == cert.issuer_raw && cert.is_signed_by(&cert).is_ok();
        Ok(cert)
    }

    /// Parses the first `CERTIFICATE` block of a PEM document.
    pub fn from_pem(pem: &[u8]) -> Result<Self, CryptoError> {
        Self::chain_from_pem(pem)?
            .into_iter()
            .next()
            .ok_or_else(|| invalid("no certificate found in PEM"))
    }

    /// Parses all `CERTIFICATE` blocks of a PEM document.
    pub fn chain_from_pem(pem: &[u8]) -> Result<Vec<Self>, CryptoError> {
        if pem.len() > MAX_INPUT_LEN {
            return Err(invalid("PEM too large"));
        }
        let blocks = pem_decode_all(pem).map_err(invalid)?;
        blocks
            .iter()
            .filter(|b| b.label == "CERTIFICATE")
            .map(|b| Self::from_der(&b.contents))
            .collect()
    }

    /// Parses a concatenation of DER certificates (as found in OPC UA `ServerCertificate` /
    /// `ClientCertificate` fields carrying a chain). Returns the leaf first.
    pub fn chain_from_der(mut der: &[u8]) -> Result<Vec<Self>, CryptoError> {
        let mut out = Vec::new();
        while !der.is_empty() {
            if out.len() >= 16 {
                return Err(invalid("certificate chain too long"));
            }
            let (_, _, rest) =
                crate::encoding::der_read_tlv(der).map_err(|_| invalid("malformed certificate chain"))?;
            let total = der.len() - rest.len();
            let one = der
                .get(..total)
                .ok_or_else(|| invalid("malformed certificate chain"))?;
            out.push(Self::from_der(one)?);
            der = rest;
        }
        Ok(out)
    }

    /// DER encoding.
    pub fn to_der(&self) -> Vec<u8> {
        self.der.clone()
    }

    /// DER encoding, borrowed.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// PEM encoding (`-----BEGIN CERTIFICATE-----`).
    pub fn to_pem(&self) -> String {
        pem_encode("CERTIFICATE", &self.der).to_string()
    }

    /// SHA-1 of the DER encoding (the OPC UA certificate thumbprint).
    pub fn thumbprint(&self) -> [u8; 20] {
        self.thumbprint
    }

    /// Lower-case hexadecimal thumbprint.
    pub fn thumbprint_hex(&self) -> String {
        hex(&self.thumbprint)
    }

    /// First URI of the subjectAltName extension (the OPC UA application URI).
    pub fn application_uri(&self) -> Option<&str> {
        self.application_uri.as_deref()
    }

    /// DNS names of the subjectAltName extension.
    pub fn dns_names(&self) -> &[String] {
        &self.dns_names
    }

    /// IP addresses of the subjectAltName extension.
    pub fn ip_addresses(&self) -> &[IpAddr] {
        &self.ip_addresses
    }

    /// First common name (CN) of the subject.
    pub fn subject_common_name(&self) -> Option<&str> {
        self.common_name.as_deref()
    }

    /// Subject distinguished name (RFC 4514-like string).
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Issuer distinguished name (RFC 4514-like string).
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Start of the validity period.
    pub fn not_before(&self) -> SystemTime {
        self.not_before
    }

    /// End of the validity period.
    pub fn not_after(&self) -> SystemTime {
        self.not_after
    }

    /// True when `now` is inside the validity period (bounds inclusive).
    pub fn is_valid_at(&self, now: SystemTime) -> bool {
        now >= self.not_before && now <= self.not_after
    }

    /// Public key size in bits (the curve size for EC keys).
    pub fn key_bits(&self) -> usize {
        self.key_bits
    }

    /// True for RSA public keys.
    pub fn is_rsa(&self) -> bool {
        self.is_rsa
    }

    /// Curve of an EC public key on a supported curve (P-256, P-384), `None` otherwise.
    pub fn ecc_curve(&self) -> Option<EccCurve> {
        self.ecc_curve
    }

    /// Key type: `Some(Rsa)`, `Some(Ecc(curve))`, or `None` for an unsupported key.
    pub fn key_type(&self) -> Option<KeyType> {
        if self.is_rsa {
            Some(KeyType::Rsa)
        } else {
            self.ecc_curve.map(KeyType::Ecc)
        }
    }

    /// Uncompressed SEC1 point (`04 | X | Y`) of an EC key on a supported curve (empty
    /// otherwise).
    pub fn ec_point(&self) -> &[u8] {
        &self.ec_point
    }

    /// True when subject == issuer and the certificate signature verifies with its own key.
    pub fn is_self_signed(&self) -> bool {
        self.self_signed
    }

    /// True when the basicConstraints extension marks this certificate as a CA.
    pub fn is_ca(&self) -> bool {
        self.is_ca
    }

    /// Number of CA certificates that may follow this one in a chain (pathLenConstraint).
    pub(crate) fn path_length(&self) -> Option<u32> {
        self.path_length
    }

    /// True for the certificate of an application: application URI and extKeyUsage of a client or
    /// of a server.
    pub(crate) fn is_application(&self) -> bool {
        self.application_uri.is_some()
            && self
                .extended_key_usage
                .is_some_and(|e| e.server_auth || e.client_auth)
    }

    /// Key usage extension, if present.
    pub fn key_usage(&self) -> Option<KeyUsage> {
        self.key_usage
    }

    /// Extended key usage extension, if present.
    pub fn extended_key_usage(&self) -> Option<ExtendedKeyUsage> {
        self.extended_key_usage
    }

    /// Raw (big-endian, DER content) serial number.
    pub fn serial_number(&self) -> &[u8] {
        &self.serial
    }

    /// DER encoded `SubjectPublicKeyInfo`.
    pub fn public_key_der(&self) -> &[u8] {
        &self.spki
    }

    /// Dotted OID of the certificate signature algorithm.
    pub fn signature_algorithm_oid(&self) -> &str {
        &self.signature_algorithm
    }

    pub(crate) fn subject_raw(&self) -> &[u8] {
        &self.subject_raw
    }

    pub(crate) fn issuer_raw(&self) -> &[u8] {
        &self.issuer_raw
    }

    /// Verifies that this certificate was signed by `issuer` (signature check only).
    pub fn is_signed_by(&self, issuer: &Certificate) -> Result<(), CryptoError> {
        let alg = signature_algorithm_for(&self.signature_algorithm, issuer)?;
        UnparsedPublicKey::new(alg, issuer.public_key_der())
            .verify(&self.tbs, &self.signature)
            .map_err(|_| invalid("certificate signature does not verify"))
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}
