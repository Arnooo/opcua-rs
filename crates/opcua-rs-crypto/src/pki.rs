//! PKI trust store and certificate validation (port of node-opcua-certificate-manager).
//!
//! Folder layout (same as node-opcua):
//!
//! ```text
//! <root>/own/certs/certificate.der     own application instance certificate (RSA)
//! <root>/own/private/private_key.pem   own private key (folder 0700, file 0600)
//! <root>/own/ecc-nistP256/certs/certificate.der    own ECC certificates, one per curve
//! <root>/own/ecc-nistP256/private/private_key.pem  (same folder names as node-opcua-pki)
//! <root>/trusted/certs                 trusted certificates (self-signed or CAs)
//! <root>/trusted/crl                   CRLs of trusted CAs
//! <root>/issuers/certs                 CA certificates used to build chains (not trusted)
//! <root>/issuers/crl                   CRLs of issuer CAs
//! <root>/rejected                      certificates that failed the trust check
//! ```

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use aws_lc_rs::signature::UnparsedPublicKey;
use parking_lot::{Mutex, RwLock};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, Ia5String, IsCa, KeyUsagePurpose,
    SanType, SerialNumber,
};
use x509_parser::prelude::FromDer;
use x509_parser::revocation_list::CertificateRevocationList;

use crate::certificate::{MAX_CERTIFICATE_SIZE, check_signature_algorithm, signature_algorithm_for};
use crate::{Certificate, CryptoError, EccCurve, KeyType, PrivateKey, SecurityPolicy, random_bytes};

/// Maximum size of a CRL file loaded from the PKI (4 MiB).
pub(crate) const MAX_CRL_SIZE: usize = 4 * 1024 * 1024;
/// Maximum number of files loaded from one PKI folder.
const MAX_FILES_PER_FOLDER: usize = 10_000;
const OWN_CERT_FILE: &str = "certificate.der";
const OWN_KEY_FILE: &str = "private_key.pem";

/// Options of a [`CertificateManager`].
#[derive(Debug, Clone)]
pub struct PkiOptions {
    /// Automatically trust unknown certificates (**development only**, default `false`).
    pub auto_accept_unknown: bool,
    /// Accept CA-signed certificates when the issuer has no CRL (default `false`: such
    /// certificates fail with `BadCertificateRevocationUnknown`).
    pub ignore_missing_crl: bool,
    /// Maximum length of a certificate chain, leaf included (default 8).
    pub max_chain_length: usize,
    /// Maximum number of files kept in `rejected/` (default 1 000). Unknown certificates
    /// arrive from unauthenticated peers: past this number they are refused without being
    /// written, so a peer presenting endless new certificates cannot fill the disk.
    pub max_rejected_certificates: usize,
}

impl Default for PkiOptions {
    fn default() -> Self {
        Self {
            auto_accept_unknown: false,
            ignore_missing_crl: false,
            max_chain_length: 8,
            max_rejected_certificates: 1_000,
        }
    }
}

/// Parameters of the own application instance certificate.
#[derive(Debug, Clone)]
pub struct OwnCertificateParams {
    /// Application URI, written as the SAN URI (must match `ApplicationDescription.applicationUri`).
    pub application_uri: String,
    /// Application name, used as subject common name.
    pub application_name: String,
    /// Optional organization (O) of the subject.
    pub organization: Option<String>,
    /// DNS names (SAN), usually the host name(s) of the machine.
    pub dns_names: Vec<String>,
    /// IP addresses (SAN).
    pub ip_addresses: Vec<IpAddr>,
    /// RSA key size: 2048 (default), 3072 or 4096 (ignored for ECC certificates, whose size is
    /// the curve's).
    pub key_bits: usize,
    /// Validity in days (default 365).
    pub validity_days: u32,
}

impl OwnCertificateParams {
    /// Parameters with default key size and validity.
    pub fn new(application_uri: impl Into<String>, application_name: impl Into<String>) -> Self {
        Self {
            application_uri: application_uri.into(),
            application_name: application_name.into(),
            organization: None,
            dns_names: Vec::new(),
            ip_addresses: Vec::new(),
            key_bits: 2048,
            validity_days: 365,
        }
    }
}

/// Role the verified certificate is expected to play.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateUsage {
    /// Certificate of an OPC UA server (needs `serverAuth` when an extKeyUsage is present).
    Server,
    /// Certificate of an OPC UA client (needs `clientAuth` when an extKeyUsage is present).
    Client,
}

/// Context of a certificate verification.
#[derive(Debug, Clone, Default)]
pub struct VerifyContext {
    /// Security policy of the channel: checks the key size and algorithms.
    pub security_policy: Option<SecurityPolicy>,
    /// Expected application URI (SAN URI).
    pub application_uri: Option<String>,
    /// Expected host name or IP address (matched against SAN DNS names / IP addresses).
    pub host_name: Option<String>,
    /// Expected usage (extKeyUsage check).
    pub usage: Option<CertificateUsage>,
    /// Intermediate certificates sent by the peer with its certificate (used to build the
    /// chain only, never trusted by themselves).
    pub chain: Vec<Certificate>,
    /// Verification time (default: now).
    pub now: Option<SystemTime>,
}

#[derive(Debug)]
pub(crate) struct Crl {
    pub(crate) issuer_raw: Vec<u8>,
    revoked_serials: Vec<Vec<u8>>,
    signature_algorithm: String,
    tbs: Vec<u8>,
    signature: Vec<u8>,
}

impl Crl {
    pub(crate) fn from_der(der: &[u8]) -> Result<Self, CryptoError> {
        if der.len() > MAX_CRL_SIZE {
            return Err(CryptoError::CertificateInvalid("CRL too large".into()));
        }
        let (rest, crl) = CertificateRevocationList::from_der(der)
            .map_err(|_| CryptoError::CertificateInvalid("malformed CRL".into()))?;
        if !rest.is_empty() {
            return Err(CryptoError::CertificateInvalid("trailing data after CRL".into()));
        }
        Ok(Self {
            issuer_raw: crl.issuer().as_raw().to_vec(),
            revoked_serials: crl
                .iter_revoked_certificates()
                .map(|r| r.raw_serial().to_vec())
                .collect(),
            signature_algorithm: crl.signature_algorithm.algorithm.to_id_string(),
            tbs: crl.tbs_cert_list.as_ref().to_vec(),
            signature: crl.signature_value.data.to_vec(),
        })
    }

    pub(crate) fn is_signed_by(&self, issuer: &Certificate) -> bool {
        signature_algorithm_for(&self.signature_algorithm, issuer).is_ok_and(|alg| {
            UnparsedPublicKey::new(alg, issuer.public_key_der())
                .verify(&self.tbs, &self.signature)
                .is_ok()
        })
    }
}

#[derive(Debug, Default)]
pub(crate) struct Store {
    pub(crate) trusted: Vec<Certificate>,
    pub(crate) issuers: Vec<Certificate>,
    pub(crate) crls: Vec<Crl>,
}

impl Store {
    fn is_trusted(&self, cert: &Certificate) -> bool {
        let t = cert.thumbprint();
        self.trusted.iter().any(|c| c.thumbprint() == t)
    }

    fn trusts_one_of(&self, chain: &[Certificate]) -> bool {
        chain.iter().any(|c| self.is_trusted(c))
    }
}

/// PKI trust store: own certificate, trust list, issuers, CRLs and rejected certificates.
///
/// The trust store is cached in memory (call [`reload`](Self::reload) after editing the
/// folders by hand). `CertificateManager` is `Send + Sync`.
#[derive(Debug)]
pub struct CertificateManager {
    root: PathBuf,
    options: PkiOptions,
    store: RwLock<Store>,
    /// Serializes the replacements of the whole trust list.
    pub(crate) update: Mutex<()>,
}

pub(crate) fn create_dir(path: &Path, private: bool) -> Result<(), CryptoError> {
    fs::create_dir_all(path).map_err(|e| CryptoError::io(path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if private {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .map_err(|e| CryptoError::io(path, e))?;
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

pub(crate) fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, CryptoError> {
    let file = fs::File::open(path).map_err(|e| CryptoError::io(path, e))?;
    let mut buf = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| CryptoError::io(path, e))?;
    if buf.len() > max {
        return Err(CryptoError::io(
            path,
            std::io::Error::new(std::io::ErrorKind::InvalidData, "file too large"),
        ));
    }
    Ok(buf)
}

/// Writes a file atomically (temporary file + rename). `private` files get mode 0600. The temporary
/// file is always a new one: something left at its place (link, readable file) is not used.
pub(crate) fn write_file(path: &Path, data: &[u8], private: bool) -> Result<(), CryptoError> {
    let tmp = path.with_extension("tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(CryptoError::io(&tmp, e)),
        _ => {}
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut f = opts.open(&tmp).map_err(|e| CryptoError::io(&tmp, e))?;
    f.write_all(data).map_err(|e| CryptoError::io(&tmp, e))?;
    f.sync_all().map_err(|e| CryptoError::io(&tmp, e))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|e| CryptoError::io(path, e))
}

pub(crate) fn parse_certificates(data: &[u8]) -> Vec<Certificate> {
    if let Ok(c) = Certificate::from_der(data) {
        return vec![c];
    }
    Certificate::chain_from_pem(data).unwrap_or_default()
}

pub(crate) fn list_files(dir: &Path) -> Result<Vec<PathBuf>, CryptoError> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(CryptoError::io(dir, e)),
    };
    let mut files = Vec::new();
    for entry in entries.take(MAX_FILES_PER_FOLDER) {
        let entry = entry.map_err(|e| CryptoError::io(dir, e))?;
        let path = entry.path();
        // follow only regular files (symlinks to files are accepted, like node-opcua)
        if path.is_file() && path.extension().is_none_or(|e| e != "tmp") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn load_certificates(dir: &Path) -> Result<Vec<Certificate>, CryptoError> {
    let mut out = Vec::new();
    for path in list_files(dir)? {
        match read_bounded(&path, MAX_CERTIFICATE_SIZE * 4) {
            Ok(data) => {
                let certs = parse_certificates(&data);
                if certs.is_empty() {
                    tracing::warn!(path = %path.display(), "ignoring unparsable certificate file");
                }
                out.extend(certs);
            }
            Err(e) => tracing::warn!(path = %path.display(), error = %e, "ignoring certificate file"),
        }
    }
    Ok(out)
}

/// The CRLs of a folder: path, DER encoding, parsed CRL.
pub(crate) fn read_crls(dir: &Path) -> Result<Vec<(PathBuf, Vec<u8>, Crl)>, CryptoError> {
    let mut out = Vec::new();
    for path in list_files(dir)? {
        let data = match read_bounded(&path, MAX_CRL_SIZE) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "ignoring CRL file");
                continue;
            }
        };
        let der = match crate::encoding::pem_decode_all(&data) {
            Ok(blocks) => blocks
                .iter()
                .find(|b| b.label == "X509 CRL")
                .map_or(data, |b| b.contents.to_vec()),
            Err(_) => data,
        };
        match Crl::from_der(&der) {
            Ok(crl) => out.push((path, der, crl)),
            Err(_) => tracing::warn!(path = %path.display(), "ignoring unparsable CRL file"),
        }
    }
    Ok(out)
}

fn host_matches(cert: &Certificate, host: &str) -> bool {
    if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
        return cert.ip_addresses().contains(&ip);
    }
    let host = host.trim_end_matches('.');
    cert.dns_names().iter().any(|dns| {
        let dns = dns.trim_end_matches('.');
        if dns.eq_ignore_ascii_case(host) {
            return true;
        }
        // single left-most label wildcard, e.g. *.example.com
        match (dns.strip_prefix("*."), host.split_once('.')) {
            (Some(suffix), Some((label, rest))) => !label.is_empty() && rest.eq_ignore_ascii_case(suffix),
            _ => false,
        }
    })
}

impl CertificateManager {
    /// Opens (and creates if needed) a PKI rooted at `root` and loads the trust store.
    pub fn new(root: impl Into<PathBuf>, options: PkiOptions) -> Result<Self, CryptoError> {
        let root = root.into();
        create_dir(&root, false)?;
        create_dir(&root.join("own").join("certs"), false)?;
        create_dir(&root.join("own").join("private"), true)?;
        for sub in ["trusted", "issuers"] {
            create_dir(&root.join(sub).join("certs"), false)?;
            create_dir(&root.join(sub).join("crl"), false)?;
        }
        create_dir(&root.join("rejected"), false)?;
        let manager = Self {
            root,
            options,
            store: RwLock::new(Store::default()),
            update: Mutex::new(()),
        };
        manager.reload()?;
        Ok(manager)
    }

    /// Root folder of the PKI.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Options of the PKI.
    pub fn options(&self) -> &PkiOptions {
        &self.options
    }

    pub(crate) fn trusted_certs_dir(&self) -> PathBuf {
        self.root.join("trusted").join("certs")
    }

    pub(crate) fn issuers_certs_dir(&self) -> PathBuf {
        self.root.join("issuers").join("certs")
    }

    pub(crate) fn rejected_dir(&self) -> PathBuf {
        self.root.join("rejected")
    }

    /// Folder of the CRLs of the trusted CAs, or of the issuers.
    pub(crate) fn crl_dir(&self, trusted: bool) -> PathBuf {
        self.root
            .join(if trusted { "trusted" } else { "issuers" })
            .join("crl")
    }

    /// Path of the own certificate (`own/certs/certificate.der`).
    pub fn own_certificate_path(&self) -> PathBuf {
        self.root.join("own").join("certs").join(OWN_CERT_FILE)
    }

    /// Path of the own private key (`own/private/private_key.pem`).
    pub fn own_private_key_path(&self) -> PathBuf {
        self.root.join("own").join("private").join(OWN_KEY_FILE)
    }

    fn own_folder(&self, key_type: KeyType) -> PathBuf {
        match key_type {
            KeyType::Rsa => self.root.join("own"),
            KeyType::Ecc(curve) => self.root.join("own").join(format!("ecc-{}", curve.name())),
        }
    }

    /// Path of the own certificate of a key type: [`own_certificate_path`](Self::own_certificate_path)
    /// for RSA, `own/ecc-nistP256/certs/certificate.der` (or `ecc-nistP384`) for ECC.
    pub fn own_certificate_path_for(&self, key_type: KeyType) -> PathBuf {
        self.own_folder(key_type).join("certs").join(OWN_CERT_FILE)
    }

    /// Path of the own private key of a key type: `own/private/private_key.pem` for RSA,
    /// `own/ecc-nistP256/private/private_key.pem` (or `ecc-nistP384`) for ECC.
    pub fn own_private_key_path_for(&self, key_type: KeyType) -> PathBuf {
        self.own_folder(key_type).join("private").join(OWN_KEY_FILE)
    }

    /// Re-reads the trusted, issuers and CRL folders.
    pub fn reload(&self) -> Result<(), CryptoError> {
        let trusted = load_certificates(&self.trusted_certs_dir())?;
        let issuers = load_certificates(&self.issuers_certs_dir())?;
        let mut crls = read_crls(&self.crl_dir(true))?;
        crls.extend(read_crls(&self.crl_dir(false))?);
        let crls = crls.into_iter().map(|(_, _, crl)| crl).collect();
        *self.store.write() = Store {
            trusted,
            issuers,
            crls,
        };
        Ok(())
    }

    /// Loads the own certificate and private key, or creates a self-signed RSA certificate
    /// (SHA-256, SAN = application URI + DNS names + IP addresses, keyUsage digitalSignature,
    /// nonRepudiation, keyEncipherment, dataEncipherment, keyCertSign, extKeyUsage serverAuth +
    /// clientAuth) when none exists.
    pub fn ensure_own_certificate(
        &self,
        params: &OwnCertificateParams,
    ) -> Result<(Certificate, PrivateKey), CryptoError> {
        self.ensure_own_certificate_for(params, KeyType::Rsa)
    }

    /// Same as [`ensure_own_certificate`](Self::ensure_own_certificate) for a key type: the
    /// PKI holds one own certificate per key type (RSA, ECC P-256, ECC P-384), in the folders
    /// given by [`own_certificate_path_for`](Self::own_certificate_path_for). A created ECC
    /// certificate is signed with ECDSA-SHA256 (P-256) or ECDSA-SHA384 (P-384) and has the
    /// keyUsage digitalSignature, nonRepudiation, keyAgreement, keyCertSign.
    ///
    /// A loaded certificate whose key is not of `key_type` is refused.
    pub fn ensure_own_certificate_for(
        &self,
        params: &OwnCertificateParams,
        key_type: KeyType,
    ) -> Result<(Certificate, PrivateKey), CryptoError> {
        let cert_path = self.own_certificate_path_for(key_type);
        let key_path = self.own_private_key_path_for(key_type);
        if let KeyType::Ecc(_) = key_type {
            let folder = self.own_folder(key_type);
            create_dir(&folder.join("certs"), false)?;
            create_dir(&folder.join("private"), true)?;
        }
        self.recover_own_certificate(key_type)?;
        match (cert_path.exists(), key_path.exists()) {
            (true, true) => {
                let cert_data = read_bounded(&cert_path, MAX_CERTIFICATE_SIZE * 4)?;
                let cert = parse_certificates(&cert_data).into_iter().next().ok_or_else(|| {
                    CryptoError::CertificateInvalid("own certificate cannot be parsed".into())
                })?;
                let key_data = zeroize::Zeroizing::new(read_bounded(&key_path, 64 * 1024)?);
                let key = PrivateKey::from_pem(&key_data).or_else(|_| PrivateKey::from_der(&key_data))?;
                if !key.matches_certificate(&cert) {
                    return Err(CryptoError::InvalidKey(
                        "own private key does not match own certificate",
                    ));
                }
                if cert.key_type() != Some(key_type) {
                    return Err(CryptoError::InvalidKey(
                        "own certificate is not of the requested key type",
                    ));
                }
                if cert.application_uri() != Some(params.application_uri.as_str()) {
                    tracing::warn!(
                        expected = %params.application_uri,
                        "own certificate application URI does not match the configuration"
                    );
                }
                if !cert.is_valid_at(SystemTime::now()) {
                    tracing::warn!("own certificate is expired or not yet valid");
                }
                Ok((cert, key))
            }
            (false, false) => {
                let (cert, key) = create_self_signed_certificate_for(params, key_type)?;
                write_file(&key_path, key.to_pem().as_bytes(), true)?;
                write_file(&cert_path, cert.as_der(), false)?;
                Ok((cert, key))
            }
            _ => Err(CryptoError::InvalidArgument(
                "own certificate or private key is missing (refusing to overwrite the other)",
            )),
        }
    }

    /// Loads or creates one own certificate for each key type needed by `policies` (RSA for
    /// the RSA policies, one per curve for the ECC policies; nothing for `None`), in the order
    /// of their first appearance. Pick the one of a policy with
    /// [`SecurityPolicy::check_certificate`] / [`Certificate::key_type`].
    pub fn ensure_own_certificates(
        &self,
        params: &OwnCertificateParams,
        policies: &[SecurityPolicy],
    ) -> Result<Vec<(Certificate, PrivateKey)>, CryptoError> {
        let mut types: Vec<KeyType> = Vec::new();
        for kt in policies.iter().filter_map(SecurityPolicy::key_type) {
            if !types.contains(&kt) {
                types.push(kt);
            }
        }
        types
            .into_iter()
            .map(|kt| self.ensure_own_certificate_for(params, kt))
            .collect()
    }

    /// True when the certificate is in the trust list.
    pub fn is_trusted(&self, cert: &Certificate) -> bool {
        self.store.read().is_trusted(cert)
    }

    /// Verifies a peer certificate (OPC 10000-4 §6.1.3): chain building, signatures, security
    /// policy, trust list, validity period, host name, application URI, key usage and
    /// revocation, in that order.
    ///
    /// Untrusted certificates are copied to `rejected/<thumbprint>.der` unless
    /// [`PkiOptions::auto_accept_unknown`] is set, in which case they are trusted.
    pub fn verify(&self, cert: &Certificate, ctx: &VerifyContext) -> Result<(), CryptoError> {
        let built = {
            let store = self.store.read();
            self.build_chain(&store, cert, ctx)
                .map(|chain| (store.trusts_one_of(&chain), chain))
        };
        let (trusted, chain) = match built {
            Ok(r) => r,
            Err(e) => {
                if matches!(e, CryptoError::CertificateChainIncomplete) {
                    self.store_rejected(cert);
                }
                return Err(e);
            }
        };
        if !trusted && !self.options.auto_accept_unknown {
            self.store_rejected(cert);
            return Err(CryptoError::CertificateUntrusted);
        }
        self.check_chain(&self.store.read(), cert, &chain, ctx)?;
        if !trusted {
            // only once everything else is right: the certificate stays trusted
            tracing::warn!(thumbprint = %cert.thumbprint_hex(), "auto-accepting unknown certificate");
            self.trust(cert)?;
        }
        Ok(())
    }

    /// [`verify`](Self::verify) against another trust list, without side effect.
    pub(crate) fn verify_in(
        &self,
        store: &Store,
        cert: &Certificate,
        ctx: &VerifyContext,
    ) -> Result<(), CryptoError> {
        let chain = self.build_chain(store, cert, ctx)?;
        if !store.trusts_one_of(&chain) {
            return Err(CryptoError::CertificateUntrusted);
        }
        self.check_chain(store, cert, &chain, ctx)
    }

    /// Everything but the construction of the chain and the trust list.
    fn check_chain(
        &self,
        store: &Store,
        cert: &Certificate,
        chain: &[Certificate],
        ctx: &VerifyContext,
    ) -> Result<(), CryptoError> {
        let now = ctx.now.unwrap_or_else(SystemTime::now);
        // validity period
        for (i, c) in chain.iter().enumerate() {
            if !c.is_valid_at(now) {
                return Err(if i == 0 {
                    CryptoError::CertificateTimeInvalid
                } else {
                    CryptoError::CertificateIssuerTimeInvalid
                });
            }
        }
        if let Some(host) = &ctx.host_name
            && !host_matches(cert, host)
        {
            return Err(CryptoError::CertificateHostNameInvalid);
        }
        if let Some(uri) = &ctx.application_uri
            && cert.application_uri() != Some(uri.as_str())
        {
            return Err(CryptoError::CertificateUriInvalid);
        }
        check_usage(chain, ctx)?;
        self.check_revocation(store, chain)
    }

    pub(crate) fn build_chain(
        &self,
        store: &Store,
        cert: &Certificate,
        ctx: &VerifyContext,
    ) -> Result<Vec<Certificate>, CryptoError> {
        check_signature_algorithm(cert.signature_algorithm_oid())?;
        if let Some(curve) = ctx.security_policy.and_then(|p| p.ecc_curve()) {
            if cert.ecc_curve() != Some(curve) {
                return Err(CryptoError::CertificatePolicyCheckFailed(
                    "certificate key is not on the curve of the security policy",
                ));
            }
        } else if let Some(policy) = ctx.security_policy.filter(|p| !p.is_none()) {
            if !cert.is_rsa() {
                return Err(CryptoError::CertificatePolicyCheckFailed(
                    "certificate key is not RSA",
                ));
            }
            let (min, max) = policy.min_max_key_bits();
            if cert.key_bits() < min || cert.key_bits() > max {
                return Err(CryptoError::CertificatePolicyCheckFailed(
                    "certificate key size not allowed by the security policy",
                ));
            }
        }
        let mut chain = vec![cert.clone()];
        loop {
            let Some(current) = chain.last() else {
                return Err(CryptoError::CertificateChainIncomplete);
            };
            if current.is_self_signed() {
                break;
            }
            if current.issuer_raw() == current.subject_raw() {
                // claims to be self-signed but its signature does not verify
                return Err(CryptoError::CertificateInvalid(
                    "self-signed certificate signature does not verify".into(),
                ));
            }
            if chain.len() >= self.options.max_chain_length {
                return Err(CryptoError::CertificateChainIncomplete);
            }
            let mut name_matched = false;
            let mut found = None;
            for cand in ctx.chain.iter().chain(&store.trusted).chain(&store.issuers) {
                if cand.subject_raw() != current.issuer_raw() {
                    continue;
                }
                name_matched = true;
                if current.is_signed_by(cand).is_ok() {
                    found = Some(cand.clone());
                    break;
                }
            }
            match found {
                Some(issuer) => {
                    if chain.iter().any(|c| c.thumbprint() == issuer.thumbprint()) {
                        return Err(CryptoError::CertificateChainIncomplete);
                    }
                    check_signature_algorithm(issuer.signature_algorithm_oid())?;
                    chain.push(issuer);
                }
                None if name_matched => {
                    return Err(CryptoError::CertificateInvalid(
                        "certificate signature does not verify with its issuer".into(),
                    ));
                }
                None => return Err(CryptoError::CertificateChainIncomplete),
            }
        }
        Ok(chain)
    }

    fn check_revocation(&self, store: &Store, chain: &[Certificate]) -> Result<(), CryptoError> {
        for (i, pair) in chain.windows(2).enumerate() {
            let (Some(subject), Some(issuer)) = (pair.first(), pair.get(1)) else {
                continue;
            };
            let crls: Vec<&Crl> = store
                .crls
                .iter()
                .filter(|crl| crl.issuer_raw == issuer.subject_raw() && crl.is_signed_by(issuer))
                .collect();
            if crls.is_empty() {
                if self.options.ignore_missing_crl {
                    continue;
                }
                return Err(if i == 0 {
                    CryptoError::CertificateRevocationUnknown
                } else {
                    CryptoError::CertificateIssuerRevocationUnknown
                });
            }
            let revoked = crls
                .iter()
                .any(|crl| crl.revoked_serials.iter().any(|s| s == subject.serial_number()));
            if revoked {
                return Err(if i == 0 {
                    CryptoError::CertificateRevoked
                } else {
                    CryptoError::CertificateIssuerRevoked
                });
            }
        }
        Ok(())
    }

    fn store_rejected(&self, cert: &Certificate) {
        let dir = self.rejected_dir();
        let path = dir.join(format!("{}.der", cert.thumbprint_hex()));
        if path.exists() {
            return;
        }
        let max = self.options.max_rejected_certificates;
        let stored = fs::read_dir(&dir).map_or(0, |entries| entries.take(max).count());
        if stored >= max {
            tracing::debug!(max, "rejected folder full: certificate not stored");
            return;
        }
        if let Err(e) = write_file(&path, cert.as_der(), false) {
            tracing::warn!(error = %e, "cannot store rejected certificate");
        }
    }

    fn remove_matching(dir: &Path, cert: &Certificate) -> Result<(), CryptoError> {
        let thumb = cert.thumbprint();
        for path in list_files(dir)? {
            let Ok(data) = read_bounded(&path, MAX_CERTIFICATE_SIZE * 4) else {
                continue;
            };
            if parse_certificates(&data).iter().any(|c| c.thumbprint() == thumb) {
                fs::remove_file(&path).map_err(|e| CryptoError::io(&path, e))?;
            }
        }
        Ok(())
    }

    /// Trusts a certificate: writes it to `trusted/certs/<thumbprint>.der` and removes it from
    /// `rejected/`.
    pub fn trust(&self, cert: &Certificate) -> Result<(), CryptoError> {
        let mut store = self.store.write();
        let path = self
            .trusted_certs_dir()
            .join(format!("{}.der", cert.thumbprint_hex()));
        write_file(&path, cert.as_der(), false)?;
        Self::remove_matching(&self.rejected_dir(), cert)?;
        if !store.is_trusted(cert) {
            store.trusted.push(cert.clone());
        }
        Ok(())
    }

    /// Rejects a certificate: removes it from `trusted/certs` and writes it to
    /// `rejected/<thumbprint>.der`.
    pub fn reject(&self, cert: &Certificate) -> Result<(), CryptoError> {
        let mut store = self.store.write();
        Self::remove_matching(&self.trusted_certs_dir(), cert)?;
        let path = self.rejected_dir().join(format!("{}.der", cert.thumbprint_hex()));
        write_file(&path, cert.as_der(), false)?;
        let thumb = cert.thumbprint();
        store.trusted.retain(|c| c.thumbprint() != thumb);
        Ok(())
    }

    /// Adds a CA certificate to `issuers/certs` (used to build chains, not trusted).
    pub fn add_issuer(&self, cert: &Certificate) -> Result<(), CryptoError> {
        let mut store = self.store.write();
        let path = self
            .issuers_certs_dir()
            .join(format!("{}.der", cert.thumbprint_hex()));
        write_file(&path, cert.as_der(), false)?;
        let thumb = cert.thumbprint();
        if !store.issuers.iter().any(|c| c.thumbprint() == thumb) {
            store.issuers.push(cert.clone());
        }
        Ok(())
    }

    /// Adds a DER encoded CRL to `trusted/crl` (`trusted = true`) or `issuers/crl`.
    pub fn add_revocation_list(&self, der: &[u8], trusted: bool) -> Result<(), CryptoError> {
        let crl = Crl::from_der(der)?;
        let mut store = self.store.write();
        let name = format!(
            "{}.crl",
            crate::certificate::hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der).as_ref())
        );
        write_file(&self.crl_dir(trusted).join(name), der, false)?;
        store.crls.push(crl);
        Ok(())
    }

    /// Certificates currently in `rejected/`.
    pub fn rejected_certificates(&self) -> Result<Vec<Certificate>, CryptoError> {
        load_certificates(&self.rejected_dir())
    }

    /// Certificates currently trusted (in memory).
    pub fn trusted_certificates(&self) -> Vec<Certificate> {
        self.store.read().trusted.clone()
    }
}

fn check_usage(chain: &[Certificate], ctx: &VerifyContext) -> Result<(), CryptoError> {
    let Some((leaf, issuers)) = chain.split_first() else {
        return Ok(());
    };
    if let Some(ku) = leaf.key_usage() {
        if !ku.digital_signature {
            return Err(CryptoError::CertificateUseNotAllowed("digitalSignature missing"));
        }
        // ECC keys do not encipher (their channels use ECDH): only RSA policies need it
        if ctx.security_policy.is_some_and(|p| p.has_asymmetric_encryption())
            && !(ku.key_encipherment || ku.data_encipherment)
        {
            return Err(CryptoError::CertificateUseNotAllowed(
                "keyEncipherment / dataEncipherment missing",
            ));
        }
    }
    if let (Some(eku), Some(usage)) = (leaf.extended_key_usage(), ctx.usage) {
        let ok = eku.any
            || match usage {
                CertificateUsage::Server => eku.server_auth,
                CertificateUsage::Client => eku.client_auth,
            };
        if !ok {
            return Err(CryptoError::CertificateUseNotAllowed(
                "extKeyUsage does not allow this use",
            ));
        }
    }
    for (below, ca) in issuers.iter().enumerate() {
        // self-signed application certificates have cA and keyCertSign, for their own signature:
        // trusting one does not trust what its owner would sign for other applications
        if !ca.is_ca() || ca.is_application() {
            return Err(CryptoError::CertificateIssuerUseNotAllowed("issuer is not a CA"));
        }
        if ca
            .path_length()
            .is_some_and(|max| usize::try_from(max).is_ok_and(|max| below > max))
        {
            return Err(CryptoError::CertificateIssuerUseNotAllowed(
                "chain longer than the pathLenConstraint of a CA",
            ));
        }
        if ca.key_usage().is_some_and(|ku| !ku.key_cert_sign) {
            return Err(CryptoError::CertificateIssuerUseNotAllowed("keyCertSign missing"));
        }
    }
    Ok(())
}

/// The key for `rcgen`, with the signature algorithm of its type.
pub(crate) fn rcgen_key_pair(key: &PrivateKey) -> Result<rcgen::KeyPair, CryptoError> {
    let pkcs8 = key.to_pkcs8_der();
    let der = rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_slice());
    let sign_algo = match key.key_type() {
        KeyType::Rsa => &rcgen::PKCS_RSA_SHA256,
        KeyType::Ecc(EccCurve::NistP256) => &rcgen::PKCS_ECDSA_P256_SHA256,
        KeyType::Ecc(EccCurve::NistP384) => &rcgen::PKCS_ECDSA_P384_SHA384,
    };
    rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&der, sign_algo).map_err(rcgen_err)
}

pub(crate) fn rcgen_err(e: rcgen::Error) -> CryptoError {
    CryptoError::CertificateGeneration(e.to_string())
}

/// The SAN of an application instance certificate.
pub(crate) fn subject_alt_names(
    application_uri: &str,
    dns_names: &[String],
    ip_addresses: &[IpAddr],
) -> Result<Vec<SanType>, CryptoError> {
    let ia5 = |s: &str| Ia5String::try_from(s.to_owned()).map_err(rcgen_err);
    let mut sans = vec![SanType::URI(ia5(application_uri)?)];
    for dns in dns_names {
        sans.push(SanType::DnsName(ia5(dns)?));
    }
    sans.extend(ip_addresses.iter().map(|ip| SanType::IpAddress(*ip)));
    Ok(sans)
}

/// keyUsage of an application instance certificate (OPC 10000-6 §6.2.2), without keyCertSign.
pub(crate) fn key_usages(key_type: KeyType) -> Vec<KeyUsagePurpose> {
    let mut usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::ContentCommitment,
    ];
    match key_type {
        KeyType::Rsa => usages.extend([
            KeyUsagePurpose::KeyEncipherment,
            KeyUsagePurpose::DataEncipherment,
        ]),
        KeyType::Ecc(_) => usages.push(KeyUsagePurpose::KeyAgreement),
    }
    usages
}

/// extKeyUsage of an application instance certificate.
pub(crate) const EXTENDED_KEY_USAGES: [ExtendedKeyUsagePurpose; 2] = [
    ExtendedKeyUsagePurpose::ServerAuth,
    ExtendedKeyUsagePurpose::ClientAuth,
];

/// Creates a self-signed application instance certificate and its RSA private key
/// (OPC 10000-6 §6.2.2).
pub fn create_self_signed_certificate(
    params: &OwnCertificateParams,
) -> Result<(Certificate, PrivateKey), CryptoError> {
    create_self_signed_certificate_for(params, KeyType::Rsa)
}

/// Creates a self-signed application instance certificate and its private key of the given
/// type: RSA (`params.key_bits`, SHA-256) or ECDSA on a curve (ECDSA-SHA256 for P-256,
/// ECDSA-SHA384 for P-384; keyUsage digitalSignature, nonRepudiation, keyAgreement,
/// keyCertSign as node-opcua does).
pub fn create_self_signed_certificate_for(
    params: &OwnCertificateParams,
    key_type: KeyType,
) -> Result<(Certificate, PrivateKey), CryptoError> {
    if key_type == KeyType::Rsa && !matches!(params.key_bits, 2048 | 3072 | 4096) {
        return Err(CryptoError::InvalidArgument(
            "key size must be 2048, 3072 or 4096",
        ));
    }
    if params.validity_days == 0 {
        return Err(CryptoError::InvalidArgument("validity must be at least one day"));
    }
    if params.application_uri.is_empty() {
        return Err(CryptoError::InvalidArgument("application URI is empty"));
    }
    let key = PrivateKey::generate_for(key_type, params.key_bits)?;
    let key_pair = rcgen_key_pair(&key)?;

    let mut cp = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, params.application_name.as_str());
    if let Some(org) = &params.organization {
        dn.push(DnType::OrganizationName, org.as_str());
    }
    cp.distinguished_name = dn;
    cp.subject_alt_names =
        subject_alt_names(&params.application_uri, &params.dns_names, &params.ip_addresses)?;
    let now = SystemTime::now();
    let start = now.checked_sub(Duration::from_secs(3600)).unwrap_or(now);
    let end = now
        .checked_add(Duration::from_secs(u64::from(params.validity_days) * 86_400))
        .ok_or(CryptoError::InvalidArgument("validity too long"))?;
    cp.not_before = time::OffsetDateTime::from(start);
    cp.not_after = time::OffsetDateTime::from(end);
    let mut serial = random_bytes(16);
    if let Some(first) = serial.first_mut() {
        // positive, non-zero leading byte
        *first = (*first & 0x7f) | 0x01;
    }
    cp.serial_number = Some(SerialNumber::from_slice(&serial));
    // Not a CA: with another stack, whoever trusts this certificate would trust the certificates its
    // owner signs. keyCertSign is for its own signature.
    cp.is_ca = IsCa::ExplicitNoCa;
    cp.key_usages = key_usages(key_type);
    cp.key_usages.push(KeyUsagePurpose::KeyCertSign);
    cp.extended_key_usages = EXTENDED_KEY_USAGES.to_vec();
    let generated = cp.self_signed(&key_pair).map_err(rcgen_err)?;
    let cert = Certificate::from_der(generated.der())?;
    if !key.matches_certificate(&cert) {
        return Err(CryptoError::CertificateGeneration(
            "generated certificate does not match its key".into(),
        ));
    }
    Ok((cert, key))
}
