//! The trust list as a whole: read, checked and replaced (push certificate management,
//! OPC 10000-12 §7.8.2).

use std::fs;
use std::path::{Path, PathBuf};

use crate::certificate::{MAX_CERTIFICATE_SIZE, hex};
use crate::pki::{
    Crl, MAX_CRL_SIZE, Store, list_files, parse_certificates, read_bounded, read_crls, write_file,
};
use crate::{Certificate, CertificateManager, CryptoError, VerifyContext};

/// Trusted and issuer certificates, with their CRLs (DER).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustListContent {
    /// `trusted/certs`.
    pub trusted_certificates: Vec<Certificate>,
    /// `trusted/crl`.
    pub trusted_crls: Vec<Vec<u8>>,
    /// `issuers/certs`.
    pub issuer_certificates: Vec<Certificate>,
    /// `issuers/crl`.
    pub issuer_crls: Vec<Vec<u8>>,
}

impl TrustListContent {
    fn store(&self) -> Result<Store, CryptoError> {
        Ok(Store {
            trusted: self.trusted_certificates.clone(),
            issuers: self.issuer_certificates.clone(),
            crls: self
                .trusted_crls
                .iter()
                .chain(&self.issuer_crls)
                .map(|der| Crl::from_der(der))
                .collect::<Result<_, _>>()?,
        })
    }

    fn certificates(&self) -> impl Iterator<Item = &Certificate> {
        self.trusted_certificates.iter().chain(&self.issuer_certificates)
    }
}

/// A change of the PKI folders, and how to undo it.
enum Change {
    Write { path: PathBuf, data: Vec<u8> },
    Remove { path: PathBuf },
}

impl Change {
    /// Makes the change; returns the previous content of the file.
    fn apply(&self) -> Result<Option<Vec<u8>>, CryptoError> {
        let (Self::Write { path, .. } | Self::Remove { path }) = self;
        let previous = match path.exists() {
            true => Some(read_bounded(path, MAX_CRL_SIZE.max(MAX_CERTIFICATE_SIZE * 4))?),
            false => None,
        };
        match self {
            Self::Write { path, data } => write_file(path, data, false)?,
            Self::Remove { path } => fs::remove_file(path).map_err(|e| CryptoError::io(path, e))?,
        }
        Ok(previous)
    }

    fn undo(&self, previous: Option<Vec<u8>>) {
        let (Self::Write { path, .. } | Self::Remove { path }) = self;
        let result = match previous {
            Some(data) => write_file(path, &data, false),
            None => fs::remove_file(path).map_err(|e| CryptoError::io(path, e)),
        };
        if let Err(e) = result {
            tracing::error!(error = %e, "trust list change not undone");
        }
    }
}

/// Certificates of the files of a folder.
fn certificate_files(dir: &Path) -> Result<Vec<(PathBuf, Vec<Certificate>)>, CryptoError> {
    let mut out = Vec::new();
    for path in list_files(dir)? {
        match read_bounded(&path, MAX_CERTIFICATE_SIZE * 4) {
            Ok(data) => {
                let certificates = parse_certificates(&data);
                out.push((path, certificates));
            }
            Err(e) => tracing::warn!(path = %path.display(), error = %e, "ignoring certificate file"),
        }
    }
    Ok(out)
}

/// What makes the certificates of `dir` be `wanted`: (files to write, files to remove).
fn certificate_changes(
    dir: &Path,
    wanted: &[Certificate],
) -> Result<(Vec<Change>, Vec<Change>), CryptoError> {
    let is_wanted = |c: &Certificate| wanted.iter().any(|w| w == c);
    let mut kept: Vec<Certificate> = Vec::new();
    let mut remove: Vec<PathBuf> = Vec::new();
    for (path, certificates) in certificate_files(dir)? {
        if certificates.iter().all(is_wanted) {
            kept.extend(certificates);
        } else {
            remove.push(path);
        }
    }
    let mut write = Vec::new();
    for c in wanted {
        if !kept.contains(c) {
            kept.push(c.clone());
            write.push((dir.join(format!("{}.der", c.thumbprint_hex())), c.to_der()));
        }
    }
    remove.retain(|p| !write.iter().any(|(w, _)| w == p));
    Ok(changes(write, remove))
}

fn crl_changes(dir: &Path, wanted: &[Vec<u8>]) -> Result<(Vec<Change>, Vec<Change>), CryptoError> {
    let mut kept: Vec<Vec<u8>> = Vec::new();
    let mut remove = Vec::new();
    for (path, der, _) in read_crls(dir)? {
        if wanted.contains(&der) {
            kept.push(der);
        } else {
            remove.push(path);
        }
    }
    let mut write = Vec::new();
    for der in wanted {
        if !kept.contains(der) {
            kept.push(der.clone());
            write.push((dir.join(crl_file_name(der)), der.clone()));
        }
    }
    remove.retain(|p| !write.iter().any(|(w, _)| w == p));
    Ok(changes(write, remove))
}

fn changes(write: Vec<(PathBuf, Vec<u8>)>, remove: Vec<PathBuf>) -> (Vec<Change>, Vec<Change>) {
    (
        write
            .into_iter()
            .map(|(path, data)| Change::Write { path, data })
            .collect(),
        remove.into_iter().map(|path| Change::Remove { path }).collect(),
    )
}

/// `<SHA-256 of the DER encoding>.crl`.
pub(crate) fn crl_file_name(der: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der);
    format!("{}.crl", hex(digest.as_ref()))
}

impl CertificateManager {
    /// The trust list, read from the PKI folders.
    pub fn trust_list(&self) -> Result<TrustListContent, CryptoError> {
        let certificates = |dir: &Path| {
            let files = certificate_files(dir)?;
            let mut out: Vec<Certificate> = Vec::new();
            for c in files.into_iter().flat_map(|(_, c)| c) {
                if !out.contains(&c) {
                    out.push(c);
                }
            }
            Ok::<_, CryptoError>(out)
        };
        let crls = |trusted| {
            let files = read_crls(&self.crl_dir(trusted))?;
            Ok::<_, CryptoError>(files.into_iter().map(|(_, der, _)| der).collect())
        };
        Ok(TrustListContent {
            trusted_certificates: certificates(&self.trusted_certs_dir())?,
            trusted_crls: crls(true)?,
            issuer_certificates: certificates(&self.issuers_certs_dir())?,
            issuer_crls: crls(false)?,
        })
    }

    /// Checks a trust list before it is used (OPC 10000-12 §7.8.2.5): the signature of every
    /// certificate verifies with an accepted algorithm, up to a self-signed one; the issuer
    /// certificates are CAs; the CRLs can be parsed. The errors that OPC 10000-4 calls
    /// suppressible (validity period, missing CRL) are ignored: they are checked when a
    /// certificate is used.
    pub fn check_trust_list(&self, content: &TrustListContent) -> Result<(), CryptoError> {
        let store = content.store()?;
        for c in content.certificates() {
            self.build_chain(&store, c, &VerifyContext::default())?;
        }
        for c in &content.issuer_certificates {
            if !c.is_ca() || c.key_usage().is_some_and(|k| !k.key_cert_sign) {
                return Err(CryptoError::CertificateIssuerUseNotAllowed("issuer is not a CA"));
            }
        }
        Ok(())
    }

    /// [`verify`](Self::verify) as if `content` were the trust list, without side effect
    /// ([`auto_accept_unknown`](crate::PkiOptions::auto_accept_unknown) is ignored and nothing is
    /// written to `rejected/`).
    pub fn verify_with(
        &self,
        content: &TrustListContent,
        cert: &Certificate,
        ctx: &VerifyContext,
    ) -> Result<(), CryptoError> {
        self.verify_in(&content.store()?, cert, ctx)
    }

    /// `content` without the certificate of this thumbprint, in the trusted or in the issuer
    /// certificates; the CRLs of a removed CA are removed with it. `InvalidArgument` when it is
    /// not in the list, `CertificateChainIncomplete` when it is needed to verify another
    /// certificate of the list.
    pub fn trust_list_without(
        &self,
        content: &TrustListContent,
        thumbprint: &[u8; 20],
        trusted: bool,
    ) -> Result<TrustListContent, CryptoError> {
        let mut new = content.clone();
        let (certificates, crls) = if trusted {
            (&mut new.trusted_certificates, &mut new.trusted_crls)
        } else {
            (&mut new.issuer_certificates, &mut new.issuer_crls)
        };
        let removed = certificates
            .iter()
            .find(|c| c.thumbprint() == *thumbprint)
            .cloned()
            .ok_or(CryptoError::InvalidArgument("certificate not found"))?;
        certificates.retain(|c| *c != removed);
        crls.retain(|der| {
            !Crl::from_der(der)
                .is_ok_and(|crl| crl.issuer_raw == removed.subject_raw() && crl.is_signed_by(&removed))
        });
        let (before, after) = (content.store()?, new.store()?);
        let complete = |store: &Store, c: &Certificate| {
            let chain = self.build_chain(store, c, &VerifyContext::default());
            !matches!(chain, Err(CryptoError::CertificateChainIncomplete))
        };
        if new
            .certificates()
            .any(|c| complete(&before, c) && !complete(&after, c))
        {
            return Err(CryptoError::CertificateChainIncomplete);
        }
        Ok(new)
    }

    /// Replaces the trust list, on disk and in memory. The files of the certificates kept are not
    /// touched, the others are written atomically one by one, additions first; on error, the
    /// changes already made are undone. A crash in between leaves the certificates to remove, never
    /// a trust list without those to keep.
    ///
    /// Call [`check_trust_list`](Self::check_trust_list) first.
    pub fn replace_trust_list(&self, content: &TrustListContent) -> Result<(), CryptoError> {
        let _update = self.update.lock();
        let trusted_crls = crl_changes(&self.crl_dir(true), &content.trusted_crls)?;
        let issuer_crls = crl_changes(&self.crl_dir(false), &content.issuer_crls)?;
        let trusted = certificate_changes(&self.trusted_certs_dir(), &content.trusted_certificates)?;
        let issuers = certificate_changes(&self.issuers_certs_dir(), &content.issuer_certificates)?;
        // a revocation takes effect before anything else, and lasts until its CA is removed
        let ordered = [
            trusted_crls.0,
            issuer_crls.0,
            issuers.0,
            trusted.0,
            trusted.1,
            issuers.1,
            trusted_crls.1,
            issuer_crls.1,
        ];
        let mut done: Vec<(Change, Option<Vec<u8>>)> = Vec::new();
        for change in ordered.into_iter().flatten() {
            match change.apply() {
                Ok(previous) => done.push((change, previous)),
                Err(e) => {
                    for (change, previous) in done.into_iter().rev() {
                        change.undo(previous);
                    }
                    let _ = self.reload();
                    return Err(e);
                }
            }
        }
        self.forget_rejected(&content.trusted_certificates);
        self.reload()
    }

    /// Removes from `rejected/` the certificates that are now trusted.
    fn forget_rejected(&self, trusted: &[Certificate]) {
        for (path, certificates) in certificate_files(&self.rejected_dir()).unwrap_or_default() {
            if !certificates.is_empty() && certificates.iter().all(|c| trusted.contains(c)) {
                let _ = fs::remove_file(path);
            }
        }
    }

    /// The certificates of `rejected/`, the last ones first, as long as their DER encodings take at
    /// most `max_bytes` together.
    pub fn latest_rejected(&self, max_bytes: usize) -> Result<Vec<Certificate>, CryptoError> {
        let mut files: Vec<_> = list_files(&self.rejected_dir())?
            .into_iter()
            .map(|p| (fs::metadata(&p).and_then(|m| m.modified()).ok(), p))
            .collect();
        files.sort_by(|a, b| b.cmp(a));
        let mut left = max_bytes;
        let mut out = Vec::new();
        for (_, path) in files {
            let Ok(data) = read_bounded(&path, MAX_CERTIFICATE_SIZE * 4) else {
                continue;
            };
            for c in parse_certificates(&data) {
                match left.checked_sub(c.as_der().len()) {
                    Some(l) => left = l,
                    None => return Ok(out),
                }
                out.push(c);
            }
        }
        Ok(out)
    }
}
