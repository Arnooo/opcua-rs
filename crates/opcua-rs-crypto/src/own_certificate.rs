//! Replacement of the own certificates (push certificate management): atomic installation of a
//! certificate and its key, and the new key waiting for its certificate.

use std::fs;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::pki::{create_dir, parse_certificates, read_bounded, write_file};
use crate::{Certificate, CertificateManager, CryptoError, KeyType, MAX_CERTIFICATE_SIZE, PrivateKey};

const MAX_KEY_FILE: usize = 64 * 1024;
const PENDING_KEY_FILE: &str = "pending_private_key.pem";

/// `certificate.der` → `certificate.der.new`.
fn new_file(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".new");
    path.with_file_name(name)
}

fn read_key(path: &Path) -> Result<PrivateKey, CryptoError> {
    let data = Zeroizing::new(read_bounded(path, MAX_KEY_FILE)?);
    PrivateKey::from_pem(&data).or_else(|_| PrivateKey::from_der(&data))
}

fn read_certificate(path: &Path) -> Option<Certificate> {
    let data = read_bounded(path, MAX_CERTIFICATE_SIZE * 4).ok()?;
    parse_certificates(&data).into_iter().next()
}

fn rename(from: &Path, to: &Path) -> Result<(), CryptoError> {
    fs::rename(from, to).map_err(|e| CryptoError::io(to, e))?;
    // the rename itself must survive a power failure
    #[cfg(unix)]
    if let Some(dir) = to.parent()
        && let Ok(dir) = fs::File::open(dir)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn remove(path: &Path) -> Result<(), CryptoError> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(CryptoError::io(path, e)),
        _ => Ok(()),
    }
}

impl CertificateManager {
    fn pending_key_path(&self, key_type: KeyType) -> PathBuf {
        self.own_private_key_path_for(key_type)
            .with_file_name(PENDING_KEY_FILE)
    }

    /// Replaces the own certificate of the type of `key`, and its private key.
    ///
    /// Both files are written completely next to the current ones, then renamed, the key first.
    /// After a crash between the two renames, [`ensure_own_certificate_for`](Self::ensure_own_certificate_for)
    /// finishes the replacement: the server never starts with a key and a certificate that do
    /// not match.
    pub fn install_own_certificate(&self, cert: &Certificate, key: &PrivateKey) -> Result<(), CryptoError> {
        if !key.matches_certificate(cert) {
            return Err(CryptoError::InvalidKey(
                "private key does not match the certificate",
            ));
        }
        let _update = self.update.lock();
        let cert_path = self.own_certificate_path_for(key.key_type());
        let key_path = self.own_private_key_path_for(key.key_type());
        for (path, private) in [(&cert_path, false), (&key_path, true)] {
            if let Some(dir) = path.parent() {
                create_dir(dir, private)?;
            }
        }
        let (new_cert, new_key) = (new_file(&cert_path), new_file(&key_path));
        write_file(&new_cert, cert.as_der(), false)?;
        if !read_key(&key_path).is_ok_and(|k| k.matches_certificate(cert)) {
            write_file(&new_key, key.to_pem().as_bytes(), true)?;
            rename(&new_key, &key_path)?;
        }
        rename(&new_cert, &cert_path)
    }

    /// Finishes (or forgets) an interrupted [`install_own_certificate`](Self::install_own_certificate).
    pub(crate) fn recover_own_certificate(&self, key_type: KeyType) -> Result<(), CryptoError> {
        let cert_path = self.own_certificate_path_for(key_type);
        let key_path = self.own_private_key_path_for(key_type);
        let (new_cert, new_key) = (new_file(&cert_path), new_file(&key_path));
        if new_cert.exists() {
            let key = read_key(&key_path).ok();
            let matches = |c: Option<Certificate>| {
                c.zip(key.as_ref())
                    .is_some_and(|(c, k)| k.matches_certificate(&c))
            };
            if !matches(read_certificate(&cert_path)) && matches(read_certificate(&new_cert)) {
                tracing::warn!("finishing an interrupted replacement of the own certificate");
                rename(&new_cert, &cert_path)?;
            }
        }
        remove(&new_cert)?;
        remove(&new_key)
    }

    /// The key generated for a signing request and not used yet by a certificate.
    pub fn pending_key(&self, key_type: KeyType) -> Result<Option<PrivateKey>, CryptoError> {
        let path = self.pending_key_path(key_type);
        if path.exists() {
            read_key(&path).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Keeps the key of a signing request until its certificate arrives, replacing the previous
    /// one of the same type. The file is as protected as the current private key.
    pub fn store_pending_key(&self, key: &PrivateKey) -> Result<(), CryptoError> {
        let path = self.pending_key_path(key.key_type());
        if let Some(dir) = path.parent() {
            create_dir(dir, true)?;
        }
        write_file(&path, key.to_pem().as_bytes(), true)
    }

    /// Deletes the pending key.
    pub fn clear_pending_key(&self, key_type: KeyType) -> Result<(), CryptoError> {
        remove(&self.pending_key_path(key_type))
    }
}
