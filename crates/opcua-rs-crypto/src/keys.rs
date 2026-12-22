//! RSA private keys.

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeyPair, KeySize, PrivateDecryptingKey};
use zeroize::Zeroizing;

use crate::encoding::{MAX_INPUT_LEN, pem_decode_all, pem_encode, pkcs8_to_pkcs1};
use crate::{Certificate, CryptoError};

/// An RSA private key (2048 to 8192 bits are accepted by the parser).
///
/// The key is held by aws-lc (which cleanses it when freed) and its PKCS#8 encoding is kept in a
/// zeroizing buffer. `Debug` never prints key material.
pub struct PrivateKey {
    signing: KeyPair,
    decrypting: PrivateDecryptingKey,
    pkcs8: Zeroizing<Vec<u8>>,
    bits: usize,
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("algorithm", &"RSA")
            .field("bits", &self.bits)
            .finish_non_exhaustive()
    }
}

impl PrivateKey {
    /// Generates a new RSA key of 2048, 3072, 4096 or 8192 bits.
    pub fn generate(bits: usize) -> Result<Self, CryptoError> {
        let size = match bits {
            2048 => KeySize::Rsa2048,
            3072 => KeySize::Rsa3072,
            4096 => KeySize::Rsa4096,
            8192 => KeySize::Rsa8192,
            _ => {
                return Err(CryptoError::InvalidArgument(
                    "RSA key size must be 2048, 3072, 4096 or 8192",
                ));
            }
        };
        let kp = KeyPair::generate(size).map_err(|_| CryptoError::Rng)?;
        let der = kp
            .as_der()
            .map_err(|_| CryptoError::InvalidKey("cannot encode generated key"))?;
        Self::from_pkcs8_der(der.as_ref())
    }

    /// Parses a PKCS#8 `PrivateKeyInfo` (unencrypted) DER encoded RSA key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, CryptoError> {
        let signing =
            KeyPair::from_pkcs8(der).map_err(|_| CryptoError::InvalidKey("invalid PKCS#8 RSA key"))?;
        let decrypting = PrivateDecryptingKey::from_pkcs8(der)
            .map_err(|_| CryptoError::InvalidKey("invalid PKCS#8 RSA key"))?;
        let bits = decrypting.key_size_bits();
        Ok(Self {
            signing,
            decrypting,
            pkcs8: Zeroizing::new(der.to_vec()),
            bits,
        })
    }

    /// Parses a PKCS#1 `RSAPrivateKey` DER encoded key.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, CryptoError> {
        let kp = KeyPair::from_der(der).map_err(|_| CryptoError::InvalidKey("invalid PKCS#1 RSA key"))?;
        let pkcs8 = kp
            .as_der()
            .map_err(|_| CryptoError::InvalidKey("cannot re-encode RSA key"))?;
        Self::from_pkcs8_der(pkcs8.as_ref())
    }

    /// Parses a DER encoded key, PKCS#8 or PKCS#1.
    pub fn from_der(der: &[u8]) -> Result<Self, CryptoError> {
        if der.len() > MAX_INPUT_LEN {
            return Err(CryptoError::InvalidKey("key too large"));
        }
        Self::from_pkcs8_der(der).or_else(|_| Self::from_pkcs1_der(der))
    }

    /// Parses a PEM encoded key: `PRIVATE KEY` (PKCS#8) or `RSA PRIVATE KEY` (PKCS#1).
    /// Encrypted PEM keys are not supported.
    pub fn from_pem(pem: &[u8]) -> Result<Self, CryptoError> {
        let blocks = pem_decode_all(pem).map_err(CryptoError::InvalidKey)?;
        for block in blocks {
            match block.label.as_str() {
                "PRIVATE KEY" => return Self::from_pkcs8_der(&block.contents),
                "RSA PRIVATE KEY" => return Self::from_pkcs1_der(&block.contents),
                "ENCRYPTED PRIVATE KEY" => {
                    return Err(CryptoError::InvalidKey(
                        "encrypted private keys are not supported",
                    ));
                }
                _ => {}
            }
        }
        Err(CryptoError::InvalidKey("no private key found in PEM"))
    }

    /// DER encoding (PKCS#8, zeroized on drop). Same as [`to_pkcs8_der`](Self::to_pkcs8_der).
    pub fn to_der(&self) -> Zeroizing<Vec<u8>> {
        self.pkcs8.clone()
    }

    /// PKCS#8 DER encoding (zeroized on drop).
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        self.pkcs8.clone()
    }

    /// PKCS#1 DER encoding (zeroized on drop).
    pub fn to_pkcs1_der(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        pkcs8_to_pkcs1(&self.pkcs8).map(|k| Zeroizing::new(k.to_vec()))
    }

    /// PKCS#8 PEM encoding (`-----BEGIN PRIVATE KEY-----`, zeroized on drop).
    pub fn to_pem(&self) -> Zeroizing<String> {
        pem_encode("PRIVATE KEY", &self.pkcs8)
    }

    /// PKCS#1 PEM encoding (`-----BEGIN RSA PRIVATE KEY-----`, zeroized on drop).
    pub fn to_pkcs1_pem(&self) -> Result<Zeroizing<String>, CryptoError> {
        let der = self.to_pkcs1_der()?;
        Ok(pem_encode("RSA PRIVATE KEY", &der))
    }

    /// Modulus size in bits.
    pub fn key_bits(&self) -> usize {
        self.bits
    }

    /// DER encoded `SubjectPublicKeyInfo` of the public key.
    pub fn public_key_der(&self) -> Result<Vec<u8>, CryptoError> {
        let pk = self.decrypting.public_key();
        pk.as_der()
            .map(|d| d.as_ref().to_vec())
            .map_err(|_| CryptoError::InvalidKey("cannot encode public key"))
    }

    /// Returns true when `cert` holds the public key of this private key.
    pub fn matches_certificate(&self, cert: &Certificate) -> bool {
        match self.public_key_der() {
            Ok(spki) => spki == cert.public_key_der(),
            Err(_) => false,
        }
    }

    pub(crate) fn signing_key(&self) -> &KeyPair {
        &self.signing
    }

    pub(crate) fn decrypting_key(&self) -> &PrivateDecryptingKey {
        &self.decrypting
    }
}
