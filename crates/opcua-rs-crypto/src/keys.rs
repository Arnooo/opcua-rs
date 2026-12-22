//! Private keys: RSA, or ECDSA on a NIST curve.

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeyPair, KeySize, PrivateDecryptingKey};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, EcdsaSigningAlgorithm,
    KeyPair as _,
};
use zeroize::Zeroizing;

use crate::encoding::{MAX_INPUT_LEN, pem_decode_all, pem_encode, pkcs8_to_pkcs1};
use crate::{Certificate, CryptoError, EccCurve, KeyType};

enum Inner {
    Rsa {
        signing: KeyPair,
        decrypting: PrivateDecryptingKey,
    },
    Ecc {
        curve: EccCurve,
        key: EcdsaKeyPair,
    },
}

/// A private key: RSA (2048 to 8192 bits are accepted by the parser) or ECDSA on NIST P-256 /
/// P-384.
///
/// The key is held by aws-lc (which cleanses it when freed) and its PKCS#8 encoding is kept in a
/// zeroizing buffer. `Debug` never prints key material.
pub struct PrivateKey {
    inner: Inner,
    pkcs8: Zeroizing<Vec<u8>>,
    bits: usize,
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let algorithm = match &self.inner {
            Inner::Rsa { .. } => "RSA",
            Inner::Ecc { .. } => "ECDSA",
        };
        f.debug_struct("PrivateKey")
            .field("algorithm", &algorithm)
            .field("bits", &self.bits)
            .finish_non_exhaustive()
    }
}

pub(crate) fn ecdsa_signing_algorithm(curve: EccCurve) -> &'static EcdsaSigningAlgorithm {
    match curve {
        EccCurve::NistP256 => &ECDSA_P256_SHA256_FIXED_SIGNING,
        EccCurve::NistP384 => &ECDSA_P384_SHA384_FIXED_SIGNING,
    }
}

const CURVES: [EccCurve; 2] = [EccCurve::NistP256, EccCurve::NistP384];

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

    /// Generates a new ECDSA key on `curve`.
    pub fn generate_ecc(curve: EccCurve) -> Result<Self, CryptoError> {
        let kp = EcdsaKeyPair::generate(ecdsa_signing_algorithm(curve)).map_err(|_| CryptoError::Rng)?;
        let doc = kp
            .to_pkcs8v1()
            .map_err(|_| CryptoError::InvalidKey("cannot encode generated key"))?;
        Self::from_pkcs8_der(doc.as_ref())
    }

    /// Generates a key of the given type (RSA keys have `rsa_bits` bits).
    pub fn generate_for(key_type: KeyType, rsa_bits: usize) -> Result<Self, CryptoError> {
        match key_type {
            KeyType::Rsa => Self::generate(rsa_bits),
            KeyType::Ecc(curve) => Self::generate_ecc(curve),
        }
    }

    fn ecc_from_der(der: &[u8]) -> Option<Self> {
        CURVES.into_iter().find_map(|curve| {
            let key = EcdsaKeyPair::from_private_key_der(ecdsa_signing_algorithm(curve), der).ok()?;
            let pkcs8 = key.to_pkcs8v1().ok()?;
            Some(Self {
                inner: Inner::Ecc { curve, key },
                pkcs8: Zeroizing::new(pkcs8.as_ref().to_vec()),
                bits: curve.bits(),
            })
        })
    }

    /// Parses a PKCS#8 `PrivateKeyInfo` (unencrypted) DER encoded RSA or EC key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, CryptoError> {
        if let (Ok(signing), Ok(decrypting)) =
            (KeyPair::from_pkcs8(der), PrivateDecryptingKey::from_pkcs8(der))
        {
            let bits = decrypting.key_size_bits();
            return Ok(Self {
                inner: Inner::Rsa { signing, decrypting },
                pkcs8: Zeroizing::new(der.to_vec()),
                bits,
            });
        }
        CURVES
            .into_iter()
            .find_map(|curve| {
                let key = EcdsaKeyPair::from_pkcs8(ecdsa_signing_algorithm(curve), der).ok()?;
                Some(Self {
                    inner: Inner::Ecc { curve, key },
                    pkcs8: Zeroizing::new(der.to_vec()),
                    bits: curve.bits(),
                })
            })
            .ok_or(CryptoError::InvalidKey("invalid PKCS#8 key"))
    }

    /// Parses a PKCS#1 `RSAPrivateKey` DER encoded key.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, CryptoError> {
        let kp = KeyPair::from_der(der).map_err(|_| CryptoError::InvalidKey("invalid PKCS#1 RSA key"))?;
        let pkcs8 = kp
            .as_der()
            .map_err(|_| CryptoError::InvalidKey("cannot re-encode RSA key"))?;
        Self::from_pkcs8_der(pkcs8.as_ref())
    }

    /// Parses a SEC1 / RFC 5915 `ECPrivateKey` DER encoded key on P-256 or P-384.
    pub fn from_sec1_der(der: &[u8]) -> Result<Self, CryptoError> {
        Self::ecc_from_der(der).ok_or(CryptoError::InvalidKey("invalid EC private key"))
    }

    /// Parses a DER encoded key: PKCS#8 (RSA or EC), PKCS#1 (RSA) or SEC1 (EC).
    pub fn from_der(der: &[u8]) -> Result<Self, CryptoError> {
        if der.len() > MAX_INPUT_LEN {
            return Err(CryptoError::InvalidKey("key too large"));
        }
        Self::from_pkcs8_der(der)
            .or_else(|_| Self::from_pkcs1_der(der))
            .or_else(|_| Self::from_sec1_der(der))
    }

    /// Parses a PEM encoded key: `PRIVATE KEY` (PKCS#8), `RSA PRIVATE KEY` (PKCS#1) or
    /// `EC PRIVATE KEY` (SEC1). Encrypted PEM keys are not supported.
    pub fn from_pem(pem: &[u8]) -> Result<Self, CryptoError> {
        let blocks = pem_decode_all(pem).map_err(CryptoError::InvalidKey)?;
        for block in blocks {
            match block.label.as_str() {
                "PRIVATE KEY" => return Self::from_pkcs8_der(&block.contents),
                "RSA PRIVATE KEY" => return Self::from_pkcs1_der(&block.contents),
                "EC PRIVATE KEY" => return Self::from_sec1_der(&block.contents),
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

    /// PKCS#1 DER encoding (zeroized on drop). Fails for EC keys.
    pub fn to_pkcs1_der(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        pkcs8_to_pkcs1(&self.pkcs8).map(|k| Zeroizing::new(k.to_vec()))
    }

    /// PKCS#8 PEM encoding (`-----BEGIN PRIVATE KEY-----`, zeroized on drop).
    pub fn to_pem(&self) -> Zeroizing<String> {
        pem_encode("PRIVATE KEY", &self.pkcs8)
    }

    /// PKCS#1 PEM encoding (`-----BEGIN RSA PRIVATE KEY-----`, zeroized on drop). Fails for EC
    /// keys.
    pub fn to_pkcs1_pem(&self) -> Result<Zeroizing<String>, CryptoError> {
        let der = self.to_pkcs1_der()?;
        Ok(pem_encode("RSA PRIVATE KEY", &der))
    }

    /// Key size in bits: the RSA modulus size, or the curve size (256, 384) for EC keys.
    pub fn key_bits(&self) -> usize {
        self.bits
    }

    /// Key type (RSA or the curve of an EC key).
    pub fn key_type(&self) -> KeyType {
        match &self.inner {
            Inner::Rsa { .. } => KeyType::Rsa,
            Inner::Ecc { curve, .. } => KeyType::Ecc(*curve),
        }
    }

    /// True for RSA keys.
    pub fn is_rsa(&self) -> bool {
        matches!(self.inner, Inner::Rsa { .. })
    }

    /// Curve of an EC key, `None` for RSA keys.
    pub fn ecc_curve(&self) -> Option<EccCurve> {
        match &self.inner {
            Inner::Rsa { .. } => None,
            Inner::Ecc { curve, .. } => Some(*curve),
        }
    }

    /// DER encoded `SubjectPublicKeyInfo` of the public key.
    pub fn public_key_der(&self) -> Result<Vec<u8>, CryptoError> {
        let der = match &self.inner {
            Inner::Rsa { decrypting, .. } => decrypting.public_key().as_der().map(|d| d.as_ref().to_vec()),
            Inner::Ecc { key, .. } => key.public_key().as_der().map(|d| d.as_ref().to_vec()),
        };
        der.map_err(|_| CryptoError::InvalidKey("cannot encode public key"))
    }

    /// Returns true when `cert` holds the public key of this private key.
    pub fn matches_certificate(&self, cert: &Certificate) -> bool {
        match &self.inner {
            Inner::Rsa { .. } => match self.public_key_der() {
                Ok(spki) => spki == cert.public_key_der(),
                Err(_) => false,
            },
            Inner::Ecc { curve, key } => {
                cert.ecc_curve() == Some(*curve) && key.public_key().as_ref() == cert.ec_point()
            }
        }
    }

    pub(crate) fn rsa_signing_key(&self) -> Option<&KeyPair> {
        match &self.inner {
            Inner::Rsa { signing, .. } => Some(signing),
            Inner::Ecc { .. } => None,
        }
    }

    pub(crate) fn rsa_decrypting_key(&self) -> Option<&PrivateDecryptingKey> {
        match &self.inner {
            Inner::Rsa { decrypting, .. } => Some(decrypting),
            Inner::Ecc { .. } => None,
        }
    }

    pub(crate) fn ecdsa_key(&self) -> Option<(EccCurve, &EcdsaKeyPair)> {
        match &self.inner {
            Inner::Rsa { .. } => None,
            Inner::Ecc { curve, key } => Some((*curve, key)),
        }
    }
}
