//! Elliptic curve support of the ECC security policies (OPC 10000-6 §6.8, OPC 10000-7):
//! curves, key types, ephemeral ECDH keys and the HKDF based key derivation.
//!
//! On the wire an ephemeral public key (the nonce of an OpenSecureChannel message, the
//! `publicKey` of an `EphemeralKeyType`) is the two coordinates `X | Y`, each big-endian and
//! padded to the size of the curve, without the leading `0x04` of SEC1 (64 bytes for P-256,
//! 96 for P-384). The shared secret is the `X` coordinate of the ECDH point.

use aws_lc_rs::agreement::{self, ECDH_P256, ECDH_P384, UnparsedPublicKey};
use aws_lc_rs::hmac;
use zeroize::Zeroizing;

use crate::CryptoError;

/// SEC1 tag of an uncompressed point.
const UNCOMPRESSED_POINT: u8 = 0x04;

/// An elliptic curve supported by the ECC security policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EccCurve {
    /// NIST P-256 (secp256r1, prime256v1).
    NistP256,
    /// NIST P-384 (secp384r1).
    NistP384,
}

impl EccCurve {
    /// Size of the curve in bits (256 or 384).
    pub fn bits(self) -> usize {
        match self {
            Self::NistP256 => 256,
            Self::NistP384 => 384,
        }
    }

    /// Size of one coordinate in bytes (32 or 48).
    pub fn coordinate_size(self) -> usize {
        self.bits() / 8
    }

    /// Size of an ephemeral public key as OPC UA sends it, `X | Y` (64 or 96 bytes).
    pub fn public_key_size(self) -> usize {
        2 * self.coordinate_size()
    }

    /// Size of an ECDSA signature in the fixed `r | s` form OPC UA uses (64 or 96 bytes).
    pub fn signature_size(self) -> usize {
        2 * self.coordinate_size()
    }

    /// Dotted OID of the named curve.
    pub fn oid(self) -> &'static str {
        match self {
            Self::NistP256 => "1.2.840.10045.3.1.7",
            Self::NistP384 => "1.3.132.0.34",
        }
    }

    /// Curve of a dotted named-curve OID.
    pub fn from_oid(oid: &str) -> Option<Self> {
        [Self::NistP256, Self::NistP384]
            .into_iter()
            .find(|c| c.oid() == oid)
    }

    /// Name used by node-opcua for the folder of the own certificate of this curve
    /// (`"nistP256"`, `"nistP384"`).
    pub fn name(self) -> &'static str {
        match self {
            Self::NistP256 => "nistP256",
            Self::NistP384 => "nistP384",
        }
    }

    fn agreement_algorithm(self) -> &'static agreement::Algorithm {
        match self {
            Self::NistP256 => &ECDH_P256,
            Self::NistP384 => &ECDH_P384,
        }
    }

    /// HMAC / HKDF hash of the policies on this curve (SHA-256 or SHA-384).
    pub(crate) fn hmac_algorithm(self) -> hmac::Algorithm {
        match self {
            Self::NistP256 => hmac::HMAC_SHA256,
            Self::NistP384 => hmac::HMAC_SHA384,
        }
    }
}

impl std::fmt::Display for EccCurve {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NistP256 => "NIST P-256",
            Self::NistP384 => "NIST P-384",
        })
    }
}

/// Family of a key: what kind of application instance certificate a security policy needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyType {
    /// RSA (the `RsaSha256ApplicationCertificateType` policies).
    Rsa,
    /// ECDSA / ECDH on a curve (the `Ecc*ApplicationCertificateType` policies).
    Ecc(EccCurve),
}

impl std::fmt::Display for KeyType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rsa => f.write_str("RSA"),
            Self::Ecc(c) => write!(f, "ECC {c}"),
        }
    }
}

/// An ephemeral ECDH key pair (OPC 10000-6 §6.8.1 "EphemeralKey"): the private key of one
/// OpenSecureChannel exchange (or one `EphemeralKeyType` of CreateSession / ActivateSession).
///
/// The private key is held by aws-lc (cleansed when freed) and cannot be read. `Debug` prints
/// the curve only. Make a new key for every handshake and every renewal.
pub struct EphemeralKey {
    curve: EccCurve,
    key: agreement::PrivateKey,
    public: Vec<u8>,
}

impl std::fmt::Debug for EphemeralKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralKey")
            .field("curve", &self.curve)
            .finish_non_exhaustive()
    }
}

impl EphemeralKey {
    /// Generates a new random key on `curve`.
    pub fn generate(curve: EccCurve) -> Result<Self, CryptoError> {
        let key =
            agreement::PrivateKey::generate(curve.agreement_algorithm()).map_err(|_| CryptoError::Rng)?;
        Self::from_key(curve, key)
    }

    /// Key whose private scalar is the big-endian integer `scalar` (32 or 48 bytes). For
    /// known-answer tests: real handshakes use [`generate`](Self::generate).
    pub fn from_private_scalar(curve: EccCurve, scalar: &[u8]) -> Result<Self, CryptoError> {
        let key = agreement::PrivateKey::from_private_key(curve.agreement_algorithm(), scalar)
            .map_err(|_| CryptoError::InvalidKey("invalid ECDH private key"))?;
        Self::from_key(curve, key)
    }

    fn from_key(curve: EccCurve, key: agreement::PrivateKey) -> Result<Self, CryptoError> {
        let public = key
            .compute_public_key()
            .map_err(|_| CryptoError::InvalidKey("cannot compute the ECDH public key"))?;
        let public = match public.as_ref().split_first() {
            Some((&UNCOMPRESSED_POINT, xy)) if xy.len() == curve.public_key_size() => xy.to_vec(),
            _ => return Err(CryptoError::InvalidKey("unexpected ECDH public key encoding")),
        };
        Ok(Self { curve, key, public })
    }

    /// Curve of the key.
    pub fn curve(&self) -> EccCurve {
        self.curve
    }

    /// Public key as OPC UA sends it: `X | Y`, without the SEC1 `0x04` prefix.
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// ECDH with the public key of the peer (`X | Y`): the `X` coordinate of the shared point,
    /// zeroized on drop. Fails with `BadNonceInvalid` when `peer` has the wrong length or is not
    /// a point of the curve.
    pub fn shared_secret(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if peer.len() != self.curve.public_key_size() {
            return Err(CryptoError::NonceInvalid);
        }
        let mut point = Vec::with_capacity(1 + peer.len());
        point.push(UNCOMPRESSED_POINT);
        point.extend_from_slice(peer);
        let size = self.curve.coordinate_size();
        agreement::agree(
            &self.key,
            UnparsedPublicKey::new(self.curve.agreement_algorithm(), &point),
            CryptoError::NonceInvalid,
            |z| {
                if z.len() == size {
                    Ok(Zeroizing::new(z.to_vec()))
                } else {
                    Err(CryptoError::NonceInvalid)
                }
            },
        )
    }
}

/// Label of the keys used by the client to secure what it sends.
pub(crate) const CLIENT_LABEL: &[u8] = b"opcua-client";
/// Label of the keys used by the server to secure what it sends.
pub(crate) const SERVER_LABEL: &[u8] = b"opcua-server";
/// Label of the keys of an `EccEncryptedSecret`.
pub(crate) const SECRET_LABEL: &[u8] = b"opcua-secret";

/// Salt of an OPC UA HKDF derivation (OPC 10000-6 §6.8.1):
/// `L (UInt16, little-endian) | UTF8(label) | first | second`, `L` being the number of bytes
/// derived with it.
pub(crate) fn key_derivation_salt(
    label: &[u8],
    length: usize,
    first: &[u8],
    second: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let l = u16::try_from(length).map_err(|_| CryptoError::InvalidArgument("key data too long"))?;
    let mut salt = Vec::with_capacity(2 + label.len() + first.len() + second.len());
    salt.extend_from_slice(&l.to_le_bytes());
    salt.extend_from_slice(label);
    salt.extend_from_slice(first);
    salt.extend_from_slice(second);
    Ok(salt)
}

/// HKDF (RFC 5869) with HMAC `alg`: extract with `salt`, expand with `info` to `len` bytes.
/// The output and the intermediate values are zeroized.
pub(crate) fn hkdf(
    alg: hmac::Algorithm,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let hash_len = alg.digest_algorithm().output_len();
    if len > 255 * hash_len {
        return Err(CryptoError::InvalidArgument("HKDF output too long"));
    }
    // RFC 5869 §2.2: an empty salt is a string of HashLen zeros
    let zeros = vec![0u8; hash_len];
    let extract_key = hmac::Key::new(alg, if salt.is_empty() { &zeros } else { salt });
    let prk = Zeroizing::new(hmac::sign(&extract_key, ikm).as_ref().to_vec());
    let prk_key = hmac::Key::new(alg, &prk);
    let mut out = Zeroizing::new(Vec::with_capacity(len + hash_len));
    let mut previous = Zeroizing::new(Vec::new());
    let mut counter: u8 = 1;
    while out.len() < len {
        let mut ctx = hmac::Context::with_key(&prk_key);
        ctx.update(&previous);
        ctx.update(info);
        ctx.update(&[counter]);
        previous = Zeroizing::new(ctx.sign().as_ref().to_vec());
        out.extend_from_slice(&previous);
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    Ok(out)
}

/// `len` bytes of key data: HKDF with `salt` both as the extract salt and the expand info.
pub(crate) fn derive_key_data(
    curve: EccCurve,
    shared_secret: &[u8],
    salt: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if shared_secret.is_empty() {
        return Err(CryptoError::InvalidArgument("empty shared secret"));
    }
    hkdf(curve.hmac_algorithm(), salt, shared_secret, salt, len)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 5869 Appendix A, test cases 1 and 3 (SHA-256).
    #[test]
    fn hkdf_rfc5869_vectors() {
        let ikm = unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = unhex("000102030405060708090a0b0c");
        let info = unhex("f0f1f2f3f4f5f6f7f8f9");
        let okm = hkdf(hmac::HMAC_SHA256, &salt, &ikm, &info, 42).unwrap();
        assert_eq!(
            &*okm,
            &unhex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        );
        let okm = hkdf(hmac::HMAC_SHA256, &[], &ikm, &[], 42).unwrap();
        assert_eq!(
            &*okm,
            &unhex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")
        );
    }

    #[test]
    fn ecdh_both_sides_agree() {
        for curve in [EccCurve::NistP256, EccCurve::NistP384] {
            let a = EphemeralKey::generate(curve).unwrap();
            let b = EphemeralKey::generate(curve).unwrap();
            assert_eq!(a.public_key().len(), curve.public_key_size());
            let s1 = a.shared_secret(b.public_key()).unwrap();
            let s2 = b.shared_secret(a.public_key()).unwrap();
            assert_eq!(*s1, *s2);
            assert_eq!(s1.len(), curve.coordinate_size());
            // wrong length, not on the curve
            assert!(a.shared_secret(&b.public_key()[1..]).is_err());
            let mut bad = b.public_key().to_vec();
            bad[5] ^= 1;
            assert!(a.shared_secret(&bad).is_err());
            assert!(a.shared_secret(&vec![0u8; curve.public_key_size()]).is_err());
        }
    }

    #[test]
    fn salt_layout() {
        let s = key_derivation_salt(CLIENT_LABEL, 64, b"AB", b"C").unwrap();
        assert_eq!(&s, b"\x40\x00opcua-clientABC");
        assert!(key_derivation_salt(CLIENT_LABEL, 70_000, b"", b"").is_err());
    }
}
