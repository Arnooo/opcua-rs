//! OPC UA security policies (OPC 10000-7) and the symmetric / asymmetric primitives they use.

use aws_lc_rs::cipher::{
    AES_128, AES_256, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::hmac;
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{
    OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OaepAlgorithm, OaepPrivateDecryptingKey,
    OaepPublicEncryptingKey, PublicEncryptingKey,
};
use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, EcdsaVerificationAlgorithm, RsaEncoding,
    RsaParameters, UnparsedPublicKey,
};
use zeroize::Zeroizing;

use crate::ecc::{CLIENT_LABEL, SERVER_LABEL, derive_key_data, key_derivation_salt};
use crate::{Certificate, CryptoError, EccCurve, KeyType, PrivateKey};

/// AES block size, also the size of the derived initialization vector.
const AES_BLOCK: usize = 16;

/// Message security mode of a secure channel (OPC 10000-4 §7.20).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageSecurityMode {
    /// No security.
    None,
    /// Messages are signed.
    Sign,
    /// Messages are signed and encrypted.
    SignAndEncrypt,
}

impl MessageSecurityMode {
    /// Value of the `MessageSecurityMode` enumeration on the wire (1, 2, 3).
    pub fn as_u32(self) -> u32 {
        match self {
            Self::None => 1,
            Self::Sign => 2,
            Self::SignAndEncrypt => 3,
        }
    }

    /// Parses the wire value; `0` (Invalid) and unknown values return `None`.
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::None),
            2 => Some(Self::Sign),
            3 => Some(Self::SignAndEncrypt),
            _ => None,
        }
    }
}

/// RSA encryption padding used by a security policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RsaPadding {
    /// RSAES-PKCS1-v1_5 (only for block size computations: no supported policy encrypts with it).
    Pkcs1v15,
    /// RSAES-OAEP with SHA-1 and MGF1-SHA-1.
    OaepSha1,
    /// RSAES-OAEP with SHA-256 and MGF1-SHA-256.
    OaepSha256,
}

impl RsaPadding {
    /// Bytes of padding overhead per RSA block (11, 42 or 66).
    pub fn overhead(self) -> usize {
        match self {
            Self::Pkcs1v15 => 11,
            Self::OaepSha1 => 2 * 20 + 2,
            Self::OaepSha256 => 2 * 32 + 2,
        }
    }

    /// Maximum plain text bytes per block for a key of `key_bits`.
    pub fn plain_block_size(self, key_bits: usize) -> usize {
        (key_bits / 8).saturating_sub(self.overhead())
    }
}

/// An OPC UA security policy.
///
/// | Policy | Asym. signature | Asym. encryption | Sym. signature | Sym. encryption | Keys (bits) |
/// |---|---|---|---|---|---|
/// | `None` | – | – | – | – | – |
/// | `Basic256Sha256` | RSA-PKCS1-v1_5-SHA256 | RSA-OAEP-SHA1 | HMAC-SHA256 | AES-256-CBC | 2048–4096 |
/// | `Aes128Sha256RsaOaep` | RSA-PKCS1-v1_5-SHA256 | RSA-OAEP-SHA1 | HMAC-SHA256 | AES-128-CBC | 2048–4096 |
/// | `Aes256Sha256RsaPss` | RSA-PSS-SHA256 | RSA-OAEP-SHA256 | HMAC-SHA256 | AES-256-CBC | 2048–4096 |
/// | `EccNistP256` | ECDSA-SHA256 | – (ECDH P-256) | HMAC-SHA256 | AES-128-CBC | P-256 |
/// | `EccNistP384` | ECDSA-SHA384 | – (ECDH P-384) | HMAC-SHA384 | AES-256-CBC | P-384 |
///
/// The ECC policies (OPC 10000-6 §6.8) never encrypt with a public key: OpenSecureChannel
/// messages are only signed, and the channel keys come from an ECDH agreement between the
/// ephemeral keys carried in the nonces, derived with HKDF (see
/// [`derive_ecc_keys`](Self::derive_ecc_keys)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityPolicy {
    /// `http://opcfoundation.org/UA/SecurityPolicy#None`
    None,
    /// `http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256`
    Basic256Sha256,
    /// `http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep`
    Aes128Sha256RsaOaep,
    /// `http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss`
    Aes256Sha256RsaPss,
    /// `http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256`
    EccNistP256,
    /// `http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP384`
    EccNistP384,
}

impl SecurityPolicy {
    /// All supported policies.
    pub const ALL: [SecurityPolicy; 6] = [
        Self::None,
        Self::Basic256Sha256,
        Self::Aes128Sha256RsaOaep,
        Self::Aes256Sha256RsaPss,
        Self::EccNistP256,
        Self::EccNistP384,
    ];

    /// Security policy URI.
    pub fn uri(&self) -> &'static str {
        match self {
            Self::None => "http://opcfoundation.org/UA/SecurityPolicy#None",
            Self::Basic256Sha256 => "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
            Self::Aes128Sha256RsaOaep => "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep",
            Self::Aes256Sha256RsaPss => "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss",
            Self::EccNistP256 => "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256",
            Self::EccNistP384 => "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP384",
        }
    }

    /// Short name (the URI fragment), e.g. `"Basic256Sha256"`.
    pub fn name(&self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Basic256Sha256 => "Basic256Sha256",
            Self::Aes128Sha256RsaOaep => "Aes128_Sha256_RsaOaep",
            Self::Aes256Sha256RsaPss => "Aes256_Sha256_RsaPss",
            Self::EccNistP256 => "ECC_nistP256",
            Self::EccNistP384 => "ECC_nistP384",
        }
    }

    /// Parses a security policy URI (exact match).
    pub fn from_uri(uri: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.uri() == uri)
    }

    /// True for policy `None`.
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// Curve of an ECC policy, `None` for the RSA policies and `None`.
    pub fn ecc_curve(&self) -> Option<EccCurve> {
        match self {
            Self::EccNistP256 => Some(EccCurve::NistP256),
            Self::EccNistP384 => Some(EccCurve::NistP384),
            _ => None,
        }
    }

    /// True for the ECC policies.
    pub fn is_ecc(&self) -> bool {
        self.ecc_curve().is_some()
    }

    /// Type of the application instance certificate (and key) this policy needs, `None` for
    /// policy `None`.
    pub fn key_type(&self) -> Option<KeyType> {
        match self {
            Self::None => None,
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep | Self::Aes256Sha256RsaPss => Some(KeyType::Rsa),
            Self::EccNistP256 | Self::EccNistP384 => self.ecc_curve().map(KeyType::Ecc),
        }
    }

    /// True when OpenSecureChannel messages are encrypted with the receiver public key (the
    /// RSA policies). ECC policies only sign them: their channel keys come from ECDH.
    pub fn has_asymmetric_encryption(&self) -> bool {
        matches!(
            self,
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep | Self::Aes256Sha256RsaPss
        )
    }

    /// True when the channel nonces are ephemeral ECDH public keys (the ECC policies).
    pub fn uses_key_agreement(&self) -> bool {
        self.is_ecc()
    }

    /// True for the "legacy" sequence numbers of OPC 10000-6 §6.7.2.4 (start below 1024, wrap
    /// after `UInt32::MAX − 1024`): every policy except the ECC ones, whose sequence numbers
    /// start at 0 and wrap from `UInt32::MAX` to 0.
    pub fn legacy_sequence_numbers(&self) -> bool {
        !self.is_ecc()
    }

    /// Length of the secure channel nonces: 0 for `None`, 32 for the RSA policies, the size of
    /// an ephemeral public key (64 for P-256, 96 for P-384) for the ECC policies.
    pub fn nonce_length(&self) -> usize {
        match self.ecc_curve() {
            Some(c) => c.public_key_size(),
            None if self.is_none() => 0,
            None => 32,
        }
    }

    fn hmac_algorithm(&self) -> Option<hmac::Algorithm> {
        match self {
            Self::None => None,
            Self::EccNistP384 => Some(hmac::HMAC_SHA384),
            _ => Some(hmac::HMAC_SHA256),
        }
    }

    /// Size of the symmetric signature (HMAC-SHA256: 32, HMAC-SHA384: 48; `None`: 0).
    pub fn symmetric_signature_size(&self) -> usize {
        self.hmac_algorithm()
            .map_or(0, |a| a.digest_algorithm().output_len())
    }

    /// Length of the derived signing key (DerivedSignatureKeyLength: 32, 48 for ECC_nistP384).
    pub fn symmetric_signing_key_length(&self) -> usize {
        self.symmetric_signature_size()
    }

    /// Length of the derived encryption key (16 for AES-128, 32 for AES-256).
    pub fn symmetric_encryption_key_length(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Aes128Sha256RsaOaep | Self::EccNistP256 => 16,
            Self::Basic256Sha256 | Self::Aes256Sha256RsaPss | Self::EccNistP384 => 32,
        }
    }

    /// Symmetric encryption block size (1 for `None`, 16 for AES).
    pub fn symmetric_block_size(&self) -> usize {
        if self.is_none() { 1 } else { AES_BLOCK }
    }

    /// RSA encryption padding, `None` for policy `None` and the ECC policies.
    pub fn asymmetric_padding(&self) -> Option<RsaPadding> {
        match self {
            Self::None | Self::EccNistP256 | Self::EccNistP384 => None,
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep => Some(RsaPadding::OaepSha1),
            Self::Aes256Sha256RsaPss => Some(RsaPadding::OaepSha256),
        }
    }

    fn unsupported(&self, operation: &'static str) -> CryptoError {
        CryptoError::UnsupportedOperation {
            policy: self.name(),
            operation,
        }
    }

    /// Derives the keys of one side of the channel with P_SHA256 (OPC 10000-6 §6.7.5).
    ///
    /// For the keys used by the *client* to secure its messages: `secret = server_nonce`,
    /// `seed = client_nonce`; for the server keys swap them.
    /// Output layout: `signing key | encrypting key | IV` with lengths 32/32/16
    /// (Basic256Sha256, Aes256_Sha256_RsaPss) or 32/16/16 (Aes128_Sha256_RsaOaep).
    /// For policy `None` the keys are empty.
    ///
    /// The ECC policies derive their keys with [`derive_ecc_keys`](Self::derive_ecc_keys);
    /// for them this function only gives keys of the right lengths (P_SHA256 / P_SHA384 of
    /// the inputs), for tests and benchmarks.
    pub fn derive_keys(&self, secret: &[u8], seed: &[u8]) -> SymmetricKeys {
        let Some(alg) = self.hmac_algorithm() else {
            return SymmetricKeys::none();
        };
        let sig_len = self.symmetric_signing_key_length();
        let enc_len = self.symmetric_encryption_key_length();
        let material = p_hash(alg, secret, seed, sig_len + enc_len + AES_BLOCK);
        let signing = material.get(..sig_len).unwrap_or_default();
        let encrypting = material.get(sig_len..sig_len + enc_len).unwrap_or_default();
        let iv = material.get(sig_len + enc_len..).unwrap_or_default();
        // Lengths are correct by construction; `new` cannot fail here.
        SymmetricKeys::new(*self, signing, encrypting, iv).unwrap_or_else(|_| SymmetricKeys::none())
    }

    /// Derives the keys of both directions of an ECC channel (OPC 10000-6 §6.8.1) from the
    /// ECDH `shared_secret` of the two ephemeral keys (the nonces). Returns
    /// `(client keys, server keys)`: the client secures what it sends with the client keys.
    ///
    /// ```text
    /// L          = length of the key data (UInt16, little-endian)
    /// ClientSalt = L | "opcua-client" | ClientNonce | ServerNonce
    /// ServerSalt = L | "opcua-server" | ServerNonce | ClientNonce
    /// keys       = HKDF-SHA256/384(salt = Salt, ikm = shared secret, info = Salt, L)
    ///            = signing key | encrypting key | IV
    /// ```
    ///
    /// With mode `Sign` only the signing keys are derived (`L` = signing key length), as
    /// node-opcua does; with `SignAndEncrypt` `L` = signing + encrypting key + 16.
    /// Errors for non-ECC policies and mode `None`.
    pub fn derive_ecc_keys(
        &self,
        mode: MessageSecurityMode,
        shared_secret: &[u8],
        client_nonce: &[u8],
        server_nonce: &[u8],
    ) -> Result<(SymmetricKeys, SymmetricKeys), CryptoError> {
        let curve = self
            .ecc_curve()
            .ok_or_else(|| self.unsupported("ECC key derivation"))?;
        let sig_len = self.symmetric_signing_key_length();
        let (enc_len, iv_len) = match mode {
            MessageSecurityMode::None => {
                return Err(CryptoError::InvalidArgument(
                    "ECC keys need mode Sign or SignAndEncrypt",
                ));
            }
            MessageSecurityMode::Sign => (0, 0),
            MessageSecurityMode::SignAndEncrypt => (self.symmetric_encryption_key_length(), AES_BLOCK),
        };
        let len = sig_len + enc_len + iv_len;
        let derive = |label: &[u8], first: &[u8], second: &[u8]| -> Result<SymmetricKeys, CryptoError> {
            let salt = key_derivation_salt(label, len, first, second)?;
            let data = derive_key_data(curve, shared_secret, &salt, len)?;
            let (signing, rest) = data
                .split_at_checked(sig_len)
                .ok_or(CryptoError::InvalidArgument("key data too short"))?;
            let (encrypting, iv) = rest
                .split_at_checked(enc_len)
                .ok_or(CryptoError::InvalidArgument("key data too short"))?;
            SymmetricKeys::new(*self, signing, encrypting, iv)
        };
        Ok((
            derive(CLIENT_LABEL, client_nonce, server_nonce)?,
            derive(SERVER_LABEL, server_nonce, client_nonce)?,
        ))
    }

    /// HMAC (SHA-256, SHA-384 for ECC_nistP384) of `data` with the signing key (empty for
    /// `None`).
    pub fn symmetric_sign(&self, keys: &SymmetricKeys, data: &[u8]) -> Vec<u8> {
        match (&keys.hmac, self.is_none() || keys.policy != *self) {
            (Some(key), false) => hmac::sign(key, data).as_ref().to_vec(),
            _ => Vec::new(),
        }
    }

    /// Verifies an HMAC signature in constant time.
    ///
    /// For policy `None` only an empty signature is accepted.
    pub fn symmetric_verify(
        &self,
        keys: &SymmetricKeys,
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        if self.is_none() {
            return if signature.is_empty() {
                Ok(())
            } else {
                Err(CryptoError::SecurityChecksFailed("unexpected signature"))
            };
        }
        let key = keys.checked_hmac(*self)?;
        if signature.len() != self.symmetric_signature_size() {
            return Err(CryptoError::SecurityChecksFailed("invalid signature length"));
        }
        hmac::verify(key, data, signature)
            .map_err(|_| CryptoError::SecurityChecksFailed("symmetric signature mismatch"))
    }

    /// AES-CBC encryption in place, without padding (`data.len()` must be a multiple of 16).
    /// Errors for policy `None`.
    pub fn symmetric_encrypt(&self, keys: &SymmetricKeys, data: &mut [u8]) -> Result<(), CryptoError> {
        if self.is_none() {
            return Err(self.unsupported("symmetric encryption"));
        }
        let (enc, _) = keys.checked_cipher(*self)?;
        if !data.len().is_multiple_of(AES_BLOCK) {
            return Err(CryptoError::SecurityChecksFailed(
                "data length is not a multiple of the block size",
            ));
        }
        let ctx = EncryptionContext::Iv128(FixedLength::from(keys.iv));
        enc.less_safe_encrypt(data, ctx)
            .map(|_| ())
            .map_err(|_| CryptoError::SecurityChecksFailed("encryption failed"))
    }

    /// AES-CBC decryption in place, without padding (`data.len()` must be a multiple of 16).
    /// Errors for policy `None`.
    pub fn symmetric_decrypt(&self, keys: &SymmetricKeys, data: &mut [u8]) -> Result<(), CryptoError> {
        if self.is_none() {
            return Err(self.unsupported("symmetric decryption"));
        }
        let (_, dec) = keys.checked_cipher(*self)?;
        if !data.len().is_multiple_of(AES_BLOCK) {
            return Err(CryptoError::SecurityChecksFailed(
                "data length is not a multiple of the block size",
            ));
        }
        let ctx = DecryptionContext::Iv128(FixedLength::from(keys.iv));
        dec.decrypt(data, ctx)
            .map(|_| ())
            .map_err(|_| CryptoError::SecurityChecksFailed("decryption failed"))
    }

    /// URI of the asymmetric signature algorithm (empty for `None`).
    pub fn asymmetric_signature_algorithm_uri(&self) -> &'static str {
        match self {
            Self::None => "",
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep => {
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
            }
            Self::Aes256Sha256RsaPss => "http://opcfoundation.org/UA/security/rsa-pss-sha2-256",
            Self::EccNistP256 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
            Self::EccNistP384 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
        }
    }

    /// The `algorithm` of the `SignatureData` made with this policy (CreateSession,
    /// ActivateSession, user tokens): the signature algorithm URI, or empty for the ECC
    /// policies, whose signatures name no algorithm (OPC 10000-4 §7.36).
    pub fn signature_data_algorithm(&self) -> &'static str {
        if self.is_ecc() {
            ""
        } else {
            self.asymmetric_signature_algorithm_uri()
        }
    }

    /// `true` when the `algorithm` of a received `SignatureData` is acceptable: the URI of the
    /// policy; not looked at for the ECC policies (the signature is always verified with the
    /// algorithm of the policy, never with one chosen by the peer).
    pub fn accepts_signature_algorithm(&self, uri: &str) -> bool {
        self.is_ecc() || uri == self.asymmetric_signature_algorithm_uri()
    }

    /// URI of the asymmetric encryption algorithm (empty for `None` and the ECC policies).
    pub fn asymmetric_encryption_algorithm_uri(&self) -> &'static str {
        match self {
            Self::None | Self::EccNistP256 | Self::EccNistP384 => "",
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep => "http://www.w3.org/2001/04/xmlenc#rsa-oaep",
            Self::Aes256Sha256RsaPss => "http://opcfoundation.org/UA/security/rsa-oaep-sha2-256",
        }
    }

    /// Allowed key sizes `(min, max)` in bits: 2048–4096 for the RSA policies, the curve size
    /// for the ECC policies, `(0, 0)` for `None`.
    pub fn min_max_key_bits(&self) -> (usize, usize) {
        match self.ecc_curve() {
            Some(c) => (c.bits(), c.bits()),
            None if self.is_none() => (0, 0),
            None => (2048, 4096),
        }
    }

    /// Checks that a certificate can be used with this policy: an RSA key of an allowed size
    /// for the RSA policies, a key on the policy curve for the ECC policies
    /// (`BadCertificatePolicyCheckFailed`). Always `Ok` for `None`.
    pub fn check_certificate(&self, cert: &Certificate) -> Result<(), CryptoError> {
        match self.key_type() {
            None => Ok(()),
            Some(KeyType::Rsa) => check_rsa_cert(self, cert),
            Some(KeyType::Ecc(curve)) => {
                if cert.ecc_curve() == Some(curve) {
                    Ok(())
                } else {
                    Err(CryptoError::CertificatePolicyCheckFailed(
                        "certificate key is not on the curve of the security policy",
                    ))
                }
            }
        }
    }

    /// Checks that a private key can be used with this policy (same rules as
    /// [`check_certificate`](Self::check_certificate)).
    pub fn check_private_key(&self, key: &PrivateKey) -> Result<(), CryptoError> {
        match self.key_type() {
            None => Ok(()),
            Some(KeyType::Rsa) if key.is_rsa() => self.check_key_bits(key.key_bits()),
            Some(KeyType::Rsa) => Err(CryptoError::InvalidKey("the security policy needs an RSA key")),
            Some(KeyType::Ecc(curve)) if key.ecc_curve() == Some(curve) => Ok(()),
            Some(KeyType::Ecc(_)) => Err(CryptoError::InvalidKey(
                "the key is not on the curve of the security policy",
            )),
        }
    }

    /// Checks that a key size is allowed by this policy.
    pub fn check_key_bits(&self, bits: usize) -> Result<(), CryptoError> {
        let (min, max) = self.min_max_key_bits();
        if bits < min || bits > max {
            return Err(CryptoError::KeySizeNotAllowed { bits, min, max });
        }
        Ok(())
    }

    fn signing_encoding(&self) -> Option<&'static dyn RsaEncoding> {
        match self {
            Self::None | Self::EccNistP256 | Self::EccNistP384 => None,
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep => Some(&signature::RSA_PKCS1_SHA256),
            Self::Aes256Sha256RsaPss => Some(&signature::RSA_PSS_SHA256),
        }
    }

    fn verification_parameters(&self) -> Option<&'static RsaParameters> {
        match self {
            Self::None | Self::EccNistP256 | Self::EccNistP384 => None,
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep => Some(&signature::RSA_PKCS1_2048_8192_SHA256),
            Self::Aes256Sha256RsaPss => Some(&signature::RSA_PSS_2048_8192_SHA256),
        }
    }

    fn ecdsa_verification(&self) -> Option<&'static EcdsaVerificationAlgorithm> {
        match self {
            Self::EccNistP256 => Some(&ECDSA_P256_SHA256_FIXED),
            Self::EccNistP384 => Some(&ECDSA_P384_SHA384_FIXED),
            _ => None,
        }
    }

    fn oaep_algorithm(&self) -> Option<&'static OaepAlgorithm> {
        match self {
            Self::None | Self::EccNistP256 | Self::EccNistP384 => None,
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep => Some(&OAEP_SHA1_MGF1SHA1),
            Self::Aes256Sha256RsaPss => Some(&OAEP_SHA256_MGF1SHA256),
        }
    }

    /// Signs `data` with the private key: RSA-PKCS1-v1_5-SHA256 or RSA-PSS-SHA256 (salt 32)
    /// for the RSA policies, ECDSA in the fixed `r | s` form (64 or 96 bytes) for the ECC
    /// policies.
    pub fn asymmetric_sign(&self, key: &PrivateKey, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if let Some(curve) = self.ecc_curve() {
            let (key_curve, kp) = key
                .ecdsa_key()
                .ok_or(CryptoError::InvalidKey("the security policy needs an EC key"))?;
            if key_curve != curve {
                return Err(CryptoError::InvalidKey(
                    "the key is not on the curve of the security policy",
                ));
            }
            let sig = kp
                .sign(&SystemRandom::new(), data)
                .map_err(|_| CryptoError::SecurityChecksFailed("ECDSA signature failed"))?;
            return Ok(sig.as_ref().to_vec());
        }
        let encoding = self
            .signing_encoding()
            .ok_or_else(|| self.unsupported("asymmetric signature"))?;
        self.check_key_bits(key.key_bits())?;
        let kp = key
            .rsa_signing_key()
            .ok_or(CryptoError::InvalidKey("the security policy needs an RSA key"))?;
        let mut sig = vec![0u8; kp.public_modulus_len()];
        kp.sign(encoding, &SystemRandom::new(), data, &mut sig)
            .map_err(|_| CryptoError::SecurityChecksFailed("RSA signature failed"))?;
        Ok(sig)
    }

    /// Verifies an asymmetric signature made by the owner of `cert`.
    pub fn asymmetric_verify(
        &self,
        cert: &Certificate,
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        if let Some(alg) = self.ecdsa_verification() {
            self.check_certificate(cert)?;
            return UnparsedPublicKey::new(alg, cert.ec_point())
                .verify(data, signature)
                .map_err(|_| CryptoError::SecurityChecksFailed("asymmetric signature mismatch"));
        }
        let params = self
            .verification_parameters()
            .ok_or_else(|| self.unsupported("asymmetric signature verification"))?;
        check_rsa_cert(self, cert)?;
        UnparsedPublicKey::new(params, cert.public_key_der())
            .verify(data, signature)
            .map_err(|_| CryptoError::SecurityChecksFailed("asymmetric signature mismatch"))
    }

    /// Encrypts `data` with the public key of `cert` using RSA-OAEP, splitting it into blocks
    /// of [`asymmetric_plain_block_size`](Self::asymmetric_plain_block_size) bytes.
    pub fn asymmetric_encrypt(&self, cert: &Certificate, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let alg = self
            .oaep_algorithm()
            .ok_or_else(|| self.unsupported("asymmetric encryption"))?;
        check_rsa_cert(self, cert)?;
        let pk = PublicEncryptingKey::from_der(cert.public_key_der())
            .map_err(|_| CryptoError::CertificateInvalid("invalid RSA public key".into()))?;
        let oaep = OaepPublicEncryptingKey::new(pk)
            .map_err(|_| CryptoError::CertificateInvalid("invalid RSA public key".into()))?;
        let plain = self.asymmetric_plain_block_size(oaep.key_size_bits());
        let cipher = oaep.ciphertext_size();
        if plain == 0 {
            return Err(CryptoError::SecurityChecksFailed("RSA key too small"));
        }
        let blocks = data.len().div_ceil(plain);
        let mut out = vec![0u8; blocks * cipher];
        for (chunk, out_block) in data.chunks(plain).zip(out.chunks_mut(cipher)) {
            let written = oaep
                .encrypt(alg, chunk, out_block, None)
                .map_err(|_| CryptoError::SecurityChecksFailed("RSA encryption failed"))?
                .len();
            if written != cipher {
                return Err(CryptoError::SecurityChecksFailed("unexpected RSA block size"));
            }
        }
        Ok(out)
    }

    /// Decrypts RSA-OAEP blocks with the private key. `data.len()` must be a multiple of the
    /// key size in bytes.
    pub fn asymmetric_decrypt(&self, key: &PrivateKey, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let alg = self
            .oaep_algorithm()
            .ok_or_else(|| self.unsupported("asymmetric decryption"))?;
        self.check_key_bits(key.key_bits())?;
        let decrypting = key
            .rsa_decrypting_key()
            .ok_or(CryptoError::InvalidKey("the security policy needs an RSA key"))?;
        let oaep = OaepPrivateDecryptingKey::new(decrypting.clone())
            .map_err(|_| CryptoError::InvalidKey("RSA key cannot be used for decryption"))?;
        let cipher = oaep.key_size_bytes();
        if cipher == 0 || !data.len().is_multiple_of(cipher) {
            return Err(CryptoError::SecurityChecksFailed(
                "cipher text length is not a multiple of the RSA block size",
            ));
        }
        let mut out =
            Vec::with_capacity(data.len() / cipher * self.asymmetric_plain_block_size(key.key_bits()));
        let mut buf = Zeroizing::new(vec![0u8; oaep.min_output_size()]);
        for block in data.chunks(cipher) {
            let plain = oaep
                .decrypt(alg, block, &mut buf, None)
                .map_err(|_| CryptoError::SecurityChecksFailed("RSA decryption failed"))?;
            out.extend_from_slice(plain);
        }
        Ok(out)
    }

    /// Maximum plain text bytes per RSA block for a key of `key_bits` (0 for `None`).
    pub fn asymmetric_plain_block_size(&self, key_bits: usize) -> usize {
        self.asymmetric_padding()
            .map_or(0, |p| p.plain_block_size(key_bits))
    }

    /// Cipher text bytes per RSA block (the key size in bytes; 0 for `None` and the ECC
    /// policies).
    pub fn asymmetric_cipher_block_size(&self, key_bits: usize) -> usize {
        if self.has_asymmetric_encryption() {
            key_bits / 8
        } else {
            0
        }
    }

    /// Asymmetric signature size: the key size in bytes for RSA, the fixed ECDSA signature
    /// size for the ECC policies (64 for P-256, 96 for P-384), 0 for `None`.
    pub fn asymmetric_signature_size(&self, key_bits: usize) -> usize {
        match self.ecc_curve() {
            Some(c) => c.signature_size(),
            None if self.is_none() => 0,
            None => key_bits / 8,
        }
    }
}

fn check_rsa_cert(policy: &SecurityPolicy, cert: &Certificate) -> Result<(), CryptoError> {
    if !cert.is_rsa() {
        return Err(CryptoError::CertificatePolicyCheckFailed(
            "certificate key is not RSA",
        ));
    }
    policy.check_key_bits(cert.key_bits())
}

impl std::fmt::Display for SecurityPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// P_SHA256 pseudo-random function (RFC 5246 §5) as used by OPC UA key derivation
/// (OPC 10000-6 §6.7.5). Returns `len` bytes, zeroized on drop.
pub fn p_sha256(secret: &[u8], seed: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    p_hash(hmac::HMAC_SHA256, secret, seed, len)
}

/// P_HASH pseudo-random function of TLS 1.2 (RFC 5246 §5) used by OPC UA key derivation.
pub(crate) fn p_hash(alg: hmac::Algorithm, secret: &[u8], seed: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    let key = hmac::Key::new(alg, secret);
    let mut out = Zeroizing::new(Vec::with_capacity(len + alg.digest_algorithm().output_len()));
    // A(1) = HMAC(secret, seed)
    let mut a = Zeroizing::new(hmac::sign(&key, seed).as_ref().to_vec());
    while out.len() < len {
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(&a);
        ctx.update(seed);
        out.extend_from_slice(ctx.sign().as_ref());
        a = Zeroizing::new(hmac::sign(&key, &a).as_ref().to_vec());
    }
    out.truncate(len);
    out
}

/// Symmetric keys of one direction of a secure channel: signing key, encrypting key and IV.
///
/// The raw key bytes are zeroized on drop; the aws-lc key schedules are cleansed by aws-lc.
pub struct SymmetricKeys {
    policy: SecurityPolicy,
    signing_key: Zeroizing<Vec<u8>>,
    encrypting_key: Zeroizing<Vec<u8>>,
    iv: [u8; AES_BLOCK],
    hmac: Option<hmac::Key>,
    cipher: Option<(EncryptingKey, DecryptingKey)>,
}

impl Drop for SymmetricKeys {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.iv.zeroize();
    }
}

impl std::fmt::Debug for SymmetricKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SymmetricKeys")
            .field("policy", &self.policy)
            .field("signing_key", &"<redacted>")
            .field("encrypting_key", &"<redacted>")
            .field("iv", &"<redacted>")
            .finish()
    }
}

impl Clone for SymmetricKeys {
    fn clone(&self) -> Self {
        Self::new(self.policy, &self.signing_key, &self.encrypting_key, self.iv())
            .unwrap_or_else(|_| Self::none())
    }
}

impl SymmetricKeys {
    fn none() -> Self {
        Self {
            policy: SecurityPolicy::None,
            signing_key: Zeroizing::new(Vec::new()),
            encrypting_key: Zeroizing::new(Vec::new()),
            iv: [0; AES_BLOCK],
            hmac: None,
            cipher: None,
        }
    }

    /// Builds keys from raw material. Lengths must match the policy
    /// (see [`SecurityPolicy::derive_keys`]); for the ECC policies the encrypting key and the IV
    /// may both be empty (mode `Sign`).
    pub fn new(
        policy: SecurityPolicy,
        signing_key: &[u8],
        encrypting_key: &[u8],
        iv: &[u8],
    ) -> Result<Self, CryptoError> {
        if policy.is_none() {
            return if signing_key.is_empty() && encrypting_key.is_empty() && iv.is_empty() {
                Ok(Self::none())
            } else {
                Err(CryptoError::InvalidArgument("policy None has no keys"))
            };
        }
        let alg = policy
            .hmac_algorithm()
            .ok_or(CryptoError::InvalidArgument("policy None has no keys"))?;
        if signing_key.len() != policy.symmetric_signing_key_length() {
            return Err(CryptoError::InvalidArgument("invalid symmetric key lengths"));
        }
        // ECC channels in mode Sign have no encrypting key and no IV
        if policy.is_ecc() && encrypting_key.is_empty() && iv.is_empty() {
            return Ok(Self {
                policy,
                signing_key: Zeroizing::new(signing_key.to_vec()),
                encrypting_key: Zeroizing::new(Vec::new()),
                iv: [0; AES_BLOCK],
                hmac: Some(hmac::Key::new(alg, signing_key)),
                cipher: None,
            });
        }
        if encrypting_key.len() != policy.symmetric_encryption_key_length() || iv.len() != AES_BLOCK {
            return Err(CryptoError::InvalidArgument("invalid symmetric key lengths"));
        }
        let aes = if encrypting_key.len() == 16 {
            &AES_128
        } else {
            &AES_256
        };
        let bad = |_| CryptoError::InvalidArgument("invalid AES key");
        let enc =
            EncryptingKey::cbc(UnboundCipherKey::new(aes, encrypting_key).map_err(bad)?).map_err(bad)?;
        let dec =
            DecryptingKey::cbc(UnboundCipherKey::new(aes, encrypting_key).map_err(bad)?).map_err(bad)?;
        let mut iv_arr = [0u8; AES_BLOCK];
        iv_arr.copy_from_slice(iv);
        Ok(Self {
            policy,
            signing_key: Zeroizing::new(signing_key.to_vec()),
            encrypting_key: Zeroizing::new(encrypting_key.to_vec()),
            iv: iv_arr,
            hmac: Some(hmac::Key::new(alg, signing_key)),
            cipher: Some((enc, dec)),
        })
    }

    /// Policy these keys were derived for.
    pub fn policy(&self) -> SecurityPolicy {
        self.policy
    }

    /// Signing key bytes.
    pub fn signing_key(&self) -> &[u8] {
        &self.signing_key
    }

    /// Encrypting key bytes.
    pub fn encrypting_key(&self) -> &[u8] {
        &self.encrypting_key
    }

    /// Initialization vector (empty for `None` and for sign-only ECC keys).
    pub fn iv(&self) -> &[u8] {
        if self.cipher.is_none() { &[] } else { &self.iv }
    }

    /// True when these keys can encrypt (not `None`, not sign-only ECC keys).
    pub fn can_encrypt(&self) -> bool {
        self.cipher.is_some()
    }

    fn checked_hmac(&self, policy: SecurityPolicy) -> Result<&hmac::Key, CryptoError> {
        if self.policy != policy {
            return Err(CryptoError::InvalidArgument(
                "keys were derived for another policy",
            ));
        }
        self.hmac
            .as_ref()
            .ok_or(CryptoError::InvalidArgument("no signing key"))
    }

    fn checked_cipher(
        &self,
        policy: SecurityPolicy,
    ) -> Result<(&EncryptingKey, &DecryptingKey), CryptoError> {
        if self.policy != policy {
            return Err(CryptoError::InvalidArgument(
                "keys were derived for another policy",
            ));
        }
        self.cipher
            .as_ref()
            .map(|(e, d)| (e, d))
            .ok_or(CryptoError::InvalidArgument("no encryption key"))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn b64(s: &str) -> Vec<u8> {
        crate::encoding::base64_decode(s.as_bytes()).unwrap().to_vec()
    }

    /// P_SHA1 vector from node-opcua-crypto `test_derived_keys.ts`
    /// ("should compute key using keysize, client and server keys"), originally from
    /// <https://github.com/leandrob/node-psha1/blob/master/test/lib.index.js>.
    #[test]
    fn p_sha1_known_answer_node_opcua() {
        let secret = b64("GS5olVevYMI4vW1Df/7FUpHcJJopTszp6sodlK4/rP8=");
        let seed = b64("LmF9Mjf9lYMa9YkxZDjaRFe6iMAfReKjzhLHDx376jA=");
        let out = p_hash(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret, &seed, 32);
        assert_eq!(&*out, &b64("ZMOP1NFa5VKTQ8I2awGXDjzKP+686eujiangAgf5N+Q="));
    }

    #[test]
    fn p_hash_prefix_property() {
        let long = p_hash(hmac::HMAC_SHA256, b"my secret", b"my seed", 256);
        for len in [0, 1, 31, 32, 33, 80, 255] {
            let short = p_hash(hmac::HMAC_SHA256, b"my secret", b"my seed", len);
            assert_eq!(&short[..], &long[..len]);
        }
    }
}
