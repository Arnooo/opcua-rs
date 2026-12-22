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
use aws_lc_rs::signature::{self, RsaEncoding, RsaParameters, UnparsedPublicKey};
use zeroize::Zeroizing;

use crate::{Certificate, CryptoError, PrivateKey};

/// AES block size, also the size of the derived initialization vector.
const AES_BLOCK: usize = 16;
/// HMAC-SHA256 output size.
const HMAC_SHA256_LEN: usize = 32;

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
}

impl SecurityPolicy {
    /// All supported policies.
    pub const ALL: [SecurityPolicy; 4] = [
        Self::None,
        Self::Basic256Sha256,
        Self::Aes128Sha256RsaOaep,
        Self::Aes256Sha256RsaPss,
    ];

    /// Security policy URI.
    pub fn uri(&self) -> &'static str {
        match self {
            Self::None => "http://opcfoundation.org/UA/SecurityPolicy#None",
            Self::Basic256Sha256 => "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
            Self::Aes128Sha256RsaOaep => "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep",
            Self::Aes256Sha256RsaPss => "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss",
        }
    }

    /// Short name (the URI fragment), e.g. `"Basic256Sha256"`.
    pub fn name(&self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Basic256Sha256 => "Basic256Sha256",
            Self::Aes128Sha256RsaOaep => "Aes128_Sha256_RsaOaep",
            Self::Aes256Sha256RsaPss => "Aes256_Sha256_RsaPss",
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

    /// Length of the secure channel nonces (0 for `None`, 32 otherwise).
    pub fn nonce_length(&self) -> usize {
        if self.is_none() { 0 } else { 32 }
    }

    /// Size of the symmetric signature (HMAC-SHA256: 32; `None`: 0).
    pub fn symmetric_signature_size(&self) -> usize {
        if self.is_none() { 0 } else { HMAC_SHA256_LEN }
    }

    /// Length of the derived signing key (DerivedSignatureKeyLength).
    pub fn symmetric_signing_key_length(&self) -> usize {
        if self.is_none() { 0 } else { 32 }
    }

    /// Length of the derived encryption key (16 for AES-128, 32 for AES-256).
    pub fn symmetric_encryption_key_length(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Aes128Sha256RsaOaep => 16,
            Self::Basic256Sha256 | Self::Aes256Sha256RsaPss => 32,
        }
    }

    /// Symmetric encryption block size (1 for `None`, 16 for AES).
    pub fn symmetric_block_size(&self) -> usize {
        if self.is_none() { 1 } else { AES_BLOCK }
    }

    /// RSA encryption padding, `None` for policy `None`.
    pub fn asymmetric_padding(&self) -> Option<RsaPadding> {
        match self {
            Self::None => None,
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
    pub fn derive_keys(&self, secret: &[u8], seed: &[u8]) -> SymmetricKeys {
        if self.is_none() {
            return SymmetricKeys::none();
        }
        let sig_len = self.symmetric_signing_key_length();
        let enc_len = self.symmetric_encryption_key_length();
        let material = p_hash(hmac::HMAC_SHA256, secret, seed, sig_len + enc_len + AES_BLOCK);
        let signing = material.get(..sig_len).unwrap_or_default();
        let encrypting = material.get(sig_len..sig_len + enc_len).unwrap_or_default();
        let iv = material.get(sig_len + enc_len..).unwrap_or_default();
        // Lengths are correct by construction; `new` cannot fail here.
        SymmetricKeys::new(*self, signing, encrypting, iv).unwrap_or_else(|_| SymmetricKeys::none())
    }

    /// HMAC-SHA256 of `data` with the signing key (empty for `None`).
    pub fn symmetric_sign(&self, keys: &SymmetricKeys, data: &[u8]) -> Vec<u8> {
        match (&keys.hmac, self.is_none() || keys.policy != *self) {
            (Some(key), false) => hmac::sign(key, data).as_ref().to_vec(),
            _ => Vec::new(),
        }
    }

    /// Verifies an HMAC-SHA256 signature in constant time.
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
        if signature.len() != HMAC_SHA256_LEN {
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
        }
    }

    /// URI of the asymmetric encryption algorithm (empty for `None`).
    pub fn asymmetric_encryption_algorithm_uri(&self) -> &'static str {
        match self {
            Self::None => "",
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep => "http://www.w3.org/2001/04/xmlenc#rsa-oaep",
            Self::Aes256Sha256RsaPss => "http://opcfoundation.org/UA/security/rsa-oaep-sha2-256",
        }
    }

    /// Allowed RSA key sizes `(min, max)` in bits; `(0, 0)` for `None`.
    pub fn min_max_key_bits(&self) -> (usize, usize) {
        if self.is_none() { (0, 0) } else { (2048, 4096) }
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
            Self::None => None,
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep => Some(&signature::RSA_PKCS1_SHA256),
            Self::Aes256Sha256RsaPss => Some(&signature::RSA_PSS_SHA256),
        }
    }

    fn verification_parameters(&self) -> Option<&'static RsaParameters> {
        match self {
            Self::None => None,
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep => Some(&signature::RSA_PKCS1_2048_8192_SHA256),
            Self::Aes256Sha256RsaPss => Some(&signature::RSA_PSS_2048_8192_SHA256),
        }
    }

    fn oaep_algorithm(&self) -> Option<&'static OaepAlgorithm> {
        match self {
            Self::None => None,
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep => Some(&OAEP_SHA1_MGF1SHA1),
            Self::Aes256Sha256RsaPss => Some(&OAEP_SHA256_MGF1SHA256),
        }
    }

    /// Signs `data` with the private key (RSA-PKCS1-v1_5-SHA256 or RSA-PSS-SHA256, salt 32).
    pub fn asymmetric_sign(&self, key: &PrivateKey, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let encoding = self
            .signing_encoding()
            .ok_or_else(|| self.unsupported("asymmetric signature"))?;
        self.check_key_bits(key.key_bits())?;
        let kp = key.signing_key();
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
        let oaep = OaepPrivateDecryptingKey::new(key.decrypting_key().clone())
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

    /// Cipher text bytes per RSA block (the key size in bytes; 0 for `None`).
    pub fn asymmetric_cipher_block_size(&self, key_bits: usize) -> usize {
        if self.is_none() { 0 } else { key_bits / 8 }
    }

    /// Asymmetric signature size (the key size in bytes; 0 for `None`).
    pub fn asymmetric_signature_size(&self, key_bits: usize) -> usize {
        if self.is_none() { 0 } else { key_bits / 8 }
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
        Self::new(self.policy, &self.signing_key, &self.encrypting_key, &self.iv)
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
    /// (see [`SecurityPolicy::derive_keys`]).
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
        if signing_key.len() != policy.symmetric_signing_key_length()
            || encrypting_key.len() != policy.symmetric_encryption_key_length()
            || iv.len() != AES_BLOCK
        {
            return Err(CryptoError::InvalidArgument("invalid symmetric key lengths"));
        }
        let alg = if encrypting_key.len() == 16 {
            &AES_128
        } else {
            &AES_256
        };
        let bad = |_| CryptoError::InvalidArgument("invalid AES key");
        let enc =
            EncryptingKey::cbc(UnboundCipherKey::new(alg, encrypting_key).map_err(bad)?).map_err(bad)?;
        let dec =
            DecryptingKey::cbc(UnboundCipherKey::new(alg, encrypting_key).map_err(bad)?).map_err(bad)?;
        let mut iv_arr = [0u8; AES_BLOCK];
        iv_arr.copy_from_slice(iv);
        Ok(Self {
            policy,
            signing_key: Zeroizing::new(signing_key.to_vec()),
            encrypting_key: Zeroizing::new(encrypting_key.to_vec()),
            iv: iv_arr,
            hmac: Some(hmac::Key::new(hmac::HMAC_SHA256, signing_key)),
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

    /// Initialization vector (empty for `None`).
    pub fn iv(&self) -> &[u8] {
        if self.policy.is_none() { &[] } else { &self.iv }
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
