//! User identity token secrets of the ECC security policies: the `EccEncryptedSecret` of
//! OPC 10000-4 §7.41.2.5 and the signed ephemeral key (`EphemeralKeyType`, OPC 10000-4 §7.15)
//! that the receiver (the server) gives first in the `ECDHKey` additional header of the
//! CreateSession / ActivateSession responses (OPC 10000-6 §6.8.2).
//!
//! ECC policies cannot encrypt with the public key of a certificate. The server sends the
//! public key of an ephemeral key signed with its application certificate; the client makes
//! its own ephemeral key, and the key that encrypts the secret comes from ECDH and HKDF:
//!
//! ```text
//! salt          = L | "opcua-secret" | SenderPublicKey | ReceiverPublicKey
//! key | IV      = HKDF(salt, shared secret, info = salt, L = key length + 16)
//!
//! TypeId (NodeId i=17546, 4-byte form) | EncodingMask (0x01) | Length (Int32)
//! SecurityPolicyUri (String) | SignerCertificate (ByteString) | SigningTime (DateTime)
//! KeyDataLength (UInt16) | SenderPublicKey (ByteString) | ReceiverPublicKey (ByteString)
//! AES-CBC( Nonce (ByteString) | Secret (ByteString) | PayloadPadding | PayloadPaddingSize (UInt16) )
//! Signature (ECDSA r | s of the sender application key over everything before it)
//! ```
//!
//! Same layout and checks as node-opcua (`ecc_encrypted_secret.ts`) and UA-.NETStandard.

use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::cipher::{
    AES_128, AES_256, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::iv::FixedLength;
use zeroize::Zeroizing;

use crate::ecc::{SECRET_LABEL, derive_key_data, key_derivation_salt};
use crate::{Certificate, CryptoError, EphemeralKey, PrivateKey, SecurityPolicy};

/// Numeric identifier of the `EccEncryptedSecret` DataType (namespace 0).
pub const ECC_ENCRYPTED_SECRET_TYPE_ID: u16 = 17546;
/// Maximum size of an `EccEncryptedSecret` accepted (64 KiB).
const MAX_ENCRYPTED_SECRET: usize = 64 * 1024;
/// AES block size, also the IV length.
const BLOCK: usize = 16;
/// 100 ns ticks between 1601-01-01 and 1970-01-01.
const TICKS_AT_UNIX_EPOCH: i64 = 116_444_736_000_000_000;

fn invalid(msg: &'static str) -> CryptoError {
    CryptoError::IdentityTokenInvalid(msg)
}

fn ecc_curve(policy: SecurityPolicy) -> Result<crate::EccCurve, CryptoError> {
    policy.ecc_curve().ok_or(CryptoError::UnsupportedOperation {
        policy: policy.name(),
        operation: "EccEncryptedSecret",
    })
}

/// Signs the public key of an ephemeral key with the application key (the `signature` of an
/// `EphemeralKeyType`).
pub fn sign_ephemeral_key(
    policy: SecurityPolicy,
    key: &PrivateKey,
    ephemeral: &EphemeralKey,
) -> Result<Vec<u8>, CryptoError> {
    ecc_curve(policy)?;
    policy.asymmetric_sign(key, ephemeral.public_key())
}

/// Verifies the signature of the public key of an `EphemeralKeyType` with the application
/// certificate of its owner.
pub fn verify_ephemeral_key(
    policy: SecurityPolicy,
    cert: &Certificate,
    public_key: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let curve = ecc_curve(policy)?;
    if public_key.len() != curve.public_key_size() {
        return Err(CryptoError::NonceInvalid);
    }
    policy.asymmetric_verify(cert, public_key, signature)
}

fn put_bytes(out: &mut Vec<u8>, value: Option<&[u8]>) -> Result<(), CryptoError> {
    match value {
        None => out.extend_from_slice(&(-1i32).to_le_bytes()),
        Some(v) => {
            let len = i32::try_from(v.len()).map_err(|_| CryptoError::InvalidArgument("field too large"))?;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(v);
        }
    }
    Ok(())
}

fn now_ticks() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let ticks = i64::try_from(since.as_nanos() / 100).unwrap_or(i64::MAX - TICKS_AT_UNIX_EPOCH);
    ticks.saturating_add(TICKS_AT_UNIX_EPOCH)
}

/// Key and IV of a secret.
fn secret_keys(
    policy: SecurityPolicy,
    shared_secret: &[u8],
    sender_public_key: &[u8],
    receiver_public_key: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, [u8; BLOCK]), CryptoError> {
    let curve = ecc_curve(policy)?;
    let key_len = policy.symmetric_encryption_key_length();
    let len = key_len + BLOCK;
    let salt = key_derivation_salt(SECRET_LABEL, len, sender_public_key, receiver_public_key)?;
    let data = derive_key_data(curve, shared_secret, &salt, len)?;
    let (key, iv) = data
        .split_at_checked(key_len)
        .ok_or(CryptoError::InvalidArgument("key data too short"))?;
    let iv: [u8; BLOCK] = iv
        .try_into()
        .map_err(|_| CryptoError::InvalidArgument("key data too short"))?;
    Ok((Zeroizing::new(key.to_vec()), iv))
}

fn aes(key: &[u8]) -> Result<UnboundCipherKey, CryptoError> {
    let alg = if key.len() == 16 { &AES_128 } else { &AES_256 };
    UnboundCipherKey::new(alg, key).map_err(|_| CryptoError::InvalidArgument("invalid AES key"))
}

/// Parameters of [`encrypt_ecc_user_secret_with`], for known-answer tests.
#[derive(Debug)]
pub struct EccSecretOptions<'a> {
    /// Ephemeral key of the sender (default: a new random key).
    pub sender_key: Option<&'a EphemeralKey>,
    /// `SigningTime` as 100 ns ticks since 1601-01-01 (default: now).
    pub signing_time: Option<i64>,
}

/// Encrypts a user secret (password) for a server that announced the ephemeral public key
/// `receiver_public_key` (its `ECDHKey`), as an `EccEncryptedSecret` signed with the client
/// application key `signing_key`.
///
/// `signing_certificate` is the DER certificate (chain) written in the secret; pass `None`
/// (null) when the receiver knows it, which is the case of a client sending a user token on
/// its own secure channel. `nonce` is the last server nonce (CreateSession /
/// ActivateSession).
pub fn encrypt_ecc_user_secret(
    policy: SecurityPolicy,
    signing_key: &PrivateKey,
    signing_certificate: Option<&[u8]>,
    receiver_public_key: &[u8],
    secret: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    encrypt_ecc_user_secret_with(
        policy,
        signing_key,
        signing_certificate,
        receiver_public_key,
        secret,
        nonce,
        &EccSecretOptions {
            sender_key: None,
            signing_time: None,
        },
    )
}

/// [`encrypt_ecc_user_secret`] with an explicit sender ephemeral key and signing time.
pub fn encrypt_ecc_user_secret_with(
    policy: SecurityPolicy,
    signing_key: &PrivateKey,
    signing_certificate: Option<&[u8]>,
    receiver_public_key: &[u8],
    secret: &[u8],
    nonce: &[u8],
    options: &EccSecretOptions<'_>,
) -> Result<Vec<u8>, CryptoError> {
    let curve = ecc_curve(policy)?;
    policy.check_private_key(signing_key)?;
    if secret.len().saturating_add(nonce.len()) > MAX_ENCRYPTED_SECRET / 2 {
        return Err(CryptoError::InvalidArgument("user secret too large"));
    }
    let generated;
    let sender = match options.sender_key {
        Some(k) => k,
        None => {
            generated = EphemeralKey::generate(curve)?;
            &generated
        }
    };
    if sender.curve() != curve {
        return Err(CryptoError::InvalidArgument(
            "ephemeral key is not on the curve of the security policy",
        ));
    }
    let shared = sender.shared_secret(receiver_public_key)?;
    let (key, iv) = secret_keys(policy, &shared, sender.public_key(), receiver_public_key)?;

    // payload: Nonce | Secret | PayloadPadding | PayloadPaddingSize
    let data_len = 4 + nonce.len() + 4 + secret.len() + 2;
    let mut padding = (BLOCK - data_len % BLOCK) % BLOCK;
    if padding + secret.len() < BLOCK {
        padding += BLOCK;
    }
    let mut payload = Zeroizing::new(Vec::with_capacity(data_len + padding));
    put_bytes(&mut payload, Some(nonce))?;
    put_bytes(&mut payload, Some(secret))?;
    let pad_byte = u8::try_from(padding & 0xff).map_err(|_| CryptoError::InvalidArgument("padding"))?;
    let padded_len = payload.len() + padding;
    payload.resize(padded_len, pad_byte);
    let pad_size = u16::try_from(padding).map_err(|_| CryptoError::InvalidArgument("padding"))?;
    payload.extend_from_slice(&pad_size.to_le_bytes());

    let mut key_data = Vec::new();
    put_bytes(&mut key_data, Some(sender.public_key()))?;
    put_bytes(&mut key_data, Some(receiver_public_key))?;
    let key_data_len =
        u16::try_from(key_data.len()).map_err(|_| CryptoError::InvalidArgument("key data too large"))?;
    let mut policy_header = Vec::new();
    put_bytes(&mut policy_header, Some(policy.uri().as_bytes()))?;
    put_bytes(&mut policy_header, signing_certificate.filter(|c| !c.is_empty()))?;
    policy_header.extend_from_slice(&options.signing_time.unwrap_or_else(now_ticks).to_le_bytes());
    policy_header.extend_from_slice(&key_data_len.to_le_bytes());
    policy_header.extend_from_slice(&key_data);

    let signature_len = policy.asymmetric_signature_size(signing_key.key_bits());
    let length = i32::try_from(policy_header.len() + payload.len() + signature_len)
        .map_err(|_| CryptoError::InvalidArgument("user secret too large"))?;
    let [lo, hi] = ECC_ENCRYPTED_SECRET_TYPE_ID.to_le_bytes();
    let mut out = Vec::with_capacity(9 + policy_header.len() + payload.len() + signature_len);
    out.extend_from_slice(&[0x01, 0x00, lo, hi, 0x01]);
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&policy_header);
    let start = out.len();
    out.extend_from_slice(&payload);
    let enc = EncryptingKey::cbc(aes(&key)?).map_err(|_| CryptoError::InvalidArgument("invalid AES key"))?;
    let encrypted = out
        .get_mut(start..)
        .ok_or(CryptoError::InvalidArgument("user secret too large"))?;
    enc.less_safe_encrypt(encrypted, EncryptionContext::Iv128(FixedLength::from(iv)))
        .map_err(|_| CryptoError::SecurityChecksFailed("encryption failed"))?;
    let signature = policy.asymmetric_sign(signing_key, &out)?;
    if signature.len() != signature_len {
        return Err(CryptoError::SecurityChecksFailed("unexpected signature size"));
    }
    out.extend_from_slice(&signature);
    Ok(out)
}

/// A bounded reader of the OPC UA binary encoding.
struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], CryptoError> {
        let end = self
            .offset
            .checked_add(n)
            .ok_or(invalid("EccEncryptedSecret too short"))?;
        let v = self
            .data
            .get(self.offset..end)
            .ok_or(invalid("EccEncryptedSecret too short"))?;
        self.offset = end;
        Ok(v)
    }

    fn i32(&mut self) -> Result<i32, CryptoError> {
        let b = self.bytes(4)?;
        Ok(i32::from_le_bytes(
            b.try_into()
                .map_err(|_| invalid("EccEncryptedSecret too short"))?,
        ))
    }

    fn byte_string(&mut self) -> Result<&'a [u8], CryptoError> {
        match self.i32()? {
            -1 => Ok(&[]),
            n => {
                let n = usize::try_from(n).map_err(|_| invalid("invalid length in EccEncryptedSecret"))?;
                self.bytes(n)
            }
        }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }
}

/// Decrypts an `EccEncryptedSecret` received by the server that gave `receiver_key` (its
/// ephemeral key) to the client of certificate `sender_certificate` (the client certificate of
/// the secure channel / session). Checks, in order: type id, encoding, length, policy URI,
/// signer certificate (when present, its leaf must be `sender_certificate`), length of the
/// encrypted part, **signature** (before any decryption), receiver public key, sender public
/// key (on the curve), padding and finally the nonce (`expected_nonce`, constant time).
/// Returns only the secret.
pub fn decrypt_ecc_user_secret(
    policy: SecurityPolicy,
    receiver_key: &EphemeralKey,
    sender_certificate: &Certificate,
    data: &[u8],
    expected_nonce: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let curve = ecc_curve(policy)?;
    if receiver_key.curve() != curve {
        return Err(CryptoError::InvalidArgument(
            "ephemeral key is not on the curve of the security policy",
        ));
    }
    if data.len() > MAX_ENCRYPTED_SECRET {
        return Err(invalid("EccEncryptedSecret too large"));
    }
    policy
        .check_certificate(sender_certificate)
        .map_err(|_| invalid("the sender certificate is not on the curve of the security policy"))?;
    let signature_len = policy.asymmetric_signature_size(sender_certificate.key_bits());
    let mut r = Reader { data, offset: 0 };
    let [lo, hi] = ECC_ENCRYPTED_SECRET_TYPE_ID.to_le_bytes();
    if r.bytes(5)? != [0x01, 0x00, lo, hi, 0x01] {
        return Err(invalid("not an EccEncryptedSecret"));
    }
    let length = usize::try_from(r.i32()?).map_err(|_| invalid("invalid EccEncryptedSecret length"))?;
    if length != r.remaining() {
        return Err(invalid("invalid EccEncryptedSecret length"));
    }
    let uri = r.byte_string()?;
    let signer = r.byte_string()?;
    let _signing_time = r.bytes(8)?;
    // KeyDataLength is redundant (the keys carry their lengths, everything is signed): not
    // checked, like node-opcua, since stacks count it differently.
    let _key_data_len = r.bytes(2)?;
    let sender_public_key = r.byte_string()?;
    let receiver_public_key = r.byte_string()?;
    if uri != policy.uri().as_bytes() {
        return Err(invalid("EccEncryptedSecret for another security policy"));
    }
    if !signer.is_empty() {
        let leaf = Certificate::chain_from_der(signer)
            .ok()
            .and_then(|c| c.into_iter().next())
            .ok_or(invalid("malformed signer certificate"))?;
        if leaf.as_der() != sender_certificate.as_der() {
            return Err(invalid("EccEncryptedSecret signed by another certificate"));
        }
    }
    let encrypted_len = r
        .remaining()
        .checked_sub(signature_len)
        .filter(|&n| n >= BLOCK && n.is_multiple_of(BLOCK))
        .ok_or(invalid("invalid length of the encrypted part"))?;
    let encrypted = r.bytes(encrypted_len)?;
    let signature = r.bytes(signature_len)?;
    let signed = data
        .get(..data.len() - signature_len)
        .ok_or(invalid("EccEncryptedSecret too short"))?;
    policy
        .asymmetric_verify(sender_certificate, signed, signature)
        .map_err(|_| invalid("invalid EccEncryptedSecret signature"))?;
    verify_slices_are_equal(receiver_public_key, receiver_key.public_key())
        .map_err(|_| invalid("EccEncryptedSecret for another ephemeral key"))?;
    let shared = receiver_key
        .shared_secret(sender_public_key)
        .map_err(|_| invalid("invalid sender ephemeral key"))?;
    let (key, iv) = secret_keys(policy, &shared, sender_public_key, receiver_public_key)?;
    let mut payload = Zeroizing::new(encrypted.to_vec());
    let dec = DecryptingKey::cbc(aes(&key)?).map_err(|_| CryptoError::InvalidArgument("invalid AES key"))?;
    dec.decrypt(&mut payload, DecryptionContext::Iv128(FixedLength::from(iv)))
        .map_err(|_| invalid("cannot decrypt the user secret"))?;

    let mut p = Reader {
        data: &payload,
        offset: 0,
    };
    let nonce = p.byte_string()?;
    let secret = p.byte_string()?;
    let (_, pad_size) = payload
        .split_last_chunk::<2>()
        .ok_or(invalid("invalid user secret payload"))?;
    let pad_size = usize::from(u16::from_le_bytes(*pad_size));
    if p.remaining() != pad_size + 2 {
        return Err(invalid("invalid user secret payload"));
    }
    let padding = p.bytes(pad_size)?;
    if padding.iter().any(|&b| usize::from(b) != pad_size & 0xff) {
        return Err(invalid("invalid user secret padding"));
    }
    verify_slices_are_equal(nonce, expected_nonce).map_err(|_| CryptoError::NonceInvalid)?;
    Ok(Zeroizing::new(secret.to_vec()))
}
