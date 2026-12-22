//! Error type of the crate.

use std::path::PathBuf;

/// Errors returned by the cryptographic and PKI functions of this crate.
///
/// Each variant maps to an OPC UA status code through [`CryptoError::status_code_name`].
/// Error messages never contain key material, passwords or decrypted data.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// A signature, a MAC, a decryption or a length check failed.
    #[error("security checks failed: {0}")]
    SecurityChecksFailed(&'static str),
    /// The operation is not available for this security policy (typically policy `None`).
    #[error("operation not supported by security policy {policy}: {operation}")]
    UnsupportedOperation {
        /// Security policy name.
        policy: &'static str,
        /// Operation that was requested.
        operation: &'static str,
    },
    /// An RSA key is outside the size range allowed by the security policy.
    #[error("RSA key of {bits} bits is outside the allowed range {min}..={max}")]
    KeySizeNotAllowed {
        /// Actual key size in bits.
        bits: usize,
        /// Minimum allowed key size.
        min: usize,
        /// Maximum allowed key size.
        max: usize,
    },
    /// A private key could not be parsed or used.
    #[error("invalid private key: {0}")]
    InvalidKey(&'static str),
    /// A certificate could not be parsed or is structurally invalid.
    #[error("invalid certificate: {0}")]
    CertificateInvalid(String),
    /// The certificate is outside its validity period.
    #[error("certificate is expired or not yet valid")]
    CertificateTimeInvalid,
    /// An issuer certificate of the chain is outside its validity period.
    #[error("issuer certificate is expired or not yet valid")]
    CertificateIssuerTimeInvalid,
    /// The certificate (and its chain) is not in the trust list.
    #[error("certificate is not trusted")]
    CertificateUntrusted,
    /// An issuer certificate needed to build the chain is missing.
    #[error("certificate chain is incomplete")]
    CertificateChainIncomplete,
    /// The application URI of the certificate does not match the expected one.
    #[error("certificate application URI does not match")]
    CertificateUriInvalid,
    /// The host name does not match any DNS name / IP address of the certificate.
    #[error("certificate host name does not match")]
    CertificateHostNameInvalid,
    /// The certificate has been revoked by its issuer.
    #[error("certificate has been revoked")]
    CertificateRevoked,
    /// An issuer certificate of the chain has been revoked.
    #[error("issuer certificate has been revoked")]
    CertificateIssuerRevoked,
    /// No revocation list is available for the issuer of the certificate.
    #[error("revocation status of the certificate is unknown")]
    CertificateRevocationUnknown,
    /// No revocation list is available for an issuer of the chain.
    #[error("revocation status of an issuer certificate is unknown")]
    CertificateIssuerRevocationUnknown,
    /// The key usage / extended key usage does not allow the requested use.
    #[error("certificate use not allowed: {0}")]
    CertificateUseNotAllowed(&'static str),
    /// An issuer certificate is not allowed to sign certificates.
    #[error("issuer certificate use not allowed: {0}")]
    CertificateIssuerUseNotAllowed(&'static str),
    /// The certificate does not satisfy the security policy (key size, signature algorithm).
    #[error("certificate does not satisfy the security policy: {0}")]
    CertificatePolicyCheckFailed(&'static str),
    /// A nonce has an invalid length or does not match.
    #[error("invalid nonce")]
    NonceInvalid,
    /// An encrypted user identity token secret is malformed.
    #[error("invalid identity token: {0}")]
    IdentityTokenInvalid(&'static str),
    /// A file system operation of the PKI failed.
    #[error("I/O error on {path}: {source}")]
    Io {
        /// Path concerned.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
    /// Certificate generation failed.
    #[error("certificate generation failed: {0}")]
    CertificateGeneration(String),
    /// Password hashing failed or the parameters are invalid.
    #[error("password hashing failed: {0}")]
    PasswordHash(&'static str),
    /// The random number generator failed.
    #[error("random number generator failure")]
    Rng,
    /// Invalid argument supplied by the caller.
    #[error("invalid argument: {0}")]
    InvalidArgument(&'static str),
}

impl CryptoError {
    /// Name of the OPC UA status code this error maps to (e.g. `"BadCertificateUntrusted"`).
    ///
    /// The numeric value is defined in `opcua-rs-types`; this crate deliberately does not
    /// depend on it.
    pub fn status_code_name(&self) -> &'static str {
        match self {
            Self::SecurityChecksFailed(_) | Self::InvalidKey(_) => "BadSecurityChecksFailed",
            Self::UnsupportedOperation { .. } => "BadSecurityPolicyRejected",
            Self::KeySizeNotAllowed { .. } | Self::CertificatePolicyCheckFailed(_) => {
                "BadCertificatePolicyCheckFailed"
            }
            Self::CertificateInvalid(_) => "BadCertificateInvalid",
            Self::CertificateTimeInvalid => "BadCertificateTimeInvalid",
            Self::CertificateIssuerTimeInvalid => "BadCertificateIssuerTimeInvalid",
            Self::CertificateUntrusted => "BadCertificateUntrusted",
            Self::CertificateChainIncomplete => "BadCertificateChainIncomplete",
            Self::CertificateUriInvalid => "BadCertificateUriInvalid",
            Self::CertificateHostNameInvalid => "BadCertificateHostNameInvalid",
            Self::CertificateRevoked => "BadCertificateRevoked",
            Self::CertificateIssuerRevoked => "BadCertificateIssuerRevoked",
            Self::CertificateRevocationUnknown => "BadCertificateRevocationUnknown",
            Self::CertificateIssuerRevocationUnknown => "BadCertificateIssuerRevocationUnknown",
            Self::CertificateUseNotAllowed(_) => "BadCertificateUseNotAllowed",
            Self::CertificateIssuerUseNotAllowed(_) => "BadCertificateIssuerUseNotAllowed",
            Self::NonceInvalid => "BadNonceInvalid",
            Self::IdentityTokenInvalid(_) => "BadIdentityTokenInvalid",
            Self::Io { .. }
            | Self::CertificateGeneration(_)
            | Self::PasswordHash(_)
            | Self::Rng
            | Self::InvalidArgument(_) => "BadInternalError",
        }
    }

    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
