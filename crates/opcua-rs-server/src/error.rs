//! Server errors.

use opcua_rs_address_space::AddressSpaceError;
use opcua_rs_crypto::CryptoError;

/// Errors of [`ServerBuilder::build`](crate::ServerBuilder::build) and
/// [`Server::start`](crate::Server::start).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ServerError {
    /// Invalid configuration.
    #[error("invalid server configuration: {0}")]
    Config(String),
    /// Certificate / PKI error.
    #[error("certificate error: {0}")]
    Crypto(#[from] CryptoError),
    /// Address space error.
    #[error("address space error: {0}")]
    AddressSpace(#[from] AddressSpaceError),
    /// Socket error (bind).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
