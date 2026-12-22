//! Transport error type.

use opcua_rs_types::{EncodingError, StatusCode};

/// Errors of the OPC UA TCP transport layer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    /// Protocol error with the OPC UA status code to report (also used for an `ERR` message
    /// received from the peer).
    #[error("{0}: {1}")]
    Status(StatusCode, String),
    /// Socket error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The connection was closed by the peer.
    #[error("connection closed")]
    Closed,
    /// A deadline expired (for instance the Hello message did not arrive in time).
    #[error("timeout")]
    Timeout,
}

impl TransportError {
    /// Shorthand for [`TransportError::Status`].
    pub fn status(code: StatusCode, reason: impl Into<String>) -> Self {
        Self::Status(code, reason.into())
    }

    /// OPC UA status code describing the error.
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Status(code, _) => *code,
            Self::Io(_) => StatusCode::BAD_COMMUNICATION_ERROR,
            Self::Closed => StatusCode::BAD_CONNECTION_CLOSED,
            Self::Timeout => StatusCode::BAD_TIMEOUT,
        }
    }
}

impl From<EncodingError> for TransportError {
    fn from(e: EncodingError) -> Self {
        Self::Status(e.status_code(), e.to_string())
    }
}

/// Result alias of this crate.
pub type TransportResult<T> = Result<T, TransportError>;
