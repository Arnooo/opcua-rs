//! Error type of the secure channel.

use opcua_rs_crypto::CryptoError;
use opcua_rs_transport::TransportError;
use opcua_rs_types::{EncodingError, ServiceResponse, StatusCode};

/// Errors of the secure channel layer.
#[derive(Debug, thiserror::Error)]
pub enum ChannelError {
    /// Protocol or security error with the OPC UA status code describing it. Also used for
    /// an `ERR` message or an abort chunk received from the peer, and by
    /// [`fault_to_error`] for service faults.
    #[error("{0}: {1}")]
    Status(StatusCode, String),
    /// Socket error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The channel is closed (CloseSecureChannel, disconnection, or closed locally).
    #[error("secure channel closed")]
    Closed,
    /// The request (or the connection / handshake) did not complete in time.
    #[error("timeout")]
    Timeout,
}

impl ChannelError {
    /// Shorthand for [`ChannelError::Status`].
    pub fn status(code: StatusCode, reason: impl Into<String>) -> Self {
        Self::Status(code, reason.into())
    }

    /// OPC UA status code describing the error: the code of `Status`,
    /// `BadCommunicationError` for `Io`, `BadSecureChannelClosed` for `Closed` and
    /// `BadTimeout` for `Timeout`.
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Status(code, _) => *code,
            Self::Io(_) => StatusCode::BAD_COMMUNICATION_ERROR,
            Self::Closed => StatusCode::BAD_SECURE_CHANNEL_CLOSED,
            Self::Timeout => StatusCode::BAD_TIMEOUT,
        }
    }

    /// A copy of the error suitable to report to several waiters (`Io` becomes `Status`).
    pub(crate) fn duplicate(&self) -> Self {
        match self {
            Self::Status(c, r) => Self::Status(*c, r.clone()),
            Self::Io(e) => Self::Status(StatusCode::BAD_COMMUNICATION_ERROR, e.to_string()),
            Self::Closed => Self::Closed,
            Self::Timeout => Self::Timeout,
        }
    }
}

impl From<TransportError> for ChannelError {
    fn from(e: TransportError) -> Self {
        match e {
            TransportError::Status(c, r) => Self::Status(c, r),
            TransportError::Io(e) => Self::Io(e),
            TransportError::Closed => Self::Closed,
            TransportError::Timeout => Self::Timeout,
            other => Self::Status(other.status_code(), other.to_string()),
        }
    }
}

impl From<EncodingError> for ChannelError {
    fn from(e: EncodingError) -> Self {
        Self::Status(e.status_code(), e.to_string())
    }
}

impl From<CryptoError> for ChannelError {
    fn from(e: CryptoError) -> Self {
        let code =
            StatusCode::from_name(e.status_code_name()).unwrap_or(StatusCode::BAD_SECURITY_CHECKS_FAILED);
        Self::Status(code, e.to_string())
    }
}

/// Turns a `ServiceFault` into an error: `Ok(response)` for regular responses (even when
/// their `serviceResult` is bad),
/// `Err(ChannelError::Status(service_result, ..))` for [`ServiceResponse::ServiceFault`].
pub fn fault_to_error(response: ServiceResponse) -> Result<ServiceResponse, ChannelError> {
    if response.is_service_fault() {
        let code = response.service_result();
        return Err(ChannelError::Status(code, format!("service fault: {code}")));
    }
    Ok(response)
}

/// Result alias of this crate.
pub type ChannelResult<T> = Result<T, ChannelError>;
