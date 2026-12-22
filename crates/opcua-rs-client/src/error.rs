//! Error type of the client.

use opcua_rs_crypto::CryptoError;
use opcua_rs_secure_channel::ChannelError;
use opcua_rs_types::{EncodingError, StatusCode};

/// Errors returned by the client, sessions and subscriptions.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// The server answered with a bad status: a `ServiceFault`, a bad `serviceResult` in the
    /// response header, or a bad result for a single operation where the API returns one
    /// value (for instance [`Session::translate_browse_path`](crate::Session::translate_browse_path)).
    /// Also used for security checks failed locally (`BadSecurityChecksFailed`,
    /// `BadCertificateUntrusted`, `BadNonceInvalid`, ...).
    #[error("{0}")]
    Status(StatusCode),
    /// Secure channel / transport error (connection lost, `ERR` message from the server,
    /// ...). Requests in flight when the connection breaks fail with this variant.
    #[error("secure channel: {0}")]
    Channel(ChannelError),
    /// The request did not complete within the request timeout.
    #[error("request timed out")]
    Timeout,
    /// The session (or subscription) was closed by the application.
    #[error("session closed")]
    Closed,
    /// Invalid configuration or argument.
    #[error("configuration error: {0}")]
    Config(String),
}

impl ClientError {
    /// OPC UA status code describing the error (`BadTimeout`, `BadSessionClosed`,
    /// `BadConfigurationError`, the channel status code, ...).
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Status(code) => *code,
            Self::Channel(e) => e.status_code(),
            Self::Timeout => StatusCode::BAD_TIMEOUT,
            Self::Closed => StatusCode::BAD_SESSION_CLOSED,
            Self::Config(_) => StatusCode::BAD_CONFIGURATION_ERROR,
        }
    }

    /// `true` when the error means the connection to the server is (probably) broken and
    /// a reconnection should be attempted.
    pub fn is_connection_error(&self) -> bool {
        match self {
            Self::Channel(e) => is_connection_status(e.status_code()),
            Self::Status(code) => is_connection_status(*code),
            _ => false,
        }
    }

    /// `true` when the server says the session no longer exists.
    pub fn is_session_error(&self) -> bool {
        is_session_status(self.status_code())
    }
}

/// Status codes meaning the connection is lost.
pub(crate) fn is_connection_status(code: StatusCode) -> bool {
    [
        StatusCode::BAD_COMMUNICATION_ERROR,
        StatusCode::BAD_CONNECTION_CLOSED,
        StatusCode::BAD_SECURE_CHANNEL_CLOSED,
        StatusCode::BAD_SECURE_CHANNEL_ID_INVALID,
        StatusCode::BAD_SECURE_CHANNEL_TOKEN_UNKNOWN,
        StatusCode::BAD_TCP_SECURE_CHANNEL_UNKNOWN,
        StatusCode::BAD_NOT_CONNECTED,
        StatusCode::BAD_SERVER_HALTED,
        StatusCode::BAD_TCP_INTERNAL_ERROR,
        StatusCode::BAD_SHUTDOWN,
    ]
    .contains(&code.code())
}

/// Status codes meaning the session is gone on the server side.
pub(crate) fn is_session_status(code: StatusCode) -> bool {
    [
        StatusCode::BAD_SESSION_ID_INVALID,
        StatusCode::BAD_SESSION_CLOSED,
        StatusCode::BAD_SESSION_NOT_ACTIVATED,
    ]
    .contains(&code.code())
}

impl From<ChannelError> for ClientError {
    fn from(e: ChannelError) -> Self {
        match e {
            ChannelError::Timeout => Self::Timeout,
            other => Self::Channel(other),
        }
    }
}

impl From<StatusCode> for ClientError {
    fn from(code: StatusCode) -> Self {
        Self::Status(code)
    }
}

impl From<EncodingError> for ClientError {
    fn from(e: EncodingError) -> Self {
        Self::Status(e.status_code())
    }
}

impl From<CryptoError> for ClientError {
    fn from(e: CryptoError) -> Self {
        Self::Status(
            StatusCode::from_name(e.status_code_name()).unwrap_or(StatusCode::BAD_SECURITY_CHECKS_FAILED),
        )
    }
}

/// Result alias of this crate.
pub type ClientResult<T> = Result<T, ClientError>;
