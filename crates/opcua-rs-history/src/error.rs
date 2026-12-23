//! Errors of the storage back ends.

use opcua_rs_types::StatusCode;

/// Error of a [`HistoryStorage`](crate::HistoryStorage) operation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HistoryError {
    /// The operation is not supported by this back end.
    #[error("history operation not supported by the storage")]
    Unsupported,
    /// The database reported an error.
    #[error("history storage: {0}")]
    Backend(String),
    /// A stored value could not be decoded.
    #[error("corrupt history entry: {0}")]
    Corrupt(String),
}

impl HistoryError {
    /// The OPC UA status reported to clients (details are only logged).
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Unsupported => StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED,
            Self::Backend(_) => StatusCode::BAD_RESOURCE_UNAVAILABLE,
            Self::Corrupt(_) => StatusCode::BAD_INTERNAL_ERROR,
        }
    }
}

impl From<HistoryError> for StatusCode {
    fn from(e: HistoryError) -> Self {
        e.status_code()
    }
}

#[cfg(feature = "sqlite")]
impl From<rusqlite::Error> for HistoryError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Backend(e.to_string())
    }
}
