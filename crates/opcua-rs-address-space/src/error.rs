//! Error type of the address space crate.

use opcua_rs_types::{EncodingError, NodeId, StatusCode};

/// Errors returned by the address space builders and loaders.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum AddressSpaceError {
    /// A node with this id already exists.
    #[error("node {0} already exists")]
    NodeIdExists(NodeId),
    /// The node does not exist.
    #[error("node {0} does not exist")]
    NodeNotFound(NodeId),
    /// The node exists but has the wrong node class for the operation.
    #[error("node {0} has an invalid node class for this operation")]
    InvalidNodeClass(NodeId),
    /// The namespace index is not registered.
    #[error("namespace index {0} is not registered")]
    NamespaceUnknown(u16),
    /// An option or argument is invalid.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// The XML document is malformed or uses an unsupported construct.
    #[error("XML error: {0}")]
    Xml(String),
    /// A configured limit (file size, node count, depth...) was exceeded.
    #[error("limit exceeded: {0}")]
    LimitExceeded(String),
    /// Binary encoding or decoding error (embedded nodeset, extension object bodies).
    #[error("encoding error: {0}")]
    Encoding(#[from] EncodingError),
}

impl AddressSpaceError {
    /// The closest OPC UA status code (for the AddNodes / AddReferences services).
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::NodeIdExists(_) => StatusCode::BAD_NODE_ID_EXISTS,
            Self::NodeNotFound(_) => StatusCode::BAD_NODE_ID_UNKNOWN,
            Self::InvalidNodeClass(_) => StatusCode::BAD_NODE_CLASS_INVALID,
            Self::NamespaceUnknown(_) => StatusCode::BAD_NODE_ID_INVALID,
            Self::InvalidArgument(_) => StatusCode::BAD_INVALID_ARGUMENT,
            Self::Xml(_) => StatusCode::BAD_DECODING_ERROR,
            Self::LimitExceeded(_) => StatusCode::BAD_ENCODING_LIMITS_EXCEEDED,
            Self::Encoding(e) => e.status_code(),
        }
    }
}

impl From<AddressSpaceError> for StatusCode {
    fn from(e: AddressSpaceError) -> Self {
        e.status_code()
    }
}

pub(crate) fn xml_err(msg: impl Into<String>) -> AddressSpaceError {
    AddressSpaceError::Xml(msg.into())
}
