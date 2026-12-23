//! Errors of the command and its exit codes.

use std::process::ExitCode;

use opcua_rs_client::ClientError;
use opcua_rs_types::{EncodingError, StatusCode};

/// Exit codes of the command. 2 is used by the argument parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitStatus {
    /// An operation was refused by the server, or gave a bad status.
    Operation = 1,
    /// Invalid arguments or files.
    Usage = 2,
    /// The server cannot be reached, or does not answer.
    Connection = 3,
    /// Certificate, security policy or user refused.
    Security = 4,
}

impl From<ExitStatus> for ExitCode {
    fn from(s: ExitStatus) -> Self {
        ExitCode::from(s as u8)
    }
}

/// An error, shown on the standard error output.
#[derive(Debug)]
pub enum CliError {
    /// Error of the client.
    Client(ClientError),
    /// Some of the operations failed; their status has been printed.
    Partial(usize),
    /// Invalid argument, file or value.
    Usage(String),
    /// The certificate of the server is not trusted; the text explains what to do.
    Untrusted(String),
    /// The standard output cannot be written.
    Output(std::io::Error),
}

impl CliError {
    pub(crate) fn usage(message: impl Into<String>) -> Self {
        Self::Usage(message.into())
    }

    /// The exit code. Writing to a closed pipe is a normal end.
    pub fn exit_status(&self) -> ExitCode {
        match self {
            Self::Output(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
            Self::Output(_) | Self::Partial(_) => ExitStatus::Operation.into(),
            Self::Usage(_) => ExitStatus::Usage.into(),
            Self::Untrusted(_) => ExitStatus::Security.into(),
            Self::Client(e) => client_status(e).into(),
        }
    }
}

fn client_status(e: &ClientError) -> ExitStatus {
    let code = e.status_code().code();
    if code.name().is_some_and(is_security) {
        return ExitStatus::Security;
    }
    match e {
        ClientError::Channel(_) | ClientError::Timeout | ClientError::Closed => ExitStatus::Connection,
        ClientError::Config(_) => ExitStatus::Usage,
        _ if e.is_connection_error() || e.is_session_error() => ExitStatus::Connection,
        _ => ExitStatus::Operation,
    }
}

fn is_security(name: &str) -> bool {
    [
        "BadCertificate",
        "BadSecurity",
        "BadIdentityToken",
        "BadApplicationSignature",
        "BadUserSignature",
    ]
    .iter()
    .any(|p| name.starts_with(p))
        || name == "BadUserAccessDenied"
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Client(e) => {
                write!(f, "error: {e}")?;
                match e.status_code().description() {
                    Some(d) if matches!(e, ClientError::Status(_)) => write!(f, ": {d}"),
                    _ => Ok(()),
                }
            }
            Self::Partial(n) => write!(f, "error: {n} operation(s) failed"),
            Self::Usage(m) => write!(f, "error: {m}"),
            Self::Untrusted(m) => f.write_str(m),
            // nobody is reading
            Self::Output(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
            Self::Output(e) => write!(f, "error: cannot write the output: {e}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<ClientError> for CliError {
    fn from(e: ClientError) -> Self {
        Self::Client(e)
    }
}

impl From<StatusCode> for CliError {
    fn from(s: StatusCode) -> Self {
        Self::Client(s.into())
    }
}

impl From<EncodingError> for CliError {
    fn from(e: EncodingError) -> Self {
        Self::Client(e.into())
    }
}
