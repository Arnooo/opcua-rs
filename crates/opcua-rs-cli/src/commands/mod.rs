//! The commands talking to a server.

pub(crate) mod attributes;
pub(crate) mod browse;
pub(crate) mod discovery;
pub(crate) mod history;
pub(crate) mod subscribe;

use std::future::Future;

use opcua_rs_client::{DataValue, Session};

use crate::error::CliError;
use crate::output::Json;

/// Runs a command on a session, then closes the session whatever happened.
async fn finish<T>(
    session: &Session,
    command: impl Future<Output = Result<T, CliError>>,
) -> Result<T, CliError> {
    let result = command.await;
    let _ = session.close().await;
    result
}

/// A value, its status and timestamps, as members of a JSON object.
fn value_members(dv: &DataValue) -> Vec<(&'static str, Json)> {
    let mut m = vec![
        ("value", dv.value.as_ref().map_or(Json::Null, Json::ua)),
        ("status", status_name(dv.status())),
    ];
    if let Some(t) = dv.source_timestamp {
        m.push(("sourceTimestamp", Json::text(t)));
    }
    if let Some(t) = dv.server_timestamp {
        m.push(("serverTimestamp", Json::text(t)));
    }
    m
}

fn status_name(s: opcua_rs_client::StatusCode) -> Json {
    match s.name() {
        Some(n) if n != "Good" || s.bits() == 0 => Json::text(n),
        _ => Json::text(s),
    }
}

/// `Err(Partial)` when some operations failed.
fn check_failures(failed: usize) -> Result<(), CliError> {
    if failed == 0 {
        Ok(())
    } else {
        Err(CliError::Partial(failed))
    }
}
