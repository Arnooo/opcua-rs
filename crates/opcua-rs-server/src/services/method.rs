//! Method service set: Call.
//!
//! The handler and argument definitions are looked up under the address space read lock;
//! the arguments are validated; the handler is then called **after the lock is released**,
//! on the blocking thread pool (`spawn_blocking`): handlers may be slow and may lock the
//! address space themselves (e.g. `set_value`). Methods of one request run in order.

use std::sync::Arc;

use opcua_rs_address_space::{AccessContext, AddressSpace, MethodContext};
use opcua_rs_types::{
    Argument, CallMethodRequest, CallMethodResult, CallRequest, CallResponse, MethodId, ObjectId,
    ResponseHeader, ServiceResponse, StatusCode, Variant,
};

use super::{ResponseMemory, check_count, fault};
use crate::server::ServerInner;
use crate::session::Session;
use crate::subscription::events::condition_refresh;

fn result(status_code: StatusCode) -> CallMethodResult {
    CallMethodResult {
        status_code,
        ..Default::default()
    }
}

/// Validates the input arguments (count, then type of each).
fn check_arguments(
    space: &AddressSpace,
    expected: &[Argument],
    given: &[Variant],
) -> Result<(), CallMethodResult> {
    if given.len() < expected.len() {
        return Err(result(StatusCode::BAD_ARGUMENTS_MISSING));
    }
    if given.len() > expected.len() {
        return Err(result(StatusCode::BAD_TOO_MANY_ARGUMENTS));
    }
    let results: Vec<StatusCode> = expected
        .iter()
        .zip(given)
        .map(|(arg, v)| space.check_value(&arg.data_type, arg.value_rank, arg.array_dimensions.as_deref(), v))
        .collect();
    if results.iter().any(|s| s.is_bad()) {
        return Err(CallMethodResult {
            status_code: StatusCode::BAD_INVALID_ARGUMENT,
            input_argument_results: Some(results),
            ..Default::default()
        });
    }
    Ok(())
}

/// Server.GetMonitoredItems(subscriptionId) → (serverHandles, clientHandles), and
/// Server.ResendData(subscriptionId), answered with the calling session's subscriptions.
fn server_method(session: &Session, m: &CallMethodRequest) -> Option<CallMethodResult> {
    let is_get = m.method_id == MethodId::Server_GetMonitoredItems;
    let is_resend = m.method_id == MethodId::Server_ResendData;
    if !(is_get || is_resend) || m.object_id != ObjectId::Server {
        return None;
    }
    let args = m.input_arguments.as_deref().unwrap_or(&[]);
    let id = match args {
        [] => return Some(result(StatusCode::BAD_ARGUMENTS_MISSING)),
        [Variant::UInt32(id)] => *id,
        [_] => {
            return Some(CallMethodResult {
                status_code: StatusCode::BAD_INVALID_ARGUMENT,
                input_argument_results: Some(vec![StatusCode::BAD_TYPE_MISMATCH]),
                ..Default::default()
            });
        }
        _ => return Some(result(StatusCode::BAD_TOO_MANY_ARGUMENTS)),
    };
    let Some(sub) = session.subscriptions.get(id) else {
        return Some(result(StatusCode::BAD_SUBSCRIPTION_ID_INVALID));
    };
    let mut st = sub.state.lock();
    if is_resend {
        for item in st.items.values_mut() {
            item.resend_last();
        }
        drop(st);
        sub.wake();
        return Some(CallMethodResult {
            status_code: StatusCode::GOOD,
            input_argument_results: Some(vec![StatusCode::GOOD]),
            output_arguments: Some(vec![]),
            ..Default::default()
        });
    }
    let mut items: Vec<(u32, u32)> = st.items.values().map(|i| (i.id, i.client_handle)).collect();
    items.sort_unstable();
    let (server, client): (Vec<u32>, Vec<u32>) = items.into_iter().unzip();
    Some(CallMethodResult {
        status_code: StatusCode::GOOD,
        input_argument_results: Some(vec![StatusCode::GOOD]),
        input_argument_diagnostic_infos: None,
        output_arguments: Some(vec![Variant::from(server), Variant::from(client)]),
    })
}

type Prepared =
    Result<(opcua_rs_address_space::MethodHandler, MethodContext, Vec<Variant>), CallMethodResult>;

fn prepare(space: &AddressSpace, ctx: &AccessContext, m: CallMethodRequest) -> Prepared {
    let (handler, inputs, _outputs) = space
        .method_handler_for(&m.object_id, &m.method_id, ctx)
        .map_err(result)?;
    let args = m.input_arguments.unwrap_or_default();
    check_arguments(space, &inputs, &args)?;
    Ok((handler, MethodContext::new(m.object_id, m.method_id, ctx), args))
}

/// Call.
pub(crate) async fn call(
    inner: &Arc<ServerInner>,
    session: &Session,
    r: CallRequest,
    memory: &mut ResponseMemory,
) -> ServiceResponse {
    let h = r.request_header;
    let methods = r.methods_to_call.unwrap_or_default();
    if let Err(s) = check_count(methods.len(), inner.config.limits.max_nodes_per_method_call) {
        return fault(&h, s);
    }
    let (ctx, scope) = {
        let st = session.state.lock();
        (st.access.clone(), st.scope.clone())
    };
    let mut results = Vec::with_capacity(methods.len());
    for m in methods {
        // before the next method: those already executed cannot be undone
        if let Some(Err(s)) = results.last().map(|r| memory.take_value(r)) {
            crate::access::refresh_roles(inner);
            return fault(&h, s);
        }
        if let Some(r) = server_method(session, &m).or_else(|| condition_refresh(inner, session, &m)) {
            results.push(r);
            continue;
        }
        let prepared = {
            let space = inner.address_space.read();
            prepare(&space, &ctx, m)
        };
        let (handler, mctx, args) = match prepared {
            Ok((handler, mctx, args)) => (handler, mctx.with_session(scope.clone()), args),
            Err(r) => {
                results.push(r);
                continue;
            }
        };
        let n = args.len();
        let outcome = tokio::task::spawn_blocking(move || handler(&mctx, args)).await;
        results.push(match outcome {
            Ok(Ok(outputs)) => CallMethodResult {
                status_code: StatusCode::GOOD,
                input_argument_results: Some(vec![StatusCode::GOOD; n]),
                input_argument_diagnostic_infos: None,
                output_arguments: Some(outputs),
            },
            Ok(Err(status)) => result(status),
            Err(_) => {
                tracing::warn!("method handler panicked");
                result(StatusCode::BAD_INTERNAL_ERROR)
            }
        });
    }
    // a method may have changed the roles (AddIdentity, RemoveRole...)
    crate::access::refresh_roles(inner);
    if let Some(Err(s)) = results.last().map(|r| memory.take_value(r)) {
        return fault(&h, s);
    }
    CallResponse {
        response_header: ResponseHeader::new(&h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}
