//! The standard `Server` object: status (with shutdown state), capabilities, diagnostics
//! summary (node-opcua `ServerEngine.bindServerStatus / bindServerDiagnostics`).

use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use opcua_rs_address_space::{AddressSpace, AddressSpaceError, ServerObjectInfo, ValueGetter};
use opcua_rs_types::{
    BuildInfo as UaBuildInfo, DataValue, DateTime, ExtensionObject, LocalizedText,
    ServerDiagnosticsSummaryDataType, ServerState, ServerStatusDataType, StatusCode, VariableId, Variant,
};
use parking_lot::Mutex;

use crate::config::ServerConfig;
use crate::metrics::Metrics;

/// Shared state behind the `ServerStatus` getters.
#[derive(Debug)]
pub(crate) struct StatusShared {
    pub state: AtomicI32,
    pub seconds_till_shutdown: AtomicU32,
    pub shutdown_reason: Mutex<LocalizedText>,
    pub start_time: DateTime,
    pub build_info: UaBuildInfo,
}

impl StatusShared {
    pub fn set_state(&self, state: ServerState) {
        self.state.store(state.as_i32(), Ordering::Relaxed);
    }

    fn state(&self) -> ServerState {
        ServerState::try_from(self.state.load(Ordering::Relaxed)).unwrap_or(ServerState::Unknown)
    }

    fn status(&self) -> ServerStatusDataType {
        ServerStatusDataType {
            start_time: self.start_time,
            current_time: DateTime::now(),
            state: self.state(),
            build_info: self.build_info.clone(),
            seconds_till_shutdown: self.seconds_till_shutdown.load(Ordering::Relaxed),
            shutdown_reason: self.shutdown_reason.lock().clone(),
        }
    }
}

fn to_u32(v: usize) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}

fn to_u16(v: usize) -> u16 {
    u16::try_from(v).unwrap_or(u16::MAX)
}

/// The address-space form of the limits (ServerCapabilities / OperationLimits).
pub(crate) fn capabilities(config: &ServerConfig) -> opcua_rs_address_space::ServerLimits {
    let l = &config.limits;
    opcua_rs_address_space::ServerLimits {
        max_browse_continuation_points: to_u16(l.max_browse_continuation_points),
        max_query_continuation_points: 0,
        max_history_continuation_points: 0,
        max_array_length: 100_000,
        max_string_length: 65_535,
        max_byte_string_length: 16 * 1024 * 1024,
        min_supported_sample_rate: l.min_sampling_interval.as_secs_f64() * 1000.0,
        max_sessions: to_u32(l.max_sessions),
        max_subscriptions: to_u32(l.max_subscriptions),
        max_monitored_items: to_u32(l.max_monitored_items),
        max_subscriptions_per_session: to_u32(l.max_subscriptions_per_session),
        max_monitored_items_per_subscription: to_u32(l.max_monitored_items_per_subscription),
        max_nodes_per_read: to_u32(l.max_nodes_per_read),
        max_nodes_per_write: to_u32(l.max_nodes_per_write),
        max_nodes_per_method_call: to_u32(l.max_nodes_per_method_call),
        max_nodes_per_browse: to_u32(l.max_nodes_per_browse),
        max_nodes_per_register_nodes: to_u32(l.max_nodes_per_register_nodes),
        max_nodes_per_translate_browse_paths_to_node_ids: to_u32(l.max_nodes_per_translate_browse_paths),
        max_nodes_per_node_management: if config.node_management {
            to_u32(l.max_nodes_per_node_management)
        } else {
            0
        },
        max_monitored_items_per_call: to_u32(l.max_monitored_items_per_call),
    }
}

fn getter(f: impl Fn() -> Variant + Send + Sync + 'static) -> ValueGetter {
    Arc::new(move || DataValue::new_now(f()))
}

/// `BadNotReadable` while the diagnostics are disabled (Part 5 §6.3.3).
fn diagnostics_getter(
    metrics: Arc<Metrics>,
    f: impl Fn(&Metrics) -> Variant + Send + Sync + 'static,
) -> ValueGetter {
    Arc::new(move || {
        if metrics.diagnostics_enabled() {
            DataValue::new_now(f(&metrics))
        } else {
            DataValue::from_status(StatusCode::BAD_NOT_READABLE)
        }
    })
}

fn bind(space: &mut AddressSpace, id: VariableId, get: ValueGetter) {
    let node = id.node_id();
    if space.contains(&node)
        && let Err(e) = space.bind_variable(&node, get, None)
    {
        tracing::debug!(%node, error = %e, "cannot bind server variable");
    }
}

/// Installs the Server object and binds status and diagnostics.
pub(crate) fn install(
    space: &mut AddressSpace,
    config: &ServerConfig,
    metrics: &Arc<Metrics>,
) -> Result<Arc<StatusShared>, AddressSpaceError> {
    let b = &config.build_info;
    space.install_server_object(ServerObjectInfo {
        product_uri: config.product_uri.clone(),
        manufacturer_name: b.manufacturer_name.clone(),
        product_name: b.product_name.clone(),
        software_version: b.software_version.clone(),
        build_number: b.build_number.clone(),
        build_date: b.build_date,
        application_uri: config.application_uri.clone(),
        server_uris: Vec::new(),
        namespace_array: Some(vec![config.application_uri.clone()]),
        limits: capabilities(config),
        locale_ids: config.locale_ids.clone(),
        server_profiles: vec![
            "http://opcfoundation.org/UA-Profile/Server/StandardUA2017".into(),
            "http://opcfoundation.org/UA-Profile/Server/EmbeddedDataChangeSubscription".into(),
        ],
    })?;
    let shared = Arc::new(StatusShared {
        state: AtomicI32::new(ServerState::Running.as_i32()),
        seconds_till_shutdown: AtomicU32::new(0),
        shutdown_reason: Mutex::new(LocalizedText::default()),
        start_time: DateTime::now(),
        build_info: UaBuildInfo {
            product_uri: config.product_uri.as_str().into(),
            manufacturer_name: b.manufacturer_name.as_str().into(),
            product_name: b.product_name.as_str().into(),
            software_version: b.software_version.as_str().into(),
            build_number: b.build_number.as_str().into(),
            build_date: b.build_date,
        },
    });
    let s = shared.clone();
    bind(
        space,
        VariableId::Server_ServerStatus,
        getter(move || Variant::from(ExtensionObject::from_value(s.status()))),
    );
    let s = shared.clone();
    bind(
        space,
        VariableId::Server_ServerStatus_State,
        getter(move || Variant::Int32(s.state().as_i32())),
    );
    let s = shared.clone();
    bind(
        space,
        VariableId::Server_ServerStatus_SecondsTillShutdown,
        getter(move || Variant::UInt32(s.seconds_till_shutdown.load(Ordering::Relaxed))),
    );
    let s = shared.clone();
    bind(
        space,
        VariableId::Server_ServerStatus_ShutdownReason,
        getter(move || Variant::from(s.shutdown_reason.lock().clone())),
    );
    let start = shared.start_time;
    bind(
        space,
        VariableId::Server_ServerStatus_StartTime,
        getter(move || Variant::DateTime(start)),
    );

    let _ = space.set_value(
        &VariableId::Server_Auditing.node_id(),
        DataValue::new_now(Variant::Boolean(config.audit_events)),
    );

    // diagnostics summary
    let m = metrics.clone();
    bind(
        space,
        VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary,
        diagnostics_getter(m, |m| Variant::from(ExtensionObject::from_value(summary(m)))),
    );
    type Field = fn(&ServerDiagnosticsSummaryDataType) -> u32;
    let fields: [(VariableId, Field); 12] = [
        (
            VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_ServerViewCount,
            |s| s.server_view_count,
        ),
        (
            VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_CurrentSessionCount,
            |s| s.current_session_count,
        ),
        (
            VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_CumulatedSessionCount,
            |s| s.cumulated_session_count,
        ),
        (
            VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_SecurityRejectedSessionCount,
            |s| s.security_rejected_session_count,
        ),
        (
            VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_RejectedSessionCount,
            |s| s.rejected_session_count,
        ),
        (
            VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_SessionTimeoutCount,
            |s| s.session_timeout_count,
        ),
        (
            VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_SessionAbortCount,
            |s| s.session_abort_count,
        ),
        (
            VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_CurrentSubscriptionCount,
            |s| s.current_subscription_count,
        ),
        (
            VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_CumulatedSubscriptionCount,
            |s| s.cumulated_subscription_count,
        ),
        (
            VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_PublishingIntervalCount,
            |s| s.publishing_interval_count,
        ),
        (
            VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_SecurityRejectedRequestsCount,
            |s| s.security_rejected_requests_count,
        ),
        (
            VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_RejectedRequestsCount,
            |s| s.rejected_requests_count,
        ),
    ];
    for (id, f) in fields {
        let m = metrics.clone();
        bind(
            space,
            id,
            diagnostics_getter(m, move |m| Variant::UInt32(f(&summary(m)))),
        );
    }
    Ok(shared)
}

fn summary(m: &Metrics) -> ServerDiagnosticsSummaryDataType {
    let l = |a: &AtomicU64| u32::try_from(a.load(Ordering::Relaxed)).unwrap_or(u32::MAX);
    let u = |a: &AtomicUsize| u32::try_from(a.load(Ordering::Relaxed)).unwrap_or(u32::MAX);
    ServerDiagnosticsSummaryDataType {
        server_view_count: 0,
        current_session_count: u(&m.sessions),
        cumulated_session_count: l(&m.cumulated_sessions),
        security_rejected_session_count: l(&m.security_rejected_sessions),
        rejected_session_count: l(&m.rejected_sessions),
        session_timeout_count: l(&m.session_timeouts),
        session_abort_count: l(&m.session_aborts),
        current_subscription_count: u(&m.subscriptions),
        cumulated_subscription_count: l(&m.cumulated_subscriptions),
        publishing_interval_count: u(&m.subscriptions),
        security_rejected_requests_count: l(&m.security_rejected_requests),
        rejected_requests_count: l(&m.rejected_requests),
    }
}
