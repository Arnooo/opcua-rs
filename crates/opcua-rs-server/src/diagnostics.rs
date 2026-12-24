//! Server diagnostics (Part 5 §6.3.3 to §6.3.6; node-opcua `ServerEngine` /
//! `ServerSession._createSessionObjectInAddressSpace`): service counters per session,
//! counters per subscription, `SessionDiagnosticsArray`, `SessionSecurityDiagnosticsArray`,
//! `SubscriptionDiagnosticsArray`, `EnabledFlag` and, on request
//! ([`session_diagnostics_objects`](crate::ServerConfig::session_diagnostics_objects)), one object
//! per session (NodeId = session id).
//!
//! # Access
//!
//! Session names, client descriptions and subscriptions of the other sessions are readable by
//! ConfigureAdmin and SecurityAdmin only, unless
//! [`public_session_diagnostics`](crate::ServerConfig::public_session_diagnostics) is set
//! (node-opcua behaviour). The security diagnostics (user names, client certificates) need
//! SecurityAdmin **and** an encrypted channel, whatever the configuration.
//!
//! # Locks
//!
//! The values are computed by getters that run under the address space lock and take the
//! session and subscription locks: nothing may take the address space lock while holding one
//! of these.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Weak};

use opcua_rs_address_space::{
    AddressSpace, AddressSpaceError, InstantiateOptions, NodeIdStrategy, ValueGetter, WellKnownRole,
};
use opcua_rs_secure_channel::security_mode_to_wire;
use opcua_rs_types::{
    AccessRestrictionType, ByteString, DataChangeNotification, DataValue, ExtensionObject, MonitoringMode,
    NodeId, NotificationMessage, ObjectId, ObjectTypeId, PermissionType, QualifiedName, RolePermissionType,
    ServiceCounterDataType, ServiceRequest, SessionDiagnosticsDataType, SessionSecurityDiagnosticsDataType,
    StatusCode, SubscriptionDiagnosticsDataType, UaString, UaStructure, VariableId, Variant, VariantArray,
};

use crate::auth::SessionIdentity;
use crate::server::ServerInner;
use crate::session::Session;
use crate::subscription::Subscription;

/// Browse name of a field node and the value of the field.
type Field<T> = (&'static str, fn(&T) -> Variant);

/// A 32-bit diagnostic counter (wraps, as the specification allows).
#[derive(Debug, Default)]
pub(crate) struct Counter(AtomicU32);

impl Counter {
    pub fn add(&self, n: u32) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    pub fn get(&self) -> u32 {
        self.0.load(Ordering::Relaxed)
    }
}

fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Declares the counted services: enum, mapping from the requests, copy to the fields of
/// `SessionDiagnosticsDataType`.
macro_rules! services {
    ($($service:ident => $field:ident),* $(,)?) => {
        /// The services counted in the session diagnostics.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Service {
            $($service,)*
            /// Not counted individually.
            Other,
        }

        impl Service {
            const COUNT: usize = [$(Service::$service),*].len();

            pub fn of(request: &ServiceRequest) -> Self {
                match request {
                    $(ServiceRequest::$service(_) => Self::$service,)*
                    _ => Self::Other,
                }
            }
        }

        impl ServiceCounters {
            fn copy_to(&self, d: &mut SessionDiagnosticsDataType) {
                d.total_request_count = self.total.value();
                d.unauthorized_request_count = self.unauthorized.get();
                $(d.$field = self.get(Service::$service);)*
            }
        }

        /// Fields of `SessionDiagnosticsDataType` holding a service counter.
        const COUNTER_FIELDS: &[Field<SessionDiagnosticsDataType>] = &[
            $((concat!(stringify!($service), "Count"), |d| structure(d.$field.clone())),)*
        ];
    };
}

services! {
    Read => read_count,
    HistoryRead => history_read_count,
    Write => write_count,
    HistoryUpdate => history_update_count,
    Call => call_count,
    CreateMonitoredItems => create_monitored_items_count,
    ModifyMonitoredItems => modify_monitored_items_count,
    SetMonitoringMode => set_monitoring_mode_count,
    SetTriggering => set_triggering_count,
    DeleteMonitoredItems => delete_monitored_items_count,
    CreateSubscription => create_subscription_count,
    ModifySubscription => modify_subscription_count,
    SetPublishingMode => set_publishing_mode_count,
    Publish => publish_count,
    Republish => republish_count,
    TransferSubscriptions => transfer_subscriptions_count,
    DeleteSubscriptions => delete_subscriptions_count,
    AddNodes => add_nodes_count,
    AddReferences => add_references_count,
    DeleteNodes => delete_nodes_count,
    DeleteReferences => delete_references_count,
    Browse => browse_count,
    BrowseNext => browse_next_count,
    TranslateBrowsePathsToNodeIds => translate_browse_paths_to_node_ids_count,
    QueryFirst => query_first_count,
    QueryNext => query_next_count,
    RegisterNodes => register_nodes_count,
    UnregisterNodes => unregister_nodes_count,
}

#[derive(Debug, Default)]
struct ServiceCounter {
    total: Counter,
    errors: Counter,
}

impl ServiceCounter {
    fn record(&self, error: bool) {
        self.total.add(1);
        if error {
            self.errors.add(1);
        }
    }

    fn value(&self) -> ServiceCounterDataType {
        ServiceCounterDataType {
            total_count: self.total.get(),
            error_count: self.errors.get(),
        }
    }
}

/// Request counters of a session.
#[derive(Debug, Default)]
pub(crate) struct ServiceCounters {
    total: ServiceCounter,
    unauthorized: Counter,
    services: [ServiceCounter; Service::COUNT],
}

impl ServiceCounters {
    /// Counts a request answered with the service result `status`.
    pub fn record(&self, service: Service, status: StatusCode) {
        let error = status.is_bad();
        self.total.record(error);
        if status == StatusCode::BAD_USER_ACCESS_DENIED {
            self.unauthorized.add(1);
        }
        if let Some(c) = self.services.get(service as usize) {
            c.record(error);
        }
    }

    fn get(&self, service: Service) -> ServiceCounterDataType {
        self.services
            .get(service as usize)
            .map(ServiceCounter::value)
            .unwrap_or_default()
    }
}

/// Counters of a subscription.
#[derive(Debug, Default)]
pub(crate) struct SubscriptionCounters {
    pub modify: Counter,
    pub enable: Counter,
    pub disable: Counter,
    pub republish_request: Counter,
    pub republish_message: Counter,
    pub transfer_request: Counter,
    pub transferred_to_alt_client: Counter,
    pub transferred_to_same_client: Counter,
    pub publish_request: Counter,
    pub late_publish_request: Counter,
    pub data_change_notifications: Counter,
    pub event_notifications: Counter,
    pub notifications: Counter,
}

impl SubscriptionCounters {
    /// Counts the notifications of a message about to be sent (keep-alives have none).
    pub fn count_message(&self, m: &NotificationMessage) {
        for data in m.notification_data.iter().flatten() {
            let n = if let Some(d) = data.inner_as::<DataChangeNotification>() {
                let n = to_u32(d.monitored_items.as_ref().map_or(0, Vec::len));
                self.data_change_notifications.add(n);
                n
            } else if let Some(e) = data.inner_as::<opcua_rs_types::EventNotificationList>() {
                let n = to_u32(e.events.as_ref().map_or(0, Vec::len));
                self.event_notifications.add(n);
                n
            } else {
                1
            };
            self.notifications.add(n);
        }
    }
}

// ------------------------------------------------------------------ values

fn structure<T: UaStructure>(v: T) -> Variant {
    Variant::from(ExtensionObject::from_value(v))
}

fn array<T: UaStructure>(v: Vec<T>) -> Variant {
    let list: Vec<ExtensionObject> = v.into_iter().map(ExtensionObject::from_value).collect();
    Variant::Array(Box::new(VariantArray::new(list.into())))
}

fn session_diagnostics(s: &Session) -> SessionDiagnosticsDataType {
    let subscriptions = s.subscriptions.all();
    let items: usize = subscriptions.iter().map(|x| x.state.lock().items.len()).sum();
    let mut d = SessionDiagnosticsDataType {
        session_id: s.session_id.clone(),
        session_name: s.name.as_str().into(),
        client_description: s.client.description.clone(),
        server_uri: s.client.server_uri.clone(),
        endpoint_url: s.client.endpoint_url.clone(),
        locale_ids: Some(s.state.lock().locale_ids.clone()),
        actual_session_timeout: s.timeout.as_secs_f64() * 1000.0,
        max_response_message_size: s.client.max_response_message_size,
        client_connection_time: s.created,
        client_last_contact_time: s.last_contact(),
        current_subscriptions_count: to_u32(subscriptions.len()),
        current_monitored_items_count: to_u32(items),
        current_publish_requests_in_queue: to_u32(s.subscriptions.queue.len()),
        ..Default::default()
    };
    s.counters.copy_to(&mut d);
    d
}

fn session_security(s: &Session) -> SessionSecurityDiagnosticsDataType {
    let st = s.state.lock();
    let mechanism = match &st.identity {
        None => "",
        Some(SessionIdentity::Anonymous) => "Anonymous",
        Some(SessionIdentity::UserName(_)) => "UserName",
        Some(SessionIdentity::Certificate(..)) => "Certificate",
    };
    SessionSecurityDiagnosticsDataType {
        session_id: s.session_id.clone(),
        client_user_id_of_session: st.user_history.last().cloned().unwrap_or_else(UaString::null),
        client_user_id_history: Some(st.user_history.clone()),
        authentication_mechanism: mechanism.into(),
        encoding: "UA Binary".into(),
        transport_protocol: "opc.tcp".into(),
        security_mode: security_mode_to_wire(st.mode),
        security_policy_uri: st.policy.uri().into(),
        client_certificate: s
            .client_certificate
            .as_ref()
            .map_or_else(ByteString::null, |c| ByteString::from(c.to_der())),
    }
}

fn subscription_diagnostics(s: &Session, sub: &Subscription) -> SubscriptionDiagnosticsDataType {
    let c = &sub.counters;
    let st = sub.state.lock();
    let (keep_alive, lifetime, unacknowledged) = st.cycle_counters();
    let disabled = |i: &&crate::subscription::item::MonitoredItem| i.mode == MonitoringMode::Disabled;
    SubscriptionDiagnosticsDataType {
        session_id: s.session_id.clone(),
        subscription_id: sub.id,
        priority: st.params.priority,
        publishing_interval: st.params.interval_ms(),
        max_keep_alive_count: st.params.max_keep_alive_count,
        max_lifetime_count: st.params.lifetime_count,
        max_notifications_per_publish: st.params.max_notifications,
        publishing_enabled: st.params.publishing_enabled,
        modify_count: c.modify.get(),
        enable_count: c.enable.get(),
        disable_count: c.disable.get(),
        republish_request_count: c.republish_request.get(),
        republish_message_request_count: c.republish_request.get(),
        republish_message_count: c.republish_message.get(),
        transfer_request_count: c.transfer_request.get(),
        transferred_to_alt_client_count: c.transferred_to_alt_client.get(),
        transferred_to_same_client_count: c.transferred_to_same_client.get(),
        publish_request_count: c.publish_request.get(),
        data_change_notifications_count: c.data_change_notifications.get(),
        event_notifications_count: c.event_notifications.get(),
        notifications_count: c.notifications.get(),
        late_publish_request_count: c.late_publish_request.get(),
        current_keep_alive_count: keep_alive,
        current_lifetime_count: lifetime,
        unacknowledged_message_count: to_u32(unacknowledged),
        monitored_item_count: to_u32(st.items.len()),
        disabled_monitored_item_count: to_u32(st.items.values().filter(disabled).count()),
        next_sequence_number: st.next_sequence_number(),
        ..Default::default()
    }
}

fn session_subscriptions(s: &Session) -> Vec<SubscriptionDiagnosticsDataType> {
    let mut subs = s.subscriptions.all();
    subs.sort_unstable_by_key(|x| x.id);
    subs.iter().map(|x| subscription_diagnostics(s, x)).collect()
}

/// Fields of `SessionDiagnosticsDataType` that are not service counters.
const SESSION_FIELDS: &[Field<SessionDiagnosticsDataType>] = &[
    ("SessionId", |d| d.session_id.clone().into()),
    ("SessionName", |d| Variant::String(d.session_name.clone())),
    ("ClientDescription", |d| structure(d.client_description.clone())),
    ("ServerUri", |d| Variant::String(d.server_uri.clone())),
    ("EndpointUrl", |d| Variant::String(d.endpoint_url.clone())),
    ("LocaleIds", |d| strings(d.locale_ids.as_deref())),
    ("ActualSessionTimeout", |d| {
        Variant::Double(d.actual_session_timeout)
    }),
    ("MaxResponseMessageSize", |d| {
        Variant::UInt32(d.max_response_message_size)
    }),
    ("ClientConnectionTime", |d| {
        Variant::DateTime(d.client_connection_time)
    }),
    ("ClientLastContactTime", |d| {
        Variant::DateTime(d.client_last_contact_time)
    }),
    ("CurrentSubscriptionsCount", |d| {
        Variant::UInt32(d.current_subscriptions_count)
    }),
    ("CurrentMonitoredItemsCount", |d| {
        Variant::UInt32(d.current_monitored_items_count)
    }),
    ("CurrentPublishRequestsInQueue", |d| {
        Variant::UInt32(d.current_publish_requests_in_queue)
    }),
    ("TotalRequestCount", |d| structure(d.total_request_count.clone())),
    ("UnauthorizedRequestCount", |d| {
        Variant::UInt32(d.unauthorized_request_count)
    }),
];

const SECURITY_FIELDS: &[Field<SessionSecurityDiagnosticsDataType>] = &[
    ("SessionId", |d| d.session_id.clone().into()),
    ("ClientUserIdOfSession", |d| {
        Variant::String(d.client_user_id_of_session.clone())
    }),
    ("ClientUserIdHistory", |d| {
        strings(d.client_user_id_history.as_deref())
    }),
    ("AuthenticationMechanism", |d| {
        Variant::String(d.authentication_mechanism.clone())
    }),
    ("Encoding", |d| Variant::String(d.encoding.clone())),
    ("TransportProtocol", |d| {
        Variant::String(d.transport_protocol.clone())
    }),
    ("SecurityMode", |d| Variant::Int32(d.security_mode.as_i32())),
    ("SecurityPolicyUri", |d| {
        Variant::String(d.security_policy_uri.clone())
    }),
    ("ClientCertificate", |d| {
        Variant::ByteString(d.client_certificate.clone())
    }),
];

fn strings(v: Option<&[UaString]>) -> Variant {
    Variant::Array(Box::new(VariantArray::new(v.unwrap_or_default().to_vec().into())))
}

// ------------------------------------------------------------------ address space

fn permissions(roles: &[WellKnownRole], p: PermissionType) -> Vec<RolePermissionType> {
    roles
        .iter()
        .map(|r| RolePermissionType {
            role_id: r.node_id(),
            permissions: p,
        })
        .collect()
}

const EVERYBODY: [WellKnownRole; 2] = [WellKnownRole::Anonymous, WellKnownRole::AuthenticatedUser];
const ADMINISTRATORS: [WellKnownRole; 2] = [WellKnownRole::ConfigureAdmin, WellKnownRole::SecurityAdmin];
/// Diagnostics are never changed by clients.
const READ_ONLY: PermissionType = PermissionType(
    PermissionType::BROWSE.0 | PermissionType::READ_ROLE_PERMISSIONS.0 | PermissionType::READ.0,
);

/// Permissions of the session and subscription diagnostics. `standard`: a node of the
/// standard address space, whose existence is no secret.
fn session_permissions(inner: &ServerInner, standard: bool) -> Vec<RolePermissionType> {
    let mut v = permissions(&ADMINISTRATORS, READ_ONLY);
    if inner.config.public_session_diagnostics {
        v.extend(permissions(
            &EVERYBODY,
            PermissionType::BROWSE | PermissionType::READ,
        ));
    } else if standard {
        v.extend(permissions(&EVERYBODY, PermissionType::BROWSE));
    }
    v
}

fn security_permissions(standard: bool) -> Vec<RolePermissionType> {
    let mut v = permissions(&[WellKnownRole::SecurityAdmin], READ_ONLY);
    if standard {
        v.extend(permissions(&EVERYBODY, PermissionType::BROWSE));
        v.extend(permissions(
            &[WellKnownRole::ConfigureAdmin],
            PermissionType::BROWSE,
        ));
    }
    v
}

fn encrypted_only() -> Option<AccessRestrictionType> {
    Some(AccessRestrictionType::SIGNING_REQUIRED | AccessRestrictionType::ENCRYPTION_REQUIRED)
}

/// A getter of the server state, `BadNotReadable` while the diagnostics are disabled
/// (Part 5 §6.3.3).
fn server_getter(inner: &Weak<ServerInner>, f: fn(&ServerInner) -> Variant) -> ValueGetter {
    let inner = inner.clone();
    Arc::new(move || match inner.upgrade() {
        Some(i) if i.metrics.diagnostics_enabled() => DataValue::new_now(f(&i)),
        _ => DataValue::from_status(StatusCode::BAD_NOT_READABLE),
    })
}

fn session_getter(
    session: &Weak<Session>,
    f: impl Fn(&Session) -> Variant + Send + Sync + 'static,
) -> ValueGetter {
    let session = session.clone();
    Arc::new(move || match session.upgrade() {
        Some(s) => DataValue::new_now(f(&s)),
        None => DataValue::from_status(StatusCode::BAD_NODE_ID_UNKNOWN),
    })
}

/// The activated sessions, oldest first.
fn sessions(inner: &ServerInner) -> Vec<Arc<Session>> {
    let mut v = inner.sessions.all();
    v.retain(|s| s.state.lock().activated);
    v.sort_by_key(|s| s.created);
    v
}

/// Binds the static diagnostic nodes (called once, when the server is built).
pub(crate) fn install(inner: &Arc<ServerInner>) -> Result<(), AddressSpaceError> {
    let weak = Arc::downgrade(inner);
    let mut space = inner.address_space.write();
    // optional, meaningless without fixed sampling rates (node-opcua removes it too)
    let sampling = VariableId::Server_ServerDiagnostics_SamplingIntervalDiagnosticsArray.node_id();
    if space.contains(&sampling) {
        space.delete_node_recursive(&sampling)?;
    }
    let mut bind = |id: VariableId, get: ValueGetter, permissions, restrictions| {
        let id = id.node_id();
        if !space.contains(&id) {
            return Ok(());
        }
        space.bind_variable(&id, get, None)?;
        space.set_role_permissions(&id, Some(permissions))?;
        space.set_access_restrictions(&id, restrictions)
    };
    bind(
        VariableId::Server_ServerDiagnostics_SessionsDiagnosticsSummary_SessionDiagnosticsArray,
        server_getter(&weak, |i| {
            array(sessions(i).iter().map(|s| session_diagnostics(s)).collect())
        }),
        session_permissions(inner, true),
        None,
    )?;
    bind(
        VariableId::Server_ServerDiagnostics_SessionsDiagnosticsSummary_SessionSecurityDiagnosticsArray,
        server_getter(&weak, |i| {
            array(sessions(i).iter().map(|s| session_security(s)).collect())
        }),
        security_permissions(true),
        encrypted_only(),
    )?;
    bind(
        VariableId::Server_ServerDiagnostics_SubscriptionDiagnosticsArray,
        server_getter(&weak, |i| {
            array(
                sessions(i)
                    .iter()
                    .flat_map(|s| session_subscriptions(s))
                    .collect(),
            )
        }),
        session_permissions(inner, true),
        None,
    )?;

    let flag = VariableId::Server_ServerDiagnostics_EnabledFlag.node_id();
    if space.contains(&flag) {
        let (get, set) = (inner.metrics.clone(), inner.metrics.clone());
        space.bind_variable(
            &flag,
            Arc::new(move || DataValue::new_now(Variant::Boolean(get.diagnostics_enabled()))),
            // applied to the address space by `sync_enabled`, after the Write service
            Some(Arc::new(move |v| match v.value {
                Some(Variant::Boolean(b)) => {
                    set.set_diagnostics_enabled(b);
                    StatusCode::GOOD
                }
                _ => StatusCode::BAD_TYPE_MISMATCH,
            })),
        )?;
        let mut p = permissions(&ADMINISTRATORS, READ_ONLY | PermissionType::WRITE);
        p.extend(permissions(
            &EVERYBODY,
            PermissionType::BROWSE | PermissionType::READ,
        ));
        space.set_role_permissions(&flag, Some(p))?;
    }
    Ok(())
}

/// Creates the object of an activated session (NodeId = session id) under
/// `SessionsDiagnosticsSummary`, unless it exists, the diagnostics are disabled or the
/// configuration does not ask for these objects.
pub(crate) fn add_session(inner: &ServerInner, session: &Arc<Session>) {
    if !inner.config.session_diagnostics_objects || !inner.metrics.diagnostics_enabled() {
        return;
    }
    let mut space = inner.address_space.write();
    // under the write lock: `remove_session` runs after the removal from the session table, so
    // either the session is not found here or its object is removed afterwards
    if inner.sessions.get(&session.auth_token).is_none() || space.contains(&session.session_id) {
        return;
    }
    if let Err(e) = create_session_object(inner, &mut space, session) {
        tracing::warn!(session = %session.session_id, error = %e, "session diagnostics not created");
        let _ = space.delete_node_recursive(&session.session_id);
    }
}

fn create_session_object(
    inner: &ServerInner,
    space: &mut AddressSpace,
    session: &Arc<Session>,
) -> Result<(), AddressSpaceError> {
    let id = space.instantiate_object(
        &ObjectTypeId::SessionDiagnosticsObjectType.node_id(),
        InstantiateOptions {
            browse_name: QualifiedName::new(1, session.name.as_str()),
            node_id: Some(session.session_id.clone()),
            node_id_strategy: NodeIdStrategy::BrowsePath,
            component_of: Some(ObjectId::Server_ServerDiagnostics_SessionsDiagnosticsSummary.node_id()),
            ..Default::default()
        },
    )?;
    let weak = Arc::downgrade(session);
    let public = session_permissions(inner, false);
    let restricted = security_permissions(false);
    space.set_role_permissions(&id, Some(public.clone()))?;
    let child = |space: &AddressSpace, parent: &NodeId, name: &str| {
        space.find_child(parent, &QualifiedName::new(0, name)).cloned()
    };
    if let Some(d) = child(space, &id, "SessionDiagnostics") {
        space.bind_variable(
            &d,
            session_getter(&weak, |s| structure(session_diagnostics(s))),
            None,
        )?;
        space.set_role_permissions(&d, Some(public.clone()))?;
        for (name, field) in SESSION_FIELDS.iter().chain(COUNTER_FIELDS) {
            if let Some(c) = child(space, &d, name) {
                space.bind_variable(
                    &c,
                    session_getter(&weak, |s| field(&session_diagnostics(s))),
                    None,
                )?;
                space.set_role_permissions(&c, Some(public.clone()))?;
            }
        }
    }
    if let Some(d) = child(space, &id, "SessionSecurityDiagnostics") {
        space.bind_variable(
            &d,
            session_getter(&weak, |s| structure(session_security(s))),
            None,
        )?;
        space.set_role_permissions(&d, Some(restricted.clone()))?;
        space.set_access_restrictions(&d, encrypted_only())?;
        for (name, field) in SECURITY_FIELDS {
            if let Some(c) = child(space, &d, name) {
                space.bind_variable(&c, session_getter(&weak, |s| field(&session_security(s))), None)?;
                space.set_role_permissions(&c, Some(restricted.clone()))?;
                space.set_access_restrictions(&c, encrypted_only())?;
            }
        }
    }
    if let Some(d) = child(space, &id, "SubscriptionDiagnosticsArray") {
        space.bind_variable(
            &d,
            session_getter(&weak, |s| array(session_subscriptions(s))),
            None,
        )?;
        space.set_role_permissions(&d, Some(public))?;
    }
    Ok(())
}

/// Removes the object of a session already removed from the session table.
pub(crate) fn remove_session(inner: &ServerInner, session: &Session) {
    if !inner.config.session_diagnostics_objects {
        return;
    }
    let mut space = inner.address_space.write();
    if space.contains(&session.session_id)
        && let Err(e) = space.delete_node_recursive(&session.session_id)
    {
        tracing::warn!(session = %session.session_id, error = %e, "session diagnostics not removed");
    }
}

/// Applies a change of `EnabledFlag`: the session objects exist only while the diagnostics
/// are enabled. Cheap when nothing changed.
pub(crate) fn sync_enabled(inner: &ServerInner) {
    let Some(enabled) = inner.metrics.take_diagnostics_change() else {
        return;
    };
    tracing::info!(enabled, "server diagnostics switched");
    for session in sessions(inner) {
        if enabled {
            add_session(inner, &session);
        } else {
            remove_session(inner, &session);
        }
    }
}
