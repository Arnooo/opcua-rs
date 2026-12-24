//! (h) Server request handling: arbitrary decoded requests are dispatched by a real
//! `opcua-rs-server` (loopback, security None, anonymous session) through a real secure
//! channel. Input: 1 flag byte then up to 8 binary `ServiceRequest`s (type id + body).
//!
//! The optional features are enabled: node management (the session is ConfigureAdmin), events,
//! audit and alarms, histories of values and events, a writable file, alias names, aggregate
//! filters. Flags: 1 = keep the authentication token of the input, 2 = keep its subscription ids
//! (else those of the subscription of the session).
//!
//! A panic in any server task aborts the process (libFuzzer's panic hook), so server-side
//! panics are caught even though they happen on other threads. Requests that hang are
//! bounded by a short timeout; the libFuzzer `-timeout` catches real stalls.
#![no_main]

use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use opcua_rs_address_space::{
    ConditionOptions, IdentityCriteria, LimitAlarmKind, LimitAlarmOptions, VariableOptions, VariableValue,
    WellKnownRole,
};
use opcua_rs_secure_channel::{ChannelSecurity, ClientChannel, ClientChannelConfig};
use opcua_rs_server::files::{FileAccess, FileOptions, MemoryFile, install_file};
use opcua_rs_server::history::{HistoryOptions, MemoryEventHistoryOptions};
use opcua_rs_server::{MessageSecurityMode, SecurityPolicy, Server, ServerHandle, ServerLimits};
use opcua_rs_types::{
    AccessLevelType, ActivateSessionRequest, AnonymousIdentityToken, CreateSessionRequest, CreateSubscriptionRequest, DataTypeId,
    DataValue, Decoder, DecodingOptions, ExtensionObject, NodeId, ObjectId, QualifiedName, ServiceRequest, ServiceResponse,
};
use tokio::runtime::Runtime;

struct Env {
    rt: Runtime,
    server: ServerHandle,
    url: String,
}

struct Connected {
    channel: ClientChannel,
    token: NodeId,
    subscription: u32,
}

fn env() -> &'static Env {
    static ENV: OnceLock<Env> = OnceLock::new();
    ENV.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let server = rt.block_on(async {
            let server = Server::builder()
                .application_name("fuzz")
                .application_uri("urn:localhost:opcua-rs:fuzz")
                .endpoint_url("opc.tcp://127.0.0.1:0/fuzz")
                .security(SecurityPolicy::None, MessageSecurityMode::None)
                .allow_anonymous(true)
                .role_mapping(WellKnownRole::ConfigureAdmin, IdentityCriteria::Anonymous)
                .node_management(true)
                .role_management(true)
                .audit_events(true)
                .limits(ServerLimits {
                    max_sessions: 20,
                    max_subscriptions: 50,
                    max_monitored_items: 2_000,
                    max_session_memory: 32 << 20,
                    ..Default::default()
                })
                .build()
                .expect("server");
            {
                let mut space = server.address_space().write();
                let ns = space.register_namespace("urn:fuzz");
                let mut n = space.namespace(ns);
                for (i, (name, value)) in [("Double", DataValue::new(1.5f64)), ("Text", DataValue::new("x"))]
                    .into_iter()
                    .enumerate()
                {
                    let data_type = if name == "Double" {
                        DataTypeId::Double
                    } else {
                        DataTypeId::String
                    };
                    n.add_variable(VariableOptions {
                        node_id: Some(NodeId::numeric(1, i as u32 + 1)),
                        browse_name: name.into(),
                        organized_by: Some(ObjectId::ObjectsFolder.into()),
                        data_type: data_type.into(),
                        access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
                        user_access_level: Some(
                            AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
                        ),
                        value: VariableValue::Static(value),
                        ..Default::default()
                    })
                    .expect("variable");
                }
                optional_features(&server, &mut space);
            }
            server.start().await.expect("start")
        });
        let url = server.endpoint_url();
        Env {
            rt,
            server,
            url,
        }
    })
}

/// Nodes of namespace 1: 1 and 2 historised, 10 an alarm, 100 a file.
fn optional_features(server: &Server, space: &mut opcua_rs_address_space::AddressSpace) {
    let double = NodeId::numeric(1, 1);
    let history = server.history();
    for i in 1..=2 {
        let options = HistoryOptions::default().writable(true).annotations(true);
        history.install(space, &NodeId::numeric(1, i), options).expect("history");
    }
    let events = MemoryEventHistoryOptions {
        max_events: 200,
        deletable: true,
        ..Default::default()
    };
    history
        .install_events(space, &[ObjectId::Server.into()], events)
        .expect("event history");
    let alarm = LimitAlarmOptions {
        condition: ConditionOptions {
            node_id: Some(NodeId::numeric(1, 10)),
            browse_name: QualifiedName::new(1, "Alarm"),
            condition_source: double.clone(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            confirmable: true,
            shelvable: true,
            suppressible: true,
            ..Default::default()
        },
        input_node: double.clone(),
        high_limit: Some(10.0),
        low_limit: Some(-10.0),
        ..Default::default()
    };
    space
        .instantiate_exclusive_limit_alarm(LimitAlarmKind::Level, alarm)
        .expect("alarm");
    let file = FileOptions {
        node_id: Some(NodeId::numeric(1, 100)),
        browse_name: QualifiedName::new(1, "File"),
        organized_by: Some(ObjectId::ObjectsFolder.into()),
        writable: true,
        read_access: FileAccess::Everyone,
        write_access: FileAccess::Everyone,
        max_file_size: 1 << 20,
        ..Default::default()
    };
    install_file(space, file, MemoryFile::new(vec![7u8; 1000])).expect("file");
    let tags = ObjectId::TagVariables.into();
    for i in 0..20 {
        space
            .add_alias(&tags, QualifiedName::new(1, format!("TT-{i}")), &[double.clone()])
            .expect("alias");
    }
    let limit = space.node_count() + 5_000;
    space.set_client_node_limit(limit);
}

async fn connect(url: &str) -> Option<Connected> {
    let channel = ClientChannel::connect(ClientChannelConfig::new(url, ChannelSecurity::none()))
        .await
        .ok()?;
    let created = channel
        .send(
            CreateSessionRequest {
                session_name: "fuzz".into(),
                requested_session_timeout: 600_000.0,
                ..Default::default()
            }
            .into(),
        )
        .await
        .ok()?;
    let ServiceResponse::CreateSession(created) = created else {
        return None;
    };
    let token = created.authentication_token.clone();
    let mut activate = ActivateSessionRequest {
        user_identity_token: ExtensionObject::from_message(&AnonymousIdentityToken {
            policy_id: "anonymous".into(),
        }),
        ..Default::default()
    };
    activate.request_header.authentication_token = token.clone();
    let ServiceResponse::ActivateSession(_) = channel.send(activate.into()).await.ok()? else {
        return None;
    };
    let mut create = CreateSubscriptionRequest {
        requested_publishing_interval: 50.0,
        requested_max_keep_alive_count: 1,
        requested_lifetime_count: 1_000_000,
        publishing_enabled: true,
        ..Default::default()
    };
    create.request_header.authentication_token = token.clone();
    let subscription = match channel.send(create.into()).await.ok()? {
        ServiceResponse::CreateSubscription(r) => r.subscription_id,
        _ => 0, // too many subscriptions
    };
    Some(Connected {
        channel,
        token,
        subscription,
    })
}

fn state() -> &'static Mutex<Option<Connected>> {
    static STATE: OnceLock<Mutex<Option<Connected>>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(None))
}

/// Requests about a subscription concern the one of the session.
fn use_subscription(request: &mut ServiceRequest, id: u32) {
    use ServiceRequest as R;
    let field = match request {
        R::ModifySubscription(r) => &mut r.subscription_id,
        R::CreateMonitoredItems(r) => &mut r.subscription_id,
        R::ModifyMonitoredItems(r) => &mut r.subscription_id,
        R::DeleteMonitoredItems(r) => &mut r.subscription_id,
        R::SetMonitoringMode(r) => &mut r.subscription_id,
        R::SetTriggering(r) => &mut r.subscription_id,
        R::Republish(r) => &mut r.subscription_id,
        _ => return,
    };
    *field = id;
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let opts = DecodingOptions::default();
    let mut dec = Decoder::new(rest, &opts);
    let mut requests = Vec::new();
    while requests.len() < 8 {
        match ServiceRequest::decode_with_type_id(&mut dec) {
            // handled by the channel layer (covered by the channel targets)
            Ok(ServiceRequest::OpenSecureChannel(_) | ServiceRequest::CloseSecureChannel(_)) => {}
            Ok(r) => requests.push(r),
            Err(_) => break,
        }
    }
    if requests.is_empty() {
        return;
    }
    let env = env();
    let mut guard = state().lock().unwrap_or_else(|e| e.into_inner());
    env.rt.block_on(async {
        for mut request in requests {
            if guard.as_ref().is_none_or(|c| !c.channel.is_connected()) {
                *guard = connect(&env.url).await;
            }
            let Some(conn) = guard.as_ref() else {
                return;
            };
            if flags & 2 == 0 {
                use_subscription(&mut request, conn.subscription);
            }
            let ends_session = matches!(
                request,
                ServiceRequest::CloseSession(_) | ServiceRequest::DeleteSubscriptions(_)
            );
            let header = request.request_header_mut();
            if flags & 1 == 0 {
                header.authentication_token = conn.token.clone();
            }
            header.timeout_hint = 100;
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.channel.send(request)).await;
            if ends_session {
                *guard = None;
            }
        }
    });
    let (used, limit) = env.server.session_memory();
    assert!(used <= limit);
});
