//! (h) Server request handling: an arbitrary decoded request is dispatched by a real
//! `opcua-rs-server` (loopback, security None, anonymous session) through a real secure
//! channel. Input: 1 flag byte then a binary `ServiceRequest` (type id + body).
//!
//! A panic in any server task aborts the process (libFuzzer's panic hook), so server-side
//! panics are caught even though they happen on other threads. Requests that hang are
//! bounded by a short timeout; the libFuzzer `-timeout` catches real stalls.
#![no_main]

use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use opcua_rs_address_space::{VariableOptions, VariableValue};
use opcua_rs_secure_channel::{ChannelSecurity, ClientChannel, ClientChannelConfig};
use opcua_rs_server::{MessageSecurityMode, SecurityPolicy, Server, ServerHandle, ServerLimits};
use opcua_rs_types::{
    AccessLevelType, ActivateSessionRequest, AnonymousIdentityToken, CreateSessionRequest, DataTypeId,
    DataValue, Decoder, DecodingOptions, ExtensionObject, NodeId, ObjectId, ServiceRequest, ServiceResponse,
};
use tokio::runtime::Runtime;

struct Env {
    rt: Runtime,
    _server: ServerHandle,
    url: String,
}

struct Connected {
    channel: ClientChannel,
    token: NodeId,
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
                .limits(ServerLimits {
                    max_sessions: 20,
                    max_subscriptions: 50,
                    max_monitored_items: 2_000,
                    ..Default::default()
                })
                .build()
                .expect("server");
            {
                let mut space = server.address_space().write();
                let ns = space.register_namespace("urn:fuzz");
                let mut n = space.namespace(ns);
                for (name, value) in [("Double", DataValue::new(1.5f64)), ("Text", DataValue::new("x"))] {
                    let data_type = if name == "Double" {
                        DataTypeId::Double
                    } else {
                        DataTypeId::String
                    };
                    n.add_variable(VariableOptions {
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
            }
            server.start().await.expect("start")
        });
        let url = server.endpoint_url();
        Env {
            rt,
            _server: server,
            url,
        }
    })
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
    match channel.send(activate.into()).await.ok()? {
        ServiceResponse::ActivateSession(_) => Some(Connected { channel, token }),
        _ => None,
    }
}

fn state() -> &'static Mutex<Option<Connected>> {
    static STATE: OnceLock<Mutex<Option<Connected>>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(None))
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let opts = DecodingOptions::default();
    let mut dec = Decoder::new(rest, &opts);
    let Ok(mut request) = ServiceRequest::decode_with_type_id(&mut dec) else {
        return;
    };
    if matches!(
        request,
        ServiceRequest::OpenSecureChannel(_) | ServiceRequest::CloseSecureChannel(_)
    ) {
        // handled by the channel layer (covered by the channel targets)
        return;
    }
    let env = env();
    let mut guard = state().lock().unwrap_or_else(|e| e.into_inner());
    env.rt.block_on(async {
        if guard.as_ref().is_none_or(|c| !c.channel.is_connected()) {
            *guard = connect(&env.url).await;
        }
        let Some(conn) = guard.as_ref() else {
            return;
        };
        let header = request.request_header_mut();
        if flags & 1 == 0 {
            header.authentication_token = conn.token.clone();
        }
        header.timeout_hint = 500;
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.channel.send(request)).await;
    });
});
