//! Server of the tools interoperability scenario (`tests/interop/scenarios/tools`): a device with
//! variables, a method, an alias, history and events.
//!
//! ```text
//! cargo run -p opcua-rs --example tools_server -- <port> <pki folder>
//! ```
//!
//! Development only: listens on 127.0.0.1 and trusts any client.

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use opcua_rs::address_space::EventFields;
use opcua_rs::prelude::*;
use opcua_rs::server::history::{HistoryOptions, MemoryHistory};
use opcua_rs::types::{Argument, ObjectTypeId};

fn double(name: &str) -> Argument {
    Argument {
        name: name.into(),
        data_type: DataTypeId::Double.into(),
        value_rank: -1,
        ..Default::default()
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().ok_or("port")?.parse()?;
    let pki = args.next().ok_or("PKI folder")?;
    let server = Server::builder()
        .application_name("opcua-rs tools server")
        .application_uri("urn:opcua-rs:tools-server")
        .endpoint_url(format!("opc.tcp://127.0.0.1:{port}/UA/Tools"))
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .pki_dir(pki)
        .pki_options(PkiOptions {
            auto_accept_unknown: true,
            ..Default::default()
        })
        .allow_anonymous(true)
        .build()?;
    let ramp = {
        let mut space = server.address_space().write();
        let ns = space.register_namespace("urn:opcua-rs:tools");
        let mut n = space.namespace(ns);
        let device = n.add_object(ObjectOptions {
            node_id: Some(NodeId::string(ns, "Device")),
            browse_name: "Device".into(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            ..Default::default()
        })?;
        let mut add = |name: &str, access| {
            n.add_variable(VariableOptions {
                node_id: Some(NodeId::string(ns, name)),
                browse_name: name.into(),
                component_of: Some(device.clone()),
                data_type: DataTypeId::Double.into(),
                access_level: access,
                value: VariableValue::Static(DataValue::new_now(1.0)),
                ..Default::default()
            })
        };
        let set_point = add(
            "SetPoint",
            AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
        )?;
        let ramp = add("Ramp", AccessLevelType::CURRENT_READ)?;
        n.add_method(MethodOptions {
            node_id: Some(NodeId::string(ns, "Add")),
            browse_name: "Add".into(),
            component_of: device,
            input_arguments: vec![double("a"), double("b")],
            output_arguments: vec![double("sum")],
            handler: Arc::new(|_, args| match args.as_slice() {
                [Variant::Double(a), Variant::Double(b)] => Ok(vec![(a + b).into()]),
                _ => Err(StatusCode::BAD_INVALID_ARGUMENT),
            }),
            ..Default::default()
        })?;
        space.add_alias(
            &ObjectId::TagVariables.into(),
            QualifiedName::new(ns, "TAG-1"),
            std::slice::from_ref(&set_point),
        )?;
        server.history().install(
            &mut space,
            &ramp,
            HistoryOptions::new(MemoryHistory::with_capacity(100_000)),
        )?;
        ramp
    };
    let handle = server.start().await?;
    println!("READY {}", handle.endpoint_url());
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    let mut n = 0u32;
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = tokio::signal::ctrl_c() => break,
        }
        n += 1;
        let mut space = handle.address_space().write();
        space.set_value(&ramp, DataValue::new_now(f64::from(n)));
        if n.is_multiple_of(10) {
            space.raise_event(
                &ObjectId::Server.into(),
                &ObjectTypeId::BaseEventType.into(),
                EventFields::new().message("tick").severity(500),
            )?;
        }
    }
    handle.shutdown().await;
    Ok(())
}
