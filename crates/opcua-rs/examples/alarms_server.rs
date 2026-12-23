//! Events and alarms: a tank whose level is watched by two limit alarms.
//!
//! ```text
//! cargo run -p opcua-rs --example alarms_server -- [port]
//! ```
//!
//! Write `Tank.Level` (0..100) to trigger the alarms; call `Tank.Emit(message, severity)` to
//! raise a `TankEventType` event with a counter. Anonymous, unsecured endpoint on the loopback
//! interface: demonstration (and `tests/interop/scenarios/events`) only.

use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use opcua_rs::address_space::{
    ConditionOptions, EventFields, LimitAlarmKind, LimitAlarmOptions, LimitSeverities, MethodHandler,
};
use opcua_rs::prelude::*;
use opcua_rs::types::{Argument, ObjectTypeId};

fn argument(name: &str, data_type: DataTypeId) -> Argument {
    Argument {
        name: name.into(),
        data_type: data_type.into(),
        value_rank: -1,
        ..Default::default()
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let port: u16 = std::env::args().nth(1).map_or(Ok(4840), |p| p.parse())?;
    let server = Server::builder()
        .application_name("opcua-rs alarms server")
        .application_uri("urn:localhost:opcua-rs:alarms-server")
        .endpoint_url(format!("opc.tcp://127.0.0.1:{port}/UA/Alarms"))
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .allow_anonymous(true)
        .build()?;

    let weak = Arc::downgrade(server.address_space());
    {
        let mut space = server.address_space().write();
        let ns = space.register_namespace("urn:opcua-rs:tank");
        let tank_event = space.add_event_type(
            ns,
            "TankEventType",
            &ObjectTypeId::BaseEventType.into(),
            &[("Counter", DataTypeId::UInt32.into())],
        )?;
        let mut n = space.namespace(ns);
        let tank = n.add_object(ObjectOptions {
            browse_name: "Tank".into(),
            node_id: Some(NodeId::string(ns, "Tank")),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            ..Default::default()
        })?;
        let level = n.add_variable(VariableOptions {
            browse_name: "Level".into(),
            node_id: Some(NodeId::string(ns, "Tank.Level")),
            component_of: Some(tank.clone()),
            data_type: DataTypeId::Double.into(),
            access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
            value: VariableValue::Static(DataValue::new_now(50.0)),
            ..Default::default()
        })?;

        // a method that raises an event
        let counter = AtomicU32::new(0);
        let source = tank.clone();
        let emit: MethodHandler = Arc::new(move |_, args| {
            let [Variant::String(message), Variant::UInt16(severity)] = args.as_slice() else {
                return Err(StatusCode::BAD_INVALID_ARGUMENT);
            };
            let space = weak.upgrade().ok_or(StatusCode::BAD_SHUTDOWN)?;
            let fields = EventFields::new()
                .message(message.as_str())
                .severity(*severity)
                .set(
                    &format!("{ns}:Counter"),
                    counter.fetch_add(1, Ordering::Relaxed) + 1,
                );
            // raising only needs the read lock
            space.read().raise_event(&source, &tank_event, fields)?;
            Ok(Vec::new())
        });
        n.add_method(MethodOptions {
            browse_name: "Emit".into(),
            node_id: Some(NodeId::string(ns, "Tank.Emit")),
            component_of: tank.clone(),
            input_arguments: vec![
                argument("message", DataTypeId::String),
                argument("severity", DataTypeId::UInt16),
            ],
            handler: emit,
            ..Default::default()
        })?;

        // the tank notifies the events of its level, and the server those of the tank
        space.add_event_source(&tank, &level)?;
        space.add_notifier(&ObjectId::Server.into(), &tank)?;
        let options = |name: &str| LimitAlarmOptions {
            condition: ConditionOptions {
                browse_name: QualifiedName::new(ns, name),
                node_id: Some(NodeId::string(ns, format!("Tank.{name}"))),
                condition_source: level.clone(),
                component_of: Some(tank.clone()),
                confirmable: true,
                shelvable: true,
                max_time_shelved: Some(Duration::from_secs(3600)),
                ..Default::default()
            },
            input_node: level.clone(),
            high_high_limit: Some(90.0),
            high_limit: Some(80.0),
            low_limit: Some(20.0),
            low_low_limit: Some(10.0),
            severities: LimitSeverities {
                high_high: Some(900),
                low_low: Some(900),
                ..Default::default()
            },
            ..Default::default()
        };
        space.instantiate_exclusive_limit_alarm(LimitAlarmKind::Level, options("LevelAlarm"))?;
        space.instantiate_non_exclusive_limit_alarm(
            LimitAlarmKind::Limit,
            LimitAlarmOptions {
                high_high_limit: None,
                low_low_limit: None,
                ..options("LevelAlarm2")
            },
        )?;
    }

    let handle = server.start().await?;
    println!("READY {}", handle.endpoint_url());
    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
