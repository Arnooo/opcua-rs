//! The bench server of `bin/bench_server.rs`, as a function so that profiling harnesses can
//! run it under a profiler.

use std::error::Error;
use std::time::Duration;

use opcua_rs_address_space::{ObjectOptions, VariableOptions, VariableValue};
use opcua_rs_server::{MessageSecurityMode, PkiOptions, SecurityPolicy, Server, ServerLimits};
use opcua_rs_types::{AccessLevelType, DataTypeId, DataValue, NodeId, ObjectId, ObjectTypeId};

use crate::Flags;

/// Build and start the bench server from the command line `flags` (see `bench_server`),
/// print `READY <url> pid=<pid>`, update the values every `--update-ms` and run until
/// Ctrl-C / SIGTERM.
pub async fn run(flags: &Flags) -> Result<(), Box<dyn Error>> {
    let port: u16 = flags.get("port", 4850)?;
    let vars: usize = flags.get("vars", 1000)?;
    let update_ms: u64 = flags.get("update-ms", 100)?;
    let pki = flags.string("pki", "pki-rust");
    let max_sessions: usize = flags.get("max-sessions", 5000)?;

    let server = Server::builder()
        .application_name("opcua-rs bench server")
        .application_uri("urn:opcua-rs:bench-server")
        .product_uri("urn:opcua-rs:bench-server")
        .endpoint_url(format!("opc.tcp://127.0.0.1:{port}/UA/Bench"))
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .pki_dir(&pki)
        .pki_options(PkiOptions {
            auto_accept_unknown: true,
            ..Default::default()
        })
        .allow_anonymous(true)
        .limits(ServerLimits {
            max_connections: max_sessions,
            max_sessions,
            max_subscriptions: 100_000,
            max_subscriptions_per_session: 100,
            max_monitored_items: 1_000_000,
            max_monitored_items_per_subscription: 100_000,
            max_monitored_items_per_call: 10_000,
            ..Default::default()
        })
        .build()?;

    let ids: Vec<NodeId> = {
        let mut space = server.address_space().write();
        let ns = space.register_namespace("urn:opcua-rs:bench-server");
        let mut n = space.namespace(ns);
        let folder = n.add_object(ObjectOptions {
            browse_name: "Bench".into(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            type_definition: Some(ObjectTypeId::FolderType.into()),
            ..Default::default()
        })?;
        let mut ids = Vec::with_capacity(vars);
        for i in 0..vars {
            ids.push(n.add_variable(VariableOptions {
                node_id: Some(NodeId::string(ns, format!("V{i}"))),
                browse_name: format!("V{i}"),
                organized_by: Some(folder.clone()),
                data_type: DataTypeId::Double.into(),
                access_level: AccessLevelType::CURRENT_READ,
                #[allow(clippy::cast_precision_loss)]
                value: VariableValue::Static(DataValue::new_now(i as f64)),
                ..Default::default()
            })?);
        }
        ids
    };

    let handle = server.start().await?;
    println!("READY {} pid={}", handle.endpoint_url(), std::process::id());

    if update_ms > 0 {
        let space = handle.address_space().clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(update_ms));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut k = 0.0f64;
            loop {
                tick.tick().await;
                k += 1.0;
                // one source timestamp for the batch, like node_server.mjs
                let dv = DataValue::new_now(k);
                let mut s = space.write();
                for id in &ids {
                    let _ = s.set_value(id, dv.clone());
                }
            }
        });
    }

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    handle.shutdown().await;
    Ok(())
}
