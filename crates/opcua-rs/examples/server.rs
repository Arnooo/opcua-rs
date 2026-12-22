//! Minimal server using the `opcua_rs` facade (see `opcua-rs-server/examples/simple_server.rs`
//! for a complete one).
//!
//! ```text
//! cargo run -p opcua-rs --example server -- [--accept-any]
//! ```
//!
//! Endpoints `None` and `Basic256Sha256 / SignAndEncrypt` on port 4840, user `user1`
//! (password from `OPCUA_USER1_PASSWORD`, default `password1`: demo only), anonymous
//! sessions refused. Variable `MyDevice.Temperature` changes every second.
//!
//! Client certificates are not trusted by default: move them from `./pki/rejected` to
//! `./pki/trusted/certs`, or pass `--accept-any` to trust every client (development only).

use std::error::Error;
use std::time::Duration;

use opcua_rs::prelude::*;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let password = std::env::var("OPCUA_USER1_PASSWORD").unwrap_or_else(|_| "password1".into());
    let accept_any = std::env::args().any(|a| a == "--accept-any");
    let server = Server::builder()
        .application_name("opcua-rs facade server")
        .application_uri("urn:localhost:opcua-rs:facade-server")
        .endpoint_url("opc.tcp://0.0.0.0:4840/UA/MyServer")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .pki_dir("./pki")
        .pki_options(PkiOptions {
            auto_accept_unknown: accept_any,
            ..Default::default()
        })
        .users(UserStore::from_hashes([("user1", hash_password(&password)?)]))
        .build()?;

    let temperature = {
        let mut space = server.address_space().write();
        let ns = space.register_namespace("urn:my-server");
        let mut n = space.namespace(ns);
        let device = n.add_object(ObjectOptions {
            browse_name: "MyDevice".into(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            ..Default::default()
        })?;
        n.add_variable(VariableOptions {
            browse_name: "Temperature".into(),
            component_of: Some(device),
            data_type: DataTypeId::Double.into(),
            access_level: AccessLevelType::CURRENT_READ,
            value: VariableValue::Static(DataValue::new_now(21.5)),
            ..Default::default()
        })?
    };

    let handle = server.start().await?;
    println!("listening on {}", handle.endpoint_url());

    let space = handle.address_space().clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut value = 21.5;
        loop {
            tick.tick().await;
            value += 0.1;
            space.write().set_value(&temperature, DataValue::new_now(value));
        }
    });

    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
