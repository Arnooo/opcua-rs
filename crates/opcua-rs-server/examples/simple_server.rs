//! A simple OPC UA server, mirroring node-opcua's "create a server" tutorial.
//!
//! ```text
//! cargo run -p opcua-rs-server --example simple_server -- [--port 4840] [--pki ./pki]
//!     [--anonymous] [--accept-any] [--host <advertised host name>]
//! ```
//!
//! * endpoints: `None` and `Basic256Sha256 / SignAndEncrypt`;
//! * user `user1`, password from the `OPCUA_USER1_PASSWORD` environment variable, or
//!   generated and printed once;
//! * anonymous sessions only with `--anonymous`;
//! * `--accept-any` trusts every client certificate (development / interoperability only;
//!   otherwise copy client certificates from `<pki>/rejected` to `<pki>/trusted/certs`).
//!
//! Namespace `urn:opcua-rs:simple-server`, folder `Objects/MyDevice`:
//! `Counter` (UInt32, +1 every second), `SetPoint` (writable Double), `Tags` (String[]),
//! `Uptime` (Double, bound getter), method `Add(a: Double, b: Double) -> Double`.

use std::error::Error;
use std::sync::Arc;
use std::time::{Duration, Instant};

use opcua_rs_address_space::{MethodOptions, ObjectOptions, VariableOptions, VariableValue};
use opcua_rs_crypto::random_bytes;
use opcua_rs_server::{
    BuildInfo, MessageSecurityMode, PkiOptions, SecurityPolicy, Server, UserStore, hash_password,
};
use opcua_rs_types::{AccessLevelType, Argument, DataTypeId, DataValue, ObjectId, StatusCode, Variant};

struct Args {
    port: u16,
    pki: String,
    anonymous: bool,
    accept_any: bool,
    host: Option<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        port: 4840,
        pki: "./pki".into(),
        anonymous: false,
        accept_any: false,
        host: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" => {
                args.port = it
                    .next()
                    .and_then(|p| p.parse().ok())
                    .ok_or("--port needs a number")?;
            }
            "--pki" => args.pki = it.next().ok_or("--pki needs a folder")?,
            "--host" => args.host = Some(it.next().ok_or("--host needs a name")?),
            "--anonymous" => args.anonymous = true,
            "--accept-any" => args.accept_any = true,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(args)
}

fn password() -> String {
    match std::env::var("OPCUA_USER1_PASSWORD") {
        Ok(p) if !p.is_empty() => p,
        _ => {
            let p: String = random_bytes(12).iter().map(|b| format!("{b:02x}")).collect();
            // printed once, on purpose: this is the only way to learn the generated password
            println!("user1 password (generated): {p}");
            p
        }
    }
}

fn double_arg(name: &str) -> Argument {
    Argument {
        name: name.into(),
        data_type: DataTypeId::Double.into(),
        value_rank: -1,
        ..Default::default()
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = parse_args()?;
    let users = UserStore::from_hashes([("user1", hash_password(&password())?)]);

    let mut builder = Server::builder()
        .application_name("opcua-rs simple server")
        .application_uri("urn:opcua-rs:simple-server")
        .product_uri("urn:opcua-rs:server")
        .build_info(BuildInfo {
            manufacturer_name: "opcua-rs".into(),
            product_name: "simple_server example".into(),
            ..Default::default()
        })
        .endpoint_url(format!("opc.tcp://0.0.0.0:{}/UA/SimpleServer", args.port))
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .pki_dir(&args.pki)
        .pki_options(PkiOptions {
            auto_accept_unknown: args.accept_any,
            ..Default::default()
        })
        .allow_anonymous(args.anonymous)
        .users(users);
    if let Some(host) = &args.host {
        builder = builder.advertised_host(host);
    }
    let server = builder.build()?;

    let started = Instant::now();
    let counter = {
        let mut space = server.address_space().write();
        let ns = space.register_namespace("urn:opcua-rs:simple-server");
        let mut n = space.namespace(ns);
        let device = n.add_object(ObjectOptions {
            browse_name: "MyDevice".into(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            ..Default::default()
        })?;
        let counter = n.add_variable(VariableOptions {
            browse_name: "Counter".into(),
            component_of: Some(device.clone()),
            data_type: DataTypeId::UInt32.into(),
            access_level: AccessLevelType::CURRENT_READ,
            value: VariableValue::Static(DataValue::new_now(0u32)),
            ..Default::default()
        })?;
        n.add_variable(VariableOptions {
            browse_name: "SetPoint".into(),
            component_of: Some(device.clone()),
            data_type: DataTypeId::Double.into(),
            access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
            value: VariableValue::Static(DataValue::new_now(20.0f64)),
            ..Default::default()
        })?;
        n.add_variable(VariableOptions {
            browse_name: "Tags".into(),
            component_of: Some(device.clone()),
            data_type: DataTypeId::String.into(),
            value_rank: 1,
            array_dimensions: Some(vec![0]),
            access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
            value: VariableValue::Static(DataValue::new_now(vec!["alpha", "beta", "gamma"])),
            ..Default::default()
        })?;
        n.add_variable(VariableOptions {
            browse_name: "Uptime".into(),
            component_of: Some(device.clone()),
            data_type: DataTypeId::Double.into(),
            access_level: AccessLevelType::CURRENT_READ,
            value: VariableValue::Bound {
                get: Arc::new(move || DataValue::new_now(started.elapsed().as_secs_f64())),
                set: None,
            },
            ..Default::default()
        })?;
        n.add_method(MethodOptions {
            browse_name: "Add".into(),
            component_of: device,
            input_arguments: vec![double_arg("a"), double_arg("b")],
            output_arguments: vec![double_arg("sum")],
            handler: Arc::new(|_ctx, args| match args.as_slice() {
                [Variant::Double(a), Variant::Double(b)] => Ok(vec![Variant::Double(a + b)]),
                _ => Err(StatusCode::BAD_INVALID_ARGUMENT),
            }),
            ..Default::default()
        })?;
        counter
    };

    let handle = server.start().await?;
    println!(
        "server listening on {} ({})",
        handle.local_addr(),
        handle.endpoint_url()
    );

    // the counter: a stored value updated every second (subscriptions see each change)
    let space = handle.address_space().clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut value = 0u32;
        loop {
            tick.tick().await;
            value = value.wrapping_add(1);
            space.write().set_value(&counter, DataValue::new_now(value));
        }
    });

    tokio::signal::ctrl_c().await?;
    println!("shutting down");
    handle.shutdown().await;
    Ok(())
}
