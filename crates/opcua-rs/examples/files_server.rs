//! Files and push certificate management.
//!
//! ```text
//! FILES_PASSWORD=... cargo run -p opcua-rs --example files_server -- [port] [folder]
//! ```
//!
//! * `Objects/Report`: a text kept in memory, read by the authenticated users.
//! * `Objects/Recipe`: `<folder>/recipe.bin`, also written by the administrators.
//! * `Server.ServerConfiguration`: trust list and certificate, managed by `admin` over a
//!   SignAndEncrypt channel.
//!
//! Users `admin` and `operator`. The PKI is in `<folder>/pki`. Loopback interface only, and unknown
//! clients are accepted: demonstration (and `tests/interop/scenarios/files`) only.

use std::error::Error;
use std::path::PathBuf;

use opcua_rs::prelude::*;
use opcua_rs::server::files::{FileOptions, LocalFile, MemoryFile, install_file};
use opcua_rs::server::push::PushCertificateOptions;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().map_or(Ok(4840), |p| p.parse())?;
    let folder = PathBuf::from(args.next().unwrap_or_else(|| ".".into()));
    let password = hash_password(&std::env::var("FILES_PASSWORD")?)?;
    let mut users = UserStore::new();
    users.add_user_hash("admin", password.clone(), true);
    users.add_user_hash("operator", password, false);

    let server = Server::builder()
        .application_name("opcua-rs files server")
        .application_uri("urn:localhost:opcua-rs:files-server")
        .endpoint_url(format!("opc.tcp://127.0.0.1:{port}/UA/Files"))
        .security(SecurityPolicy::None, MessageSecurityMode::None) // discovery
        .security(SecurityPolicy::Basic256Sha256, MessageSecurityMode::Sign)
        .security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .pki_dir(folder.join("pki"))
        .pki_options(PkiOptions {
            auto_accept_unknown: true,
            ..Default::default()
        })
        .users(users)
        .push_certificate_management(PushCertificateOptions::default())
        .build()?;

    let recipe = {
        let mut space = server.address_space().write();
        let ns = space.register_namespace("urn:opcua-rs:files");
        let options = |name: &str| FileOptions {
            browse_name: QualifiedName::new(ns, name),
            node_id: Some(NodeId::string(ns, name)),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            ..Default::default()
        };
        install_file(
            &mut space,
            FileOptions {
                mime_type: Some("text/plain".into()),
                ..options("Report")
            },
            MemoryFile::new("everything is fine\n".repeat(10_000)),
        )?;
        install_file(
            &mut space,
            FileOptions {
                writable: true,
                max_byte_string_length: 10_000,
                ..options("Recipe")
            },
            LocalFile::new(folder.join("recipe.bin")),
        )?
    };
    let mut updates = recipe.updates();
    tokio::spawn(async move {
        while updates.changed().await.is_ok() {
            println!("recipe updated");
        }
    });

    let handle = server.start().await?;
    println!("READY {}", handle.endpoint_url());
    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
