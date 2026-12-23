//! A discovery server on 127.0.0.1, servers registering with it, and raw secure channels.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::time::Duration;

use opcua_rs_crypto::{Certificate, OwnCertificateParams, PrivateKey, create_self_signed_certificate};
use opcua_rs_discovery::*;
use opcua_rs_secure_channel::{ChannelSecurity, ClientChannel, ClientChannelConfig};
use opcua_rs_server::{Registration, RegistrationStatus, Server};
use opcua_rs_types::*;
use tempfile::TempDir;

pub type Identity = (Arc<Certificate>, Arc<PrivateKey>);

pub fn identity(uri: &str) -> Identity {
    let mut p = OwnCertificateParams::new(uri, "test application");
    p.dns_names = vec!["localhost".into()];
    let (c, k) = create_self_signed_certificate(&p).unwrap();
    (Arc::new(c), Arc::new(k))
}

pub struct Lds {
    pub handle: DiscoveryServerHandle,
    pub pki: TempDir,
}

impl Lds {
    pub fn url(&self) -> String {
        self.handle.endpoint_url()
    }

    pub fn certificate(&self) -> Certificate {
        self.handle.server().certificate().unwrap().clone()
    }

    pub fn trust(&self, c: &Certificate) {
        self.handle
            .server()
            .certificate_manager()
            .unwrap()
            .trust(c)
            .unwrap();
    }

    pub fn uris(&self) -> Vec<String> {
        self.handle
            .registered_servers()
            .iter()
            .map(|s| s.server_uri.as_str().to_owned())
            .collect()
    }

    pub async fn channel(
        &self,
        policy: SecurityPolicy,
        mode: opcua_rs_discovery::MessageSecurityMode,
        id: &Identity,
    ) -> Result<ClientChannel, opcua_rs_secure_channel::ChannelError> {
        let security = match policy {
            SecurityPolicy::None => ChannelSecurity::none(),
            p => ChannelSecurity::new(p, mode, id.0.clone(), id.1.clone()),
        };
        let mut c = ClientChannelConfig::new(self.url(), security);
        c.server_certificate = Some(self.certificate());
        ClientChannel::connect(c).await
    }

    pub async fn secure(&self, id: &Identity) -> ClientChannel {
        self.channel(
            SecurityPolicy::Basic256Sha256,
            opcua_rs_discovery::MessageSecurityMode::SignAndEncrypt,
            id,
        )
        .await
        .unwrap()
    }
}

pub fn lds_builder(pki: &TempDir, port: u16) -> DiscoveryServerBuilder {
    DiscoveryServer::builder()
        .application_uri("urn:test:lds")
        .endpoint_url(format!("opc.tcp://127.0.0.1:{port}/UADiscovery"))
        .advertised_host("localhost")
        .pki_dir(pki.path())
}

pub async fn start_lds(f: impl FnOnce(DiscoveryServerBuilder) -> DiscoveryServerBuilder) -> Lds {
    let pki = tempfile::tempdir().unwrap();
    let handle = f(lds_builder(&pki, 0)).build().unwrap().start().await.unwrap();
    Lds { handle, pki }
}

/// A server that registers with `discovery_url`.
pub fn server(pki: &TempDir, uri: &str, registration: Registration) -> Server {
    Server::builder()
        .application_name("registered server")
        .application_uri(uri)
        .endpoint_url("opc.tcp://127.0.0.1:0/UA/Test")
        .advertised_host("localhost")
        .security(
            SecurityPolicy::None,
            opcua_rs_discovery::MessageSecurityMode::None,
        )
        .security(
            SecurityPolicy::Basic256Sha256,
            opcua_rs_discovery::MessageSecurityMode::SignAndEncrypt,
        )
        .pki_dir(pki.path())
        .allow_anonymous(true)
        .register_with(registration)
        .build()
        .unwrap()
}

pub fn fast(url: &str) -> Registration {
    let mut r = Registration::new(url);
    r.retry_delay = Duration::from_millis(50);
    r.interval = Duration::from_millis(300);
    r
}

pub async fn wait_status(
    server: &ServerHandle,
    what: &str,
    f: impl Fn(&RegistrationStatus) -> bool,
) -> RegistrationStatus {
    let mut rx = server.watch_registration();
    let r = tokio::time::timeout(Duration::from_secs(20), rx.wait_for(|s| f(s))).await;
    match r {
        Ok(s) => s.unwrap().clone(),
        Err(_) => panic!("{what}: still {:?}", server.registration()),
    }
}

pub fn is_registered(s: &RegistrationStatus) -> bool {
    matches!(s, RegistrationStatus::Registered(_))
}

pub async fn eventually(what: &str, f: impl Fn() -> bool) {
    for _ in 0..400 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("not reached: {what}");
}

pub fn registered(uri: &str) -> RegisteredServer {
    RegisteredServer {
        server_uri: uri.into(),
        product_uri: "urn:product".into(),
        server_names: Some(vec![LocalizedText::new("en", "Name")]),
        discovery_urls: Some(vec!["opc.tcp://localhost:4841".into()]),
        is_online: true,
        ..Default::default()
    }
}

/// RegisterServer; the service result.
pub async fn register(channel: &ClientChannel, server: RegisteredServer) -> StatusCode {
    let request = RegisterServerRequest {
        request_header: RequestHeader::new(NodeId::NULL, 1, 10_000),
        server,
    };
    channel.send(request.into()).await.unwrap().service_result()
}
