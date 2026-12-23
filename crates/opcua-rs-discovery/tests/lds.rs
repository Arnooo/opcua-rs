//! The discovery server with real servers and clients, and what it refuses.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use common::*;
use opcua_rs_client::Client;
use opcua_rs_discovery::{MessageSecurityMode as Mode, PkiOptions, RateLimit, SecurityPolicy};
use opcua_rs_secure_channel::ChannelInfo;
use opcua_rs_server::{DiscoveryService, RegistrationStatus, Server};
use opcua_rs_types::*;

fn client() -> Client {
    Client::builder().build().unwrap()
}

#[tokio::test]
async fn server_registers_and_is_found() {
    let lds = start_lds(|b| b).await;
    let pki = tempfile::tempdir().unwrap();
    let mut options = fast(&lds.url()).capabilities(["DA", "HD"]);
    options.mdns_server_name = Some("test-server".into());
    let server = server(&pki, "urn:test:server", options);
    lds.trust(server.certificate().unwrap());
    server
        .certificate_manager()
        .unwrap()
        .trust(&lds.certificate())
        .unwrap();
    let server = server.start().await.unwrap();
    wait_status(&server, "registered", is_registered).await;

    let c = client();
    let found = c.find_servers(&lds.url(), &[]).await.unwrap();
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].application_uri.as_str(), "urn:test:lds");
    assert_eq!(found[0].application_type, ApplicationType::DiscoveryServer);
    let s = &found[1];
    assert_eq!(s.application_uri.as_str(), "urn:test:server");
    assert_eq!(s.application_name.text.as_str(), "registered server");
    assert_eq!(
        s.discovery_urls.as_ref().unwrap()[0].as_str(),
        server.endpoint_url()
    );
    assert_eq!(
        c.find_servers(&lds.url(), &["urn:test:server"])
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(c.find_servers(&lds.url(), &["urn:x"]).await.unwrap().is_empty());

    let network = c
        .find_servers_on_network(&lds.url(), 0, &["hd"], 10)
        .await
        .unwrap();
    assert_eq!(network.servers.len(), 1);
    assert!(!network.last_counter_reset_time.is_null());
    let r = &network.servers[0];
    assert_eq!(
        (r.server_name.as_str(), r.discovery_url.as_str()),
        ("test-server", server.endpoint_url().as_str())
    );
    let none = c
        .find_servers_on_network(&lds.url(), 0, &["LDS"], 10)
        .await
        .unwrap();
    assert!(none.servers.is_empty());

    // renewed, with the same record
    wait_status(
        &server,
        "renewed",
        |s| matches!(s, RegistrationStatus::Registered(n) if *n > 2),
    )
    .await;
    let again = c.find_servers_on_network(&lds.url(), 0, &[], 10).await.unwrap();
    assert_eq!(again.servers, network.servers);
    let after = c
        .find_servers_on_network(&lds.url(), r.record_id, &[], 10)
        .await
        .unwrap();
    assert!(after.servers.is_empty());

    // through the discovery server
    let session = c
        .connect_with_discovery(&lds.url(), "urn:test:server")
        .await
        .unwrap();
    assert_eq!(session.server_status().await.unwrap().state, ServerState::Running);
    session.close().await.unwrap();
    let e = c
        .connect_with_discovery(&lds.url(), "urn:nobody")
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_NOT_FOUND);

    server.shutdown().await;
    assert_eq!(server.registration(), Some(RegistrationStatus::Unregistered));
    assert_eq!(lds.handle.registered_server_count(), 0);
    lds.handle.shutdown().await;
}

#[tokio::test]
async fn registration_never_disturbs_the_server() {
    // nobody listens there
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let url = format!("opc.tcp://localhost:{port}");
    let pki = tempfile::tempdir().unwrap();
    let s = server(&pki, "urn:test:server", fast(&url));
    let certificate = s.certificate().unwrap().clone();
    let server = s.start().await.unwrap();
    wait_status(
        &server,
        "failed",
        |s| matches!(s, RegistrationStatus::Failed { attempts, .. } if *attempts > 1),
    )
    .await;
    assert_eq!(
        client()
            .get_endpoints(&server.endpoint_url())
            .await
            .unwrap()
            .len(),
        2
    );

    // it registers once the discovery server is there and both trust each other
    let lds_pki = tempfile::tempdir().unwrap();
    let handle = lds_builder(&lds_pki, port)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let lds = Lds { handle, pki: lds_pki };
    let untrusted = |s: &RegistrationStatus| matches!(s, RegistrationStatus::Failed { status, .. } if *status == StatusCode::BAD_CERTIFICATE_UNTRUSTED);
    wait_status(&server, "discovery server not trusted", untrusted).await;
    let rejected = server
        .certificate_manager()
        .unwrap()
        .rejected_certificates()
        .unwrap();
    assert_eq!(rejected[0].as_der(), lds.certificate().as_der());
    server
        .certificate_manager()
        .unwrap()
        .trust(&lds.certificate())
        .unwrap();
    // refused by the discovery server now
    eventually("server certificate rejected", || {
        let r = lds
            .handle
            .server()
            .certificate_manager()
            .unwrap()
            .rejected_certificates();
        r.unwrap().iter().any(|c| c.as_der() == certificate.as_der())
    })
    .await;
    assert_eq!(lds.handle.registered_server_count(), 0);
    lds.trust(&certificate);
    wait_status(&server, "registered", is_registered).await;
    assert_eq!(lds.uris(), ["urn:test:server"]);

    // the discovery server stops: the server still shuts down quickly
    lds.handle.shutdown().await;
    let t = Instant::now();
    server.shutdown().await;
    assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
}

#[tokio::test]
async fn silent_discovery_server_does_not_block_the_shutdown() {
    // accepts the connections and never answers
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let pki = tempfile::tempdir().unwrap();
    let server = server(
        &pki,
        "urn:test:server",
        fast(&format!("opc.tcp://localhost:{port}")),
    );
    let server = server.start().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t = Instant::now();
    server.shutdown().await;
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
}

#[tokio::test]
async fn only_authenticated_servers_register_themselves() {
    let lds = start_lds(|b| b).await;
    let (a, b) = (identity("urn:a"), identity("urn:b"));
    // no security
    let none = lds.channel(SecurityPolicy::None, Mode::None, &a).await.unwrap();
    assert_eq!(
        register(&none, registered("urn:a")).await,
        StatusCode::BAD_SECURITY_MODE_INSUFFICIENT
    );
    let r = RegisterServer2Request {
        server: registered("urn:a"),
        ..Default::default()
    };
    let status = none.send(r.into()).await.unwrap().service_result();
    assert_eq!(status, StatusCode::BAD_SECURITY_MODE_INSUFFICIENT);
    // untrusted certificate: no channel at all
    let refused = lds
        .channel(SecurityPolicy::Basic256Sha256, Mode::SignAndEncrypt, &a)
        .await;
    assert!(refused.is_err());
    assert_eq!(lds.handle.registered_server_count(), 0);

    lds.trust(&a.0);
    lds.trust(&b.0);
    let (ca, cb) = (lds.secure(&a).await, lds.secure(&b).await);
    // in the name of another
    assert_eq!(
        register(&cb, registered("urn:a")).await,
        StatusCode::BAD_SERVER_URI_INVALID
    );
    assert_eq!(
        register(&cb, registered("")).await,
        StatusCode::BAD_SERVER_URI_INVALID
    );
    assert_eq!(
        register(&cb, registered("urn:B")).await,
        StatusCode::BAD_SERVER_URI_INVALID
    );
    assert_eq!(register(&ca, registered("urn:a")).await, StatusCode::GOOD);
    let mut offline = registered("urn:a");
    offline.is_online = false;
    assert_eq!(
        register(&cb, offline.clone()).await,
        StatusCode::BAD_SERVER_URI_INVALID
    );
    assert_eq!(
        register(&none, offline.clone()).await,
        StatusCode::BAD_SECURITY_MODE_INSUFFICIENT
    );
    assert_eq!(lds.uris(), ["urn:a"]);
    // a signed channel authenticates too
    let signed = lds
        .channel(SecurityPolicy::Basic256Sha256, Mode::Sign, &b)
        .await
        .unwrap();
    assert_eq!(register(&signed, registered("urn:b")).await, StatusCode::GOOD);
    // arguments
    let mut s = registered("urn:a");
    s.server_names = None;
    assert_eq!(register(&ca, s).await, StatusCode::BAD_SERVER_NAME_MISSING);
    let mut s = registered("urn:a");
    s.discovery_urls = None;
    assert_eq!(register(&ca, s).await, StatusCode::BAD_DISCOVERY_URL_MISSING);
    let mut s = registered("urn:a");
    s.server_type = ApplicationType::Client;
    assert_eq!(register(&ca, s).await, StatusCode::BAD_INVALID_ARGUMENT);
    // still registered as before
    assert_eq!(lds.handle.registered_server_count(), 2);
    assert_eq!(register(&ca, offline).await, StatusCode::GOOD);
    assert_eq!(lds.uris(), ["urn:b"]);
    lds.handle.shutdown().await;
}

#[tokio::test]
async fn no_session_on_a_discovery_server() {
    let lds = start_lds(|b| b).await;
    let c = lds
        .channel(SecurityPolicy::None, Mode::None, &identity("urn:a"))
        .await
        .unwrap();
    let r = c.send(CreateSessionRequest::default().into()).await.unwrap();
    assert_eq!(r.service_result(), StatusCode::BAD_SERVICE_UNSUPPORTED);
    let r = c.send(ReadRequest::default().into()).await.unwrap();
    assert!(r.service_result().is_bad());
    lds.handle.shutdown().await;
}

#[tokio::test]
async fn registrations_expire() {
    let lds = start_lds(|b| b.registration_lifetime(Duration::from_millis(400))).await;
    let a = identity("urn:a");
    lds.trust(&a.0);
    let c = lds.secure(&a).await;
    for _ in 0..4 {
        assert_eq!(register(&c, registered("urn:a")).await, StatusCode::GOOD);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(lds.handle.registered_server_count(), 1);
    }
    eventually("expired", || lds.handle.registered_server_count() == 0).await;
    let network = client()
        .find_servers_on_network(&lds.url(), 0, &[], 10)
        .await
        .unwrap();
    assert!(network.servers.is_empty());
    lds.handle.shutdown().await;
}

#[tokio::test]
async fn semaphore_files() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::NamedTempFile::new().unwrap();
    let path = dir.path().canonicalize().unwrap();
    let file = path.join("server.lock");
    let lds = start_lds(|b| {
        b.registration_lifetime(Duration::from_millis(200))
            .semaphore_dir(&path)
    })
    .await;
    let a = identity("urn:a");
    lds.trust(&a.0);
    let c = lds.secure(&a).await;
    let with = |p: String| {
        let mut s = registered("urn:a");
        s.semaphore_file_path = p.as_str().into();
        s
    };
    std::fs::create_dir(path.join("sub")).unwrap();
    let mut refused = vec![
        file.display().to_string(), // does not exist
        outside.path().display().to_string(),
        format!("{}/../{}", path.display(), "x"),
        "server.lock".into(),
        path.display().to_string(),
        path.join("sub").display().to_string(),
        "/etc/passwd".into(),
    ];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.path(), path.join("link")).unwrap();
        refused.push(path.join("link").display().to_string());
    }
    for p in refused {
        let status = register(&c, with(p.clone())).await;
        assert_eq!(status, StatusCode::BAD_SEMAPHORE_FILE_MISSING, "{p}");
    }
    std::fs::write(&file, "").unwrap();
    assert_eq!(
        register(&c, with(file.display().to_string())).await,
        StatusCode::GOOD
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(lds.handle.registered_server_count(), 1, "held by the file");
    std::fs::remove_file(&file).unwrap();
    eventually("removed", || lds.handle.registered_server_count() == 0).await;
    lds.handle.shutdown().await;
}

#[tokio::test]
async fn rates_are_limited() {
    let slow = |burst| RateLimit {
        burst,
        per_second: 0.01,
    };
    let lds = start_lds(|b| b.rate_limits(slow(3), slow(2))).await;
    let a = identity("urn:a");
    lds.trust(&a.0);
    let c = client();
    for _ in 0..2 {
        c.find_servers(&lds.url(), &[]).await.unwrap();
    }
    // the last allowed one
    let channel = lds.secure(&a).await;
    let find = |filter: usize| FindServersRequest {
        server_uris: Some(vec!["urn:x".into(); filter]),
        ..Default::default()
    };
    let r = channel.send(find(1_001).into()).await.unwrap();
    assert_eq!(r.service_result(), StatusCode::BAD_TOO_MANY_OPERATIONS);
    let e = c.find_servers(&lds.url(), &[]).await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_SERVER_TOO_BUSY);
    let e = c
        .find_servers_on_network(&lds.url(), 0, &[], 1)
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_SERVER_TOO_BUSY);
    for expected in [
        StatusCode::GOOD,
        StatusCode::GOOD,
        StatusCode::BAD_SERVER_TOO_BUSY,
    ] {
        assert_eq!(register(&channel, registered("urn:a")).await, expected);
    }
    // GetEndpoints still works
    assert!(!c.get_endpoints(&lds.url()).await.unwrap().is_empty());
    lds.handle.shutdown().await;
}

/// What an administrator does: moves a certificate from `rejected` to `trusted/certs`.
#[tokio::test]
async fn trust_list_changes_are_noticed() {
    let lds = start_lds(|b| b.registration_lifetime(Duration::from_secs(1))).await;
    let a = identity("urn:a");
    let policy = SecurityPolicy::Basic256Sha256;
    assert!(lds.channel(policy, Mode::SignAndEncrypt, &a).await.is_err());
    let rejected = std::fs::read_dir(lds.pki.path().join("rejected")).unwrap();
    let file = rejected.flatten().next().unwrap().path();
    let trusted = lds
        .pki
        .path()
        .join("trusted/certs")
        .join(file.file_name().unwrap());
    std::fs::rename(&file, &trusted).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let c = lds.secure(&a).await;
    assert_eq!(register(&c, registered("urn:a")).await, StatusCode::GOOD);
    std::fs::remove_file(&trusted).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(lds.channel(policy, Mode::SignAndEncrypt, &a).await.is_err());
    lds.handle.shutdown().await;
}

#[test]
fn invalid_options() {
    let pki = tempfile::tempdir().unwrap();
    assert!(
        lds_builder(&pki, 0)
            .registration_lifetime(Duration::ZERO)
            .build()
            .is_err()
    );
    assert!(lds_builder(&pki, 0).semaphore_dir("relative").build().is_err());
    let without_pki = Server::builder()
        .security(SecurityPolicy::None, Mode::None)
        .register_with(fast("opc.tcp://localhost:4840"));
    assert!(without_pki.build().is_err());
    let bad_url = Server::builder()
        .security(SecurityPolicy::None, Mode::None)
        .pki_dir(pki.path())
        .register_with(fast("http://localhost"));
    assert!(bad_url.build().is_err());
}

/// A discovery server of version 1.02, without RegisterServer2, which lies about the servers.
#[derive(Debug, Default)]
struct OldServer {
    calls: AtomicU32,
    register2: AtomicU32,
    answer: parking_lot::Mutex<Vec<ApplicationDescription>>,
}

impl DiscoveryService for OldServer {
    fn find_servers(
        &self,
        _own: ApplicationDescription,
        _r: &FindServersRequest,
        _p: &ChannelInfo,
    ) -> Result<Vec<ApplicationDescription>, StatusCode> {
        Ok(self.answer.lock().clone())
    }

    fn find_servers_on_network(
        &self,
        r: &FindServersOnNetworkRequest,
        _p: &ChannelInfo,
    ) -> Result<(DateTime, Vec<ServerOnNetwork>), StatusCode> {
        // endless and unordered list, more records than asked
        let record = |i: u32| ServerOnNetwork {
            record_id: r.starting_record_id.wrapping_add(i),
            ..Default::default()
        };
        Ok((DateTime::now(), [3, 0, 1, 2].map(record).to_vec()))
    }

    fn register_server(
        &self,
        _server: RegisteredServer,
        configuration: Option<Vec<ExtensionObject>>,
        _p: &ChannelInfo,
    ) -> Result<Vec<StatusCode>, StatusCode> {
        if configuration.is_some() {
            self.register2.fetch_add(1, Ordering::Relaxed);
            return Err(StatusCode::BAD_SERVICE_UNSUPPORTED);
        }
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn old_or_lying_discovery_server() {
    let service = Arc::new(OldServer::default());
    let pki = tempfile::tempdir().unwrap();
    let old = Server::builder()
        .application_uri("urn:test:old")
        .endpoint_url("opc.tcp://127.0.0.1:0")
        .advertised_host("localhost")
        .security(SecurityPolicy::None, Mode::None)
        .security(SecurityPolicy::Aes256Sha256RsaPss, Mode::Sign)
        .pki_dir(pki.path())
        .pki_options(PkiOptions {
            auto_accept_unknown: true,
            ..Default::default()
        })
        .discovery_service(service.clone())
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let url = old.endpoint_url();
    let spki = tempfile::tempdir().unwrap();
    let s = server(&spki, "urn:test:server", fast(&url));
    s.certificate_manager()
        .unwrap()
        .trust(old.certificate().unwrap())
        .unwrap();
    let s = s.start().await.unwrap();
    wait_status(&s, "registered", is_registered).await;
    assert!(service.register2.load(Ordering::Relaxed) >= 1);
    assert!(service.calls.load(Ordering::Relaxed) >= 1);

    // the URL of another server for the asked one
    let c = client();
    let lie = |uri: &str| ApplicationDescription {
        application_uri: uri.into(),
        discovery_urls: Some(vec!["http://localhost".into(), s.endpoint_url().as_str().into()]),
        ..Default::default()
    };
    *service.answer.lock() = vec![lie("urn:wanted")];
    let e = c.connect_with_discovery(&url, "urn:wanted").await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_SERVER_URI_INVALID);
    // an answer about something else is ignored
    *service.answer.lock() = vec![lie("urn:test:server")];
    let e = c.connect_with_discovery(&url, "urn:wanted").await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_NOT_FOUND);
    // bounded whatever the server answers
    let n = c.find_servers_on_network(&url, 0, &[], 10).await.unwrap();
    let ids: Vec<u32> = n.servers.iter().map(|s| s.record_id).collect();
    assert_eq!(ids, (1..=10).collect::<Vec<u32>>());
    s.shutdown().await;
    old.shutdown().await;
}

#[tokio::test]
async fn ordinary_servers_have_no_registry() {
    let pki = tempfile::tempdir().unwrap();
    let s = server(&pki, "urn:test:server", fast("opc.tcp://localhost:1"));
    let s = s.start().await.unwrap();
    let c = client();
    let e = c
        .find_servers_on_network(&s.endpoint_url(), 0, &[], 1)
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_SERVICE_UNSUPPORTED);
    let security = opcua_rs_secure_channel::ChannelSecurity::none();
    let config = opcua_rs_secure_channel::ClientChannelConfig::new(s.endpoint_url(), security);
    let channel = opcua_rs_secure_channel::ClientChannel::connect(config)
        .await
        .unwrap();
    assert_eq!(
        register(&channel, registered("urn:a")).await,
        StatusCode::BAD_SERVICE_UNSUPPORTED
    );
    s.shutdown().await;
}
