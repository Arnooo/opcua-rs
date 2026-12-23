//! Discovery and session services, identities, timeouts, connection limits, shutdown.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::time::Duration;

use common::*;
use common::{MessageSecurityMode, SecurityPolicy};
use opcua_rs_server::{ANONYMOUS_POLICY_ID, ServerLimits, TRANSPORT_PROFILE_URI};
use opcua_rs_types::*;

#[tokio::test]
async fn get_endpoints_content() {
    let server = start().await;
    let c = Client::connect(&server, SecurityPolicy::None, MessageSecurityMode::None).await;
    let r = c
        .send(GetEndpointsRequest {
            request_header: c.header(),
            endpoint_url: server.url().as_str().into(),
            ..Default::default()
        })
        .await;
    let ServiceResponse::GetEndpoints(r) = r else {
        panic!("{r:?}")
    };
    let eps = r.endpoints.unwrap();
    assert_eq!(eps.len(), 2);
    let cert = server.handle.certificate().unwrap().to_der();
    for e in &eps {
        assert_eq!(e.server_certificate.as_bytes(), cert.as_slice());
        assert_eq!(e.transport_profile_uri.as_str(), TRANSPORT_PROFILE_URI);
        assert_eq!(e.server.application_uri.as_str(), "urn:test:server");
        assert!(e.endpoint_url.as_str().starts_with("opc.tcp://localhost:"));
        let tokens = e.user_identity_tokens.as_ref().unwrap();
        assert_eq!(tokens[0].policy_id.as_str(), ANONYMOUS_POLICY_ID);
        let user = tokens
            .iter()
            .find(|t| t.token_type == UserTokenType::UserName)
            .unwrap();
        // passwords are always encrypted, also on the None endpoint
        assert_eq!(
            user.security_policy_uri.as_str(),
            SecurityPolicy::Basic256Sha256.uri()
        );
    }
    assert_eq!(eps[0].security_mode, opcua_rs_types::MessageSecurityMode::None);
    assert_eq!(eps[0].security_level, 0);
    assert_eq!(
        eps[1].security_policy_uri.as_str(),
        SecurityPolicy::Basic256Sha256.uri()
    );
    assert!(eps[1].security_level > 0);

    // profile filter
    let r = c
        .send(GetEndpointsRequest {
            request_header: c.header(),
            profile_uris: Some(vec!["http://example.com/unknown-profile".into()]),
            ..Default::default()
        })
        .await;
    let ServiceResponse::GetEndpoints(r) = r else {
        panic!()
    };
    assert!(r.endpoints.unwrap().is_empty());

    // FindServers
    let r = c
        .send(FindServersRequest {
            request_header: c.header(),
            ..Default::default()
        })
        .await;
    let ServiceResponse::FindServers(r) = r else {
        panic!()
    };
    let servers = r.servers.unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].application_type, ApplicationType::Server);
    let r = c
        .send(FindServersRequest {
            request_header: c.header(),
            server_uris: Some(vec!["urn:other".into()]),
            ..Default::default()
        })
        .await;
    let ServiceResponse::FindServers(r) = r else {
        panic!()
    };
    assert!(r.servers.unwrap().is_empty());
}

#[tokio::test]
async fn anonymous_allowed() {
    let server = start().await;
    let mut c = Client::connect(&server, SecurityPolicy::None, MessageSecurityMode::None).await;
    let cs = c.create_session().await;
    assert_eq!(cs.server_nonce.as_bytes().len(), 32);
    assert_eq!(cs.revised_session_timeout, 60_000.0);
    assert!(!cs.authentication_token.is_null());
    // services need an activated session
    let r = c
        .read(vec![ReadValueId::value_of(
            VariableId::Server_ServerStatus_CurrentTime,
        )])
        .await;
    assert_eq!(r.unwrap_err(), StatusCode::BAD_SESSION_NOT_ACTIVATED);
    let a = c.activate_anonymous().await.unwrap();
    assert_eq!(a.server_nonce.as_bytes().len(), 32);
    assert_ne!(a.server_nonce.as_bytes(), cs.server_nonce.as_bytes());
    assert!(c.read_value(&server.nodes.double).await.status().is_good());
    // null identity token = anonymous
    c.activate(ExtensionObject::null()).await.unwrap();
    assert_eq!(server.handle.metrics().sessions, 1);
}

#[tokio::test]
async fn anonymous_refused_by_default() {
    let server = start_with(|b| b).await;
    let mut c = Client::connect(&server, SecurityPolicy::None, MessageSecurityMode::None).await;
    c.create_session().await;
    assert!(
        c.endpoints[0]
            .user_identity_tokens
            .iter()
            .flatten()
            .all(|t| t.token_type != UserTokenType::Anonymous)
    );
    assert_eq!(
        c.activate_anonymous().await.unwrap_err(),
        StatusCode::BAD_IDENTITY_TOKEN_INVALID
    );
    assert_eq!(
        c.activate(ExtensionObject::null()).await.unwrap_err(),
        StatusCode::BAD_IDENTITY_TOKEN_INVALID
    );
    // user name still works on the same session
    c.activate_user("user1", PASSWORD).await.unwrap();
}

#[tokio::test]
async fn user_name_password() {
    let server = start_with(|b| b).await;
    let mut c = Client::connect(&server, SecurityPolicy::None, MessageSecurityMode::None).await;
    c.create_session().await;
    assert_eq!(
        c.activate_user("user1", "wrong").await.unwrap_err(),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    assert_eq!(
        c.activate_user("nobody", PASSWORD).await.unwrap_err(),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    // a token encrypted with an old nonce is refused
    let stale = c.user_token("user1", PASSWORD);
    c.activate_user("user1", PASSWORD).await.unwrap();
    assert_eq!(
        c.activate(stale).await.unwrap_err(),
        StatusCode::BAD_IDENTITY_TOKEN_INVALID
    );
    // clear-text password on the None channel: refused
    let plain = ExtensionObject::from_value(UserNameIdentityToken {
        policy_id: "username_Basic256Sha256".into(),
        user_name: "user1".into(),
        password: ByteString::from(PASSWORD.as_bytes().to_vec()),
        encryption_algorithm: UaString::null(),
    });
    assert_eq!(
        c.activate(plain).await.unwrap_err(),
        StatusCode::BAD_IDENTITY_TOKEN_INVALID
    );
    assert!(server.handle.metrics().failed_logins >= 2);
}

#[tokio::test]
async fn plaintext_password_refused_without_secure_policy() {
    let pki = tempfile::tempdir().unwrap();
    let server = opcua_rs_server::Server::builder()
        .application_uri("urn:test:plain")
        .endpoint_url("opc.tcp://127.0.0.1:0/plain")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .users(users())
        .build()
        .unwrap();
    drop(pki);
    // no secure policy: the user name policy is not offered
    let eps = server.endpoints();
    assert!(
        eps[0]
            .user_identity_tokens
            .iter()
            .flatten()
            .all(|t| t.token_type != UserTokenType::UserName)
    );
    let handle = server.start().await.unwrap();
    let url = format!("opc.tcp://localhost:{}/plain", handle.local_addr().port());
    let mut c = Client::connect_url(&url, None, SecurityPolicy::None, MessageSecurityMode::None)
        .await
        .unwrap();
    c.create_session().await;
    let plain = ExtensionObject::from_value(UserNameIdentityToken {
        policy_id: "username_None".into(),
        user_name: "user1".into(),
        password: ByteString::from(PASSWORD.as_bytes().to_vec()),
        encryption_algorithm: UaString::null(),
    });
    assert_eq!(
        c.activate(plain).await.unwrap_err(),
        StatusCode::BAD_IDENTITY_TOKEN_INVALID
    );
    handle.shutdown().await;
}

#[tokio::test]
async fn secure_channel_sessions() {
    let server = start().await;
    let mut c = Client::connect(
        &server,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;
    let cs = c.create_session().await;
    // server signature over client certificate + client nonce is present
    assert_eq!(
        cs.server_signature.algorithm.as_str(),
        SecurityPolicy::Basic256Sha256.asymmetric_signature_algorithm_uri()
    );
    assert_eq!(cs.server_signature.signature.as_bytes().len(), 256);
    c.activate_user("user1", PASSWORD).await.unwrap();
    assert!(c.read_value(&server.nodes.double).await.status().is_good());

    // bad client signature
    let mut c2 = Client::connect(
        &server,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;
    c2.create_session().await;
    c2.server_nonce = vec![0u8; 32];
    assert_eq!(
        c2.activate_anonymous().await.unwrap_err(),
        StatusCode::BAD_APPLICATION_SIGNATURE_INVALID
    );
}

#[tokio::test]
async fn create_session_checks_application_uri() {
    let server = start().await;
    let c = Client::connect(
        &server,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await;
    let (cert, _) = client_identity();
    let r = c
        .send(CreateSessionRequest {
            request_header: c.header(),
            client_description: ApplicationDescription {
                application_uri: "urn:somebody-else".into(),
                ..Default::default()
            },
            client_nonce: ByteString::from(vec![1u8; 32]),
            client_certificate: ByteString::from(cert.to_der()),
            requested_session_timeout: 10_000.0,
            ..Default::default()
        })
        .await;
    assert_eq!(r.service_result(), StatusCode::BAD_CERTIFICATE_URI_INVALID);
    let r = c
        .send(CreateSessionRequest {
            request_header: c.header(),
            client_description: ApplicationDescription {
                application_uri: "urn:localhost:test-client".into(),
                ..Default::default()
            },
            client_nonce: ByteString::from(vec![1u8; 8]),
            client_certificate: ByteString::from(cert.to_der()),
            ..Default::default()
        })
        .await;
    assert_eq!(r.service_result(), StatusCode::BAD_NONCE_INVALID);
}

#[tokio::test]
async fn admin_and_user_access() {
    let server = start().await;
    let anon = Client::anonymous(&server).await;
    let user = Client::user(&server, "user1", PASSWORD).await;
    let admin = Client::user(&server, "admin", ADMIN_PASSWORD).await;
    let n = &server.nodes;
    assert_eq!(
        anon.write_value(&n.admin_only, 5i32).await,
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    assert_eq!(
        user.write_value(&n.admin_only, 5i32).await,
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    assert_eq!(admin.write_value(&n.admin_only, 5i32).await, StatusCode::GOOD);
    assert_eq!(
        anon.read_value(&n.admin_only).await.value,
        Some(Variant::Int32(5))
    );
    assert_eq!(
        admin.write_value(&n.read_only, 5i32).await,
        StatusCode::BAD_NOT_WRITABLE
    );
    assert_eq!(user.write_value(&n.double, 1.5f64).await, StatusCode::GOOD);
    assert_eq!(
        user.write_value(&n.double, "x").await,
        StatusCode::BAD_TYPE_MISMATCH
    );
}

#[tokio::test]
async fn session_rebind_to_new_channel() {
    let server = start().await;
    let c1 = Client::user(&server, "user1", PASSWORD).await;
    // a second channel takes over the session, with the same user only
    let mut c2 = Client::connect(&server, SecurityPolicy::None, MessageSecurityMode::None).await;
    c2.token = c1.token.clone();
    c2.server_nonce = c1.server_nonce.clone();
    assert_eq!(
        c2.activate_user("admin", ADMIN_PASSWORD).await.unwrap_err(),
        StatusCode::BAD_USER_ACCESS_DENIED
    );
    c2.activate_user("user1", PASSWORD).await.unwrap();
    assert!(c2.read_value(&server.nodes.double).await.status().is_good());
    // the old channel is no longer bound to the session
    assert_eq!(
        c1.read(vec![ReadValueId::value_of(server.nodes.double.clone())])
            .await
            .unwrap_err(),
        StatusCode::BAD_SECURE_CHANNEL_ID_INVALID
    );
}

#[tokio::test]
async fn invalid_tokens() {
    let server = start().await;
    let mut c = Client::anonymous(&server).await;
    c.token = NodeId::opaque(0, vec![1u8; 32]);
    assert_eq!(
        c.read(vec![ReadValueId::value_of(server.nodes.double.clone())])
            .await
            .unwrap_err(),
        StatusCode::BAD_SESSION_ID_INVALID
    );
    assert_eq!(
        c.activate_anonymous().await.unwrap_err(),
        StatusCode::BAD_SESSION_ID_INVALID
    );
}

#[tokio::test]
async fn session_timeout_cleans_up() {
    let server = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            min_session_timeout: Duration::from_millis(300),
            ..Default::default()
        })
    })
    .await;
    let mut c = Client::connect(&server, SecurityPolicy::None, MessageSecurityMode::None).await;
    let cs = c.create_session_with(300.0).await.unwrap();
    assert_eq!(cs.revised_session_timeout, 300.0);
    c.activate_anonymous().await.unwrap();
    let s = c.create_subscription(1000.0, 1000, 100).await;
    assert!(s.subscription_id > 0);
    assert_eq!(server.handle.metrics().subscriptions, 1);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let m = server.handle.metrics();
    assert_eq!(m.sessions, 0);
    assert_eq!(m.session_timeouts, 1);
    assert_eq!(m.subscriptions, 0);
    assert_eq!(
        c.read(vec![ReadValueId::value_of(server.nodes.double.clone())])
            .await
            .unwrap_err(),
        StatusCode::BAD_SESSION_ID_INVALID
    );
}

#[tokio::test]
async fn close_session_deletes_subscriptions() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(5000.0, 1000, 100).await;
    c.monitor(
        s.subscription_id,
        &server.nodes.double,
        1,
        100.0,
        1,
        ExtensionObject::null(),
    )
    .await;
    // the publishing interval is 5 s: this Publish request stays queued until CloseSession
    let pending = {
        let channel = c.channel.clone();
        let req = c.publish_request(vec![]);
        tokio::spawn(async move { channel.send(req.into()).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(server.handle.metrics().subscriptions, 1);
    assert_eq!(server.handle.metrics().monitored_items, 1);
    let r = c
        .send(CloseSessionRequest {
            request_header: c.header(),
            delete_subscriptions: true,
        })
        .await;
    assert!(matches!(r, ServiceResponse::CloseSession(_)));
    let parked = pending.await.unwrap().unwrap();
    assert_eq!(parked.service_result(), StatusCode::BAD_SESSION_CLOSED);
    let m = server.handle.metrics();
    assert_eq!(m.subscriptions, 0);
    assert_eq!(m.monitored_items, 0);
    assert_eq!(m.sessions, 0);
    assert_eq!(
        c.read(vec![ReadValueId::value_of(server.nodes.double.clone())])
            .await
            .unwrap_err(),
        StatusCode::BAD_SESSION_ID_INVALID
    );
}

#[tokio::test]
async fn too_many_sessions() {
    let server = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_sessions: 2,
            ..Default::default()
        })
    })
    .await;
    let _a = Client::anonymous(&server).await;
    let _b = Client::anonymous(&server).await;
    let mut c = Client::connect(&server, SecurityPolicy::None, MessageSecurityMode::None).await;
    assert_eq!(
        c.create_session_with(10_000.0).await.unwrap_err(),
        StatusCode::BAD_TOO_MANY_SESSIONS
    );
    assert_eq!(server.handle.metrics().rejected_sessions, 1);
}

/// Regression (security review): sessions that are created but never activated (no
/// authentication needed) used to occupy the session table until their timeout (up to 1 h).
#[tokio::test]
async fn sessions_never_activated_are_evicted_when_full() {
    let server = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_sessions: 2,
            ..Default::default()
        })
    })
    .await;
    let mut a = Client::connect(&server, SecurityPolicy::None, MessageSecurityMode::None).await;
    a.create_session_with(3_600_000.0).await.unwrap();
    let mut b = Client::connect(&server, SecurityPolicy::None, MessageSecurityMode::None).await;
    b.create_session_with(3_600_000.0).await.unwrap();
    // the table is full of sessions nobody activated: a new client still gets one
    let mut c = Client::connect(&server, SecurityPolicy::None, MessageSecurityMode::None).await;
    c.create_session().await;
    c.activate_anonymous().await.unwrap();
    // the oldest one was evicted, the other one still works
    assert_eq!(
        a.activate_anonymous().await.unwrap_err(),
        StatusCode::BAD_SESSION_ID_INVALID
    );
    b.activate_anonymous().await.unwrap();
    assert_eq!(server.handle.metrics().sessions, 2);
    // activated sessions are never evicted
    let mut d = Client::connect(&server, SecurityPolicy::None, MessageSecurityMode::None).await;
    assert_eq!(
        d.create_session_with(10_000.0).await.unwrap_err(),
        StatusCode::BAD_TOO_MANY_SESSIONS
    );
}

/// Password verifications are rate-limited by a semaphore (Argon2 uses ~19 MiB each):
/// concurrent logins still all complete.
#[tokio::test]
async fn concurrent_password_logins() {
    let server = start_with(|b| b).await;
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let mut c = Client::connect(&server, SecurityPolicy::None, MessageSecurityMode::None).await;
        c.create_session().await;
        tasks.push(tokio::spawn(async move {
            c.activate_user("user1", PASSWORD).await.map(|_| ())
        }));
    }
    for t in tasks {
        t.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn too_many_connections() {
    let server = start_with(|b| {
        b.allow_anonymous(true).limits(ServerLimits {
            max_connections: 1,
            ..Default::default()
        })
    })
    .await;
    let _a = Client::connect(&server, SecurityPolicy::None, MessageSecurityMode::None).await;
    let err = Client::connect_url(
        &server.url(),
        None,
        SecurityPolicy::None,
        MessageSecurityMode::None,
    )
    .await
    .err()
    .expect("second connection refused");
    assert_eq!(err.status_code(), StatusCode::BAD_TOO_MANY_SESSIONS);
}

#[tokio::test]
async fn shutdown_closes_channels() {
    let server = start().await;
    let c = Client::anonymous(&server).await;
    let s = c.create_subscription(100.0, 1000, 100).await;
    assert!(s.subscription_id > 0);
    // shutdown() waits for the connection tasks, 5 s at most: reaching that limit means one hangs
    tokio::time::timeout(Duration::from_secs(4), server.handle.shutdown())
        .await
        .expect("every connection task ends");
    // the server has closed the socket; the client notices as soon as its reader task runs
    tokio::time::timeout(Duration::from_secs(5), async {
        while c.channel.is_connected() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the client sees the channel close");
    let m = server.handle.metrics();
    assert_eq!(m.sessions, 0);
    assert_eq!(m.subscriptions, 0);
}

#[tokio::test]
async fn shutdown_state_is_visible() {
    let server = start_with(|b| b.allow_anonymous(true).shutdown_delay(Duration::from_millis(600))).await;
    let c = Client::anonymous(&server).await;
    let state = ReadValueId::value_of(VariableId::Server_ServerStatus_State);
    assert_eq!(
        c.read(vec![state.clone()]).await.unwrap()[0].value,
        Some(Variant::Int32(0))
    );
    let handle = &server.handle;
    let (_, read) = tokio::join!(handle.shutdown(), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        c.read(vec![state.clone()]).await
    });
    assert_eq!(
        read.unwrap()[0].value,
        Some(Variant::Int32(ServerState::Shutdown.as_i32()))
    );
}

#[tokio::test]
async fn x509_user_token() {
    use opcua_rs_crypto::{Certificate, OwnCertificateParams, PrivateKey, create_self_signed_certificate};
    use opcua_rs_server::{UserIdentity, X509UserStore};
    let (user_cert, user_key) =
        create_self_signed_certificate(&OwnCertificateParams::new("urn:user:alice", "alice")).unwrap();
    let (other_cert, other_key) =
        create_self_signed_certificate(&OwnCertificateParams::new("urn:user:mallory", "mallory")).unwrap();
    let store = X509UserStore::new().with(&user_cert, UserIdentity::admin("alice"));
    let server = start_with(move |b| b.x509_users(store)).await;
    let mut c = Client::connect(&server, SecurityPolicy::None, MessageSecurityMode::None).await;
    c.create_session().await;
    let policy = c.endpoints[0]
        .user_identity_tokens
        .iter()
        .flatten()
        .find(|t| t.token_type == UserTokenType::Certificate)
        .cloned()
        .unwrap();
    assert_eq!(
        policy.security_policy_uri.as_str(),
        SecurityPolicy::Basic256Sha256.uri()
    );
    let token = |cert: &Certificate| {
        ExtensionObject::from_value(X509IdentityToken {
            policy_id: policy.policy_id.clone(),
            certificate_data: ByteString::from(cert.to_der()),
        })
    };
    let sign = |c: &Client, key: &PrivateKey| {
        let p = SecurityPolicy::Basic256Sha256;
        let mut data = c.server_certificate.as_ref().unwrap().to_der();
        data.extend_from_slice(&c.server_nonce);
        SignatureData {
            algorithm: p.asymmetric_signature_algorithm_uri().into(),
            signature: ByteString::from(p.asymmetric_sign(key, &data).unwrap()),
        }
    };
    let activate = |c: &Client, token: ExtensionObject, signature: SignatureData| ActivateSessionRequest {
        request_header: c.header(),
        user_identity_token: token,
        user_token_signature: signature,
        ..Default::default()
    };
    // signed with another key
    let r = c
        .send(activate(&c, token(&user_cert), sign(&c, &other_key)))
        .await;
    assert_eq!(r.service_result(), StatusCode::BAD_USER_SIGNATURE_INVALID);
    // unknown certificate
    let r = c
        .send(activate(&c, token(&other_cert), sign(&c, &other_key)))
        .await;
    assert_eq!(r.service_result(), StatusCode::BAD_IDENTITY_TOKEN_REJECTED);
    // accepted, administrator
    let r = c.send(activate(&c, token(&user_cert), sign(&c, &user_key))).await;
    assert!(r.service_result().is_good(), "{}", r.service_result());
    assert_eq!(
        c.write_value(&server.nodes.admin_only, 3i32).await,
        StatusCode::GOOD
    );
}
