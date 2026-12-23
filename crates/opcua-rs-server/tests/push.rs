//! Push certificate management when the user of a session changes (the other tests are in
//! `crates/opcua-rs/tests/push.rs`).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{MessageSecurityMode, *};
use opcua_rs_server::*;
use opcua_rs_types::*;

const TRUST_LIST: ObjectId =
    ObjectId::ServerConfiguration_CertificateGroups_DefaultApplicationGroup_TrustList;

async fn call(c: &Client, object: ObjectId, method: &NodeId, args: Vec<Variant>) -> CallMethodResult {
    let r = c
        .send(CallRequest {
            request_header: c.header(),
            methods_to_call: Some(vec![CallMethodRequest {
                object_id: object.into(),
                method_id: method.clone(),
                input_arguments: Some(args),
            }]),
        })
        .await;
    match r {
        ServiceResponse::Call(r) => r.results.unwrap().remove(0),
        other => panic!("{}", other.service_result()),
    }
}

#[tokio::test]
async fn a_change_of_user_ends_the_transaction() {
    let pki = tempfile::tempdir().unwrap();
    let server = Server::builder()
        .application_uri("urn:test:server")
        .endpoint_url("opc.tcp://127.0.0.1:0/test")
        .advertised_host("localhost")
        .security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .pki_dir(pki.path())
        .users(users().with_user_hash("other", hash_password(ADMIN_PASSWORD).unwrap(), true))
        .push_certificate_management(push::PushCertificateOptions::default())
        .build()
        .unwrap();
    server
        .certificate_manager()
        .unwrap()
        .trust(&client_identity().0)
        .unwrap();
    let method = |object: ObjectId, name: &str| {
        let space = server.address_space().read();
        space
            .find_child(&object.into(), &QualifiedName::new(0, name))
            .unwrap()
            .clone()
    };
    let open = method(TRUST_LIST, "Open");
    let write = method(TRUST_LIST, "Write");
    let update = method(TRUST_LIST, "CloseAndUpdate");
    let apply = method(ObjectId::ServerConfiguration, "ApplyChanges");
    let handle = server.start().await.unwrap();
    let mut c = Client::connect_url(
        &handle.endpoint_url(),
        handle.certificate().cloned(),
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )
    .await
    .unwrap();
    c.create_session().await;
    c.activate_user("admin", ADMIN_PASSWORD).await.unwrap();

    // a transaction with a staged (unchanged) trust list, and the file open again
    let mut empty = Vec::new();
    TrustListDataType::default().encode(&mut empty).unwrap();
    let mode = || vec![Variant::Byte(6)];
    let opened = |r: CallMethodResult| r.output_arguments.unwrap().remove(0);
    let file = opened(call(&c, TRUST_LIST, &open, mode()).await);
    let args = vec![file.clone(), ByteString::from(empty).into()];
    assert!(call(&c, TRUST_LIST, &write, args).await.status_code.is_good());
    let r = call(&c, TRUST_LIST, &update, vec![file]).await;
    assert_eq!(r.output_arguments, Some(vec![true.into()]));
    let file = opened(call(&c, TRUST_LIST, &open, mode()).await);

    // another administrator takes the session over: it inherits nothing
    c.activate_user("other", ADMIN_PASSWORD).await.unwrap();
    let r = call(&c, TRUST_LIST, &update, vec![file]).await;
    assert_eq!(r.status_code, StatusCode::BAD_INVALID_ARGUMENT);
    let r = call(&c, ObjectId::ServerConfiguration, &apply, vec![]).await;
    assert_eq!(r.status_code, StatusCode::BAD_NOTHING_TO_DO);
    // without the role, nothing at all, even what the role had opened
    let file = opened(call(&c, TRUST_LIST, &open, mode()).await);
    c.activate_user("user1", PASSWORD).await.unwrap();
    let args = vec![file, ByteString::from(vec![0]).into()];
    let r = call(&c, TRUST_LIST, &write, args).await;
    assert_eq!(r.status_code, StatusCode::BAD_USER_ACCESS_DENIED);
    handle.shutdown().await;
}
