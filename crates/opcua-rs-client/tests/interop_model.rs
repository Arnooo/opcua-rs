//! `opcua-rs` client -> node-opcua server (`tests/interop/scenarios/model/server_model.mjs`):
//! ECC sessions, roles, diagnostics, custom structures, node management helpers.
//!
//! Ignored by default; `tests/interop/scenarios/model/run.mjs` starts the server and sets
//! `OPCUA_MODEL_SERVER_URL` and `MODEL_PASSWORD`.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::time::Duration;

use opcua_rs_client::dynamic::DynamicValue;
use opcua_rs_client::*;
use opcua_rs_types::{AddNodesItem, DataTypeId, SessionDiagnosticsDataType};

const P256: SecurityPolicy = SecurityPolicy::EccNistP256;
const ENCRYPT: MessageSecurityMode = MessageSecurityMode::SignAndEncrypt;

fn url() -> String {
    std::env::var("OPCUA_MODEL_SERVER_URL").unwrap()
}

async fn connect(
    dir: &tempfile::TempDir,
    policy: SecurityPolicy,
    mode: MessageSecurityMode,
    user: &str,
    password: Option<&str>,
) -> ClientResult<Session> {
    let expected = std::env::var("MODEL_PASSWORD").unwrap();
    let identity = if user.is_empty() {
        IdentityToken::Anonymous
    } else {
        IdentityToken::user_name(user, password.unwrap_or(&expected))
    };
    Client::builder()
        .application_name("opcua-rs model client")
        .application_uri("urn:opcua-rs:model-client")
        .pki_dir(dir.path())
        .trust_server_certificate_on_first_use(true)
        .request_timeout(Duration::from_secs(20))
        .security(policy, mode)
        .identity(identity)
        .build()?
        .connect(&url())
        .await
}

#[tokio::test]
#[ignore = "needs the node-opcua server of tests/interop/scenarios/model"]
async fn ecc_sessions() {
    let dir = tempfile::tempdir().unwrap();
    for mode in [MessageSecurityMode::Sign, ENCRYPT] {
        for user in ["", "user1"] {
            let s = connect(&dir, P256, mode, user, None)
                .await
                .unwrap_or_else(|e| panic!("{mode:?} {user:?}: {e}"));
            assert_eq!(s.security(), Some((P256, mode)));
            s.server_status().await.unwrap();
            s.close().await.unwrap();
        }
        let e = connect(&dir, P256, mode, "user1", Some("wrong"))
            .await
            .unwrap_err();
        assert_eq!(e.status_code(), StatusCode::BAD_USER_ACCESS_DENIED);
    }
}

#[tokio::test]
#[ignore = "needs the node-opcua server of tests/interop/scenarios/model"]
async fn roles_and_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let node = NodeId::string(1, "OperatorOnly");
    for (user, good) in [("", false), ("user1", false), ("operator", true)] {
        let s = connect(&dir, P256, ENCRYPT, user, None).await.unwrap();
        let status = s.read_value(&node).await.unwrap().status();
        assert_eq!(status.is_good(), good, "{user}: {status}");
        s.close().await.unwrap();
    }
    let s = connect(&dir, P256, ENCRYPT, "admin", None).await.unwrap();
    let array = VariableId::Server_ServerDiagnostics_SessionsDiagnosticsSummary_SessionDiagnosticsArray;
    let dv = s.read_value(&array.into()).await.unwrap();
    let Some(Variant::Array(a)) = &dv.value else {
        panic!("{dv:?}")
    };
    let opcua_rs_types::ArrayValues::ExtensionObject(list) = &a.values else {
        panic!("{dv:?}")
    };
    let mine = list
        .iter()
        .filter_map(|eo| eo.inner_as::<SessionDiagnosticsDataType>())
        .find(|d| d.session_id == s.session_id())
        .unwrap();
    assert!(mine.total_request_count.total_count >= 1);
    s.close().await.unwrap();
}

#[tokio::test]
#[ignore = "needs the node-opcua server of tests/interop/scenarios/model"]
async fn custom_structures() {
    let dir = tempfile::tempdir().unwrap();
    let s = connect(&dir, SecurityPolicy::None, MessageSecurityMode::None, "", None)
        .await
        .unwrap();
    let node = NodeId::string(1, "Origin");
    let DynamicValue::Structure(mut p) = s.read_dynamic_value(&node).await.unwrap() else {
        panic!()
    };
    let types = s.type_dictionary().await.unwrap();
    assert_eq!(types.type_name(&p.data_type), Some("Point"));
    assert!(p.get("X").is_some() && p.get("Label").is_some(), "{p:?}");
    p.set("X", DynamicValue::Scalar(Variant::Double(42.0)));
    p.set("Label", DynamicValue::Scalar(Variant::String("rust".into())));
    assert!(s.write_structure(&node, &p).await.unwrap().is_good());
    let DynamicValue::Structure(back) = s.read_dynamic_value(&node).await.unwrap() else {
        panic!()
    };
    assert_eq!(back, p);
    // a structure of namespace 0 decoded from its definition
    let build_info = types.structure_definition(&DataTypeId::BuildInfo.into());
    assert!(build_info.is_some());
    s.close().await.unwrap();
}

#[tokio::test]
#[ignore = "needs the node-opcua server of tests/interop/scenarios/model"]
async fn discovery_registration_node_management() {
    let dir = tempfile::tempdir().unwrap();
    let s = connect(&dir, P256, ENCRYPT, "admin", None).await.unwrap();
    let ids = s.register_nodes(&[NodeId::string(1, "Origin")]).await.unwrap();
    assert!(s.read_value(&ids[0]).await.unwrap().status().is_good());
    s.unregister_nodes(&ids).await.unwrap();
    // node-opcua 2.197.1 does not implement the NodeManagement services
    let e = s.add_nodes(&[AddNodesItem::default()]).await.unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_SERVICE_UNSUPPORTED);
    s.close().await.unwrap();
    let client = Client::builder()
        .application_uri("urn:opcua-rs:model-client")
        .build()
        .unwrap();
    let servers = client.find_servers(&url(), &[]).await.unwrap();
    assert_eq!(servers[0].application_uri.as_str(), "urn:node-opcua:model-server");
}
