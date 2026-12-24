//! `opcua-rs` client against `opcua-rs` server: ECC sessions, node management, subscription
//! changes, custom structures.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::Duration;

use opcua_rs::address_space::{VariableOptions, VariableValue, load_nodeset_xml};
use opcua_rs::client::dynamic::{DynamicStructure, DynamicValue};
use opcua_rs::client::{
    Client, ClientBuilder, IdentityToken, MonitoredItemRequest, ReconnectPolicy, Session, SessionEvent,
    SubscriptionOptions,
};
use opcua_rs::server::{
    IdentityCriteria, MessageSecurityMode, PkiOptions, SecurityPolicy, Server, ServerBuilder, ServerHandle,
    ServerLimits, UserStore, WellKnownRole, hash_password,
};
use opcua_rs::types::*;

const NS: &str = "urn:test:model";
const ENCRYPT: MessageSecurityMode = MessageSecurityMode::SignAndEncrypt;

struct Fixture {
    server: ServerHandle,
    dir: tempfile::TempDir,
}

fn builder(dir: &tempfile::TempDir) -> ServerBuilder {
    let mut users = UserStore::new();
    for (name, admin) in [("user1", false), ("engineer", false), ("admin", true)] {
        users.add_user_hash(name, hash_password("secret").unwrap(), admin);
    }
    Server::builder()
        .application_name("e2e")
        .application_uri("urn:test:e2e")
        .endpoint_url("opc.tcp://127.0.0.1:0/e2e")
        .advertised_host("localhost")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .pki_dir(dir.path().join("server"))
        .pki_options(PkiOptions {
            auto_accept_unknown: true,
            ..Default::default()
        })
        .allow_anonymous(true)
        .users(users)
}

/// Also offers Basic256Sha256: user names over the None endpoint need it.
async fn start(f: impl FnOnce(ServerBuilder) -> ServerBuilder) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let server = f(builder(&dir).security(SecurityPolicy::Basic256Sha256, ENCRYPT))
        .build()
        .unwrap();
    server.address_space().write().register_namespace(NS);
    let server = server.start().await.unwrap();
    Fixture { server, dir }
}

impl Fixture {
    fn client(&self) -> ClientBuilder {
        Client::builder()
            .application_name("e2e client")
            .application_uri("urn:test:e2e-client")
            .pki_dir(self.dir.path().join("client"))
            .trust_server_certificate_on_first_use(true)
            .request_timeout(Duration::from_secs(10))
            .reconnect(ReconnectPolicy::disabled())
    }

    async fn session(&self, policy: SecurityPolicy, user: &str) -> Session {
        let mode = if policy.is_none() {
            MessageSecurityMode::None
        } else {
            ENCRYPT
        };
        let identity = if user.is_empty() {
            IdentityToken::Anonymous
        } else {
            IdentityToken::user_name(user, "secret")
        };
        self.client()
            .security(policy, mode)
            .identity(identity)
            .build()
            .unwrap()
            .connect(&self.server.endpoint_url())
            .await
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn ecc_sessions() {
    let policies = [SecurityPolicy::EccNistP256, SecurityPolicy::EccNistP384];
    let f = start(|b| {
        policies
            .iter()
            .fold(b.security(SecurityPolicy::Basic256Sha256, ENCRYPT), |b, p| {
                b.security(*p, MessageSecurityMode::Sign).security(*p, ENCRYPT)
            })
    })
    .await;
    // one certificate per key type in the endpoints
    let certificates: std::collections::HashSet<Vec<u8>> = f
        .server
        .endpoints()
        .iter()
        .map(|e| e.server_certificate.as_bytes().to_vec())
        .collect();
    assert_eq!(certificates.len(), 3);
    for policy in policies {
        for mode in [MessageSecurityMode::Sign, ENCRYPT] {
            for user in ["", "user1"] {
                let identity = if user.is_empty() {
                    IdentityToken::Anonymous
                } else {
                    IdentityToken::user_name(user, "secret")
                };
                let session = f
                    .client()
                    .security(policy, mode)
                    .identity(identity)
                    .build()
                    .unwrap()
                    .connect(&f.server.endpoint_url())
                    .await
                    .unwrap_or_else(|e| panic!("{policy} {mode:?} {user:?}: {e}"));
                assert_eq!(session.security(), Some((policy, mode)));
                assert_eq!(session.server_status().await.unwrap().state, ServerState::Running);
                session.close().await.unwrap();
            }
        }
        let refused = f
            .client()
            .security(policy, ENCRYPT)
            .identity(IdentityToken::user_name("user1", "wrong"))
            .build()
            .unwrap()
            .connect(&f.server.endpoint_url())
            .await
            .unwrap_err();
        assert_eq!(refused.status_code(), StatusCode::BAD_USER_ACCESS_DENIED);
    }
    f.server.shutdown().await;
}

/// The password is encrypted again with the ephemeral key of the last ActivateSession when
/// the session moves to a new channel.
#[tokio::test(flavor = "multi_thread")]
async fn ecc_session_survives_a_network_cut() {
    let f = start(|b| b.security(SecurityPolicy::EccNistP256, ENCRYPT)).await;
    // a TCP relay that can be cut
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = relay.local_addr().unwrap().port();
    let target = f.server.local_addr();
    let cut = std::sync::Arc::new(tokio::sync::Notify::new());
    let cut2 = cut.clone();
    let relay = tokio::spawn(async move {
        loop {
            let (mut a, _) = relay.accept().await.unwrap();
            let mut b = tokio::net::TcpStream::connect(target).await.unwrap();
            let cut = cut2.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
                    _ = cut.notified() => {}
                }
            });
        }
    });
    let session = f
        .client()
        .security(SecurityPolicy::EccNistP256, ENCRYPT)
        .identity(IdentityToken::user_name("user1", "secret"))
        .reconnect(ReconnectPolicy {
            initial_delay: Duration::from_millis(50),
            ..Default::default()
        })
        .build()
        .unwrap()
        .connect(&format!("opc.tcp://localhost:{port}/e2e"))
        .await
        .unwrap();
    let id = session.session_id();
    let mut events = session.state_events();
    for _ in 0..2 {
        cut.notify_waiters();
        let _ = session.server_status().await;
        let reconnected = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let SessionEvent::Reconnected {
                    session_recreated, ..
                } = events.recv().await.unwrap()
                {
                    break session_recreated;
                }
            }
        })
        .await
        .unwrap();
        assert!(!reconnected, "the session was reactivated, not recreated");
        assert_eq!(session.session_id(), id);
        session.server_status().await.unwrap();
    }
    session.close().await.unwrap();
    relay.abort();
    f.server.shutdown().await;
}

#[test]
fn ecc_only_server_needs_no_rsa_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::builder()
        .application_uri("urn:test:ecc")
        .endpoint_url("opc.tcp://127.0.0.1:0")
        .security(SecurityPolicy::EccNistP256, ENCRYPT)
        .pki_dir(dir.path())
        .build()
        .unwrap();
    assert!(
        !server
            .certificate()
            .unwrap()
            .key_type()
            .unwrap()
            .to_string()
            .contains("RSA")
    );
    assert!(!dir.path().join("own/private/private_key.pem").exists());
}

fn object_item(ns: u16, name: &str) -> AddNodesItem {
    AddNodesItem {
        parent_node_id: ObjectId::ObjectsFolder.node_id().into(),
        reference_type_id: ReferenceTypeId::Organizes.into(),
        requested_new_node_id: NodeId::string(ns, name).into(),
        browse_name: QualifiedName::new(ns, name),
        node_class: NodeClass::Object,
        type_definition: ObjectTypeId::BaseObjectType.node_id().into(),
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn node_management() {
    let f = start(|b| {
        b.node_management(true)
            .role_mapping(
                WellKnownRole::ConfigureAdmin,
                IdentityCriteria::UserName("engineer".into()),
            )
            .limits(ServerLimits {
                max_nodes_per_node_management: 3,
                ..Default::default()
            })
    })
    .await;
    let ns = f.server.address_space().read().namespace_index(NS).unwrap();
    let item = object_item(ns, "Tank");
    let denied = StatusCode::BAD_USER_ACCESS_DENIED;

    // anonymous and plain users: refused, nothing created
    for user in ["", "user1"] {
        let s = f.session(SecurityPolicy::None, user).await;
        let r = s.add_nodes(std::slice::from_ref(&item)).await.unwrap();
        assert_eq!(r[0].status_code, denied);
        s.close().await.unwrap();
    }
    assert!(
        !f.server
            .address_space()
            .read()
            .contains(&NodeId::string(ns, "Tank"))
    );

    let mut changes = f.server.model_changes();
    let s = f.session(SecurityPolicy::None, "engineer").await;
    let r = s.add_nodes(&[item.clone(), item.clone()]).await.unwrap();
    assert_eq!(r[0].status_code, StatusCode::GOOD);
    assert_eq!(r[1].status_code, StatusCode::BAD_NODE_ID_EXISTS);
    let tank = r[0].added_node_id.clone();
    let c = changes.recv().await.unwrap();
    assert_eq!(c.len(), 1);
    assert_eq!((&c[0].affected, c[0].verb), (&tank, 1));
    assert_eq!(c[0].affected_type, ObjectTypeId::BaseObjectType);

    let reference = AddReferencesItem {
        source_node_id: ObjectId::Server.into(),
        reference_type_id: ReferenceTypeId::Organizes.into(),
        is_forward: true,
        target_node_id: tank.clone().into(),
        target_node_class: NodeClass::Object,
        ..Default::default()
    };
    assert_eq!(
        s.add_references(&[reference]).await.unwrap(),
        vec![StatusCode::GOOD]
    );
    let deleted = DeleteReferencesItem {
        source_node_id: ObjectId::Server.into(),
        reference_type_id: ReferenceTypeId::Organizes.into(),
        is_forward: true,
        target_node_id: tank.clone().into(),
        delete_bidirectional: true,
    };
    assert_eq!(
        s.delete_references(&[deleted]).await.unwrap(),
        vec![StatusCode::GOOD]
    );
    assert_eq!(
        s.delete_nodes(&[DeleteNodesItem {
            node_id: tank.clone(),
            delete_target_references: true,
        }])
        .await
        .unwrap(),
        vec![StatusCode::GOOD]
    );
    let verbs: Vec<u8> = [
        changes.recv().await.unwrap(),
        changes.recv().await.unwrap(),
        changes.recv().await.unwrap(),
    ]
    .iter()
    .map(|c| c[0].verb)
    .collect();
    assert_eq!(verbs, vec![4, 8, 2]);
    // operation limit
    let many = vec![item.clone(); 4];
    assert_eq!(
        s.add_nodes(&many).await.unwrap_err().status_code(),
        StatusCode::BAD_TOO_MANY_OPERATIONS
    );
    s.close().await.unwrap();
    f.server.shutdown().await;

    // disabled by default, even for administrators
    let f = start(|b| b).await;
    let s = f.session(SecurityPolicy::None, "admin").await;
    assert_eq!(
        s.add_nodes(&[item]).await.unwrap_err().status_code(),
        StatusCode::BAD_SERVICE_UNSUPPORTED
    );
    f.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn subscription_changes_registration_and_discovery() {
    let f = start(|b| b).await;
    let (ns, node) = {
        let mut space = f.server.address_space().write();
        let ns = space.namespace_index(NS).unwrap();
        let node = space
            .namespace(ns)
            .add_variable(VariableOptions {
                browse_name: "X".into(),
                organized_by: Some(ObjectId::ObjectsFolder.into()),
                data_type: DataTypeId::Int32.into(),
                access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
                value: VariableValue::Static(DataValue::new_now(0i32)),
                ..Default::default()
            })
            .unwrap();
        (ns, node)
    };
    let s = f.session(SecurityPolicy::None, "").await;
    let sub = s
        .create_subscription(SubscriptionOptions {
            publishing_interval: Duration::from_millis(100),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut items = sub
        .monitor(vec![MonitoredItemRequest::value(node.clone())])
        .await
        .unwrap();
    let handles = items.handles();
    assert_eq!(items.recv().await.unwrap().value.value, Some(Variant::Int32(0)));

    sub.modify(SubscriptionOptions {
        publishing_interval: Duration::from_millis(200),
        max_keep_alive_count: 5,
        ..sub.options()
    })
    .await
    .unwrap();
    assert_eq!(sub.revised_publishing_interval(), Duration::from_millis(200));
    assert_eq!(sub.revised_max_keep_alive_count(), 5);

    let r = sub.modify_items(&handles, |i| i.queue_size = 5).await.unwrap();
    assert_eq!(r[0].revised_queue_size, 5);

    // disabled publishing: the change arrives once publishing is enabled again
    sub.set_publishing_mode(false).await.unwrap();
    assert!(!sub.options().publishing_enabled);
    s.write_value(&node, 1i32).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(500), items.recv())
            .await
            .is_err()
    );
    sub.set_publishing_mode(true).await.unwrap();
    assert_eq!(items.recv().await.unwrap().value.value, Some(Variant::Int32(1)));

    // disabled item
    let r = sub
        .set_monitoring_mode(&handles, MonitoringMode::Disabled)
        .await
        .unwrap();
    assert_eq!(r, vec![StatusCode::GOOD]);
    s.write_value(&node, 2i32).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(500), items.recv())
            .await
            .is_err()
    );
    sub.set_monitoring_mode(&handles, MonitoringMode::Reporting)
        .await
        .unwrap();
    assert_eq!(items.recv().await.unwrap().value.value, Some(Variant::Int32(2)));

    let registered = s.register_nodes(std::slice::from_ref(&node)).await.unwrap();
    assert_eq!(registered.len(), 1);
    assert!(s.read_value(&registered[0]).await.unwrap().status().is_good());
    s.unregister_nodes(&registered).await.unwrap();

    let client = f.client().build().unwrap();
    let url = f.server.endpoint_url();
    let servers = client.find_servers(&url, &[]).await.unwrap();
    assert_eq!(servers[0].application_uri.as_str(), "urn:test:e2e");
    assert!(
        client
            .find_servers(&url, &["urn:other"])
            .await
            .unwrap()
            .is_empty()
    );
    assert!(ns > 0);
    s.close().await.unwrap();
    f.server.shutdown().await;
}

const NODESET: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:test:types</Uri></NamespaceUris>
  <Aliases><Alias Alias="Double">i=11</Alias><Alias Alias="String">i=12</Alias></Aliases>
  <UADataType NodeId="ns=1;i=1" BrowseName="1:Color">
    <DisplayName>Color</DisplayName>
    <References><Reference ReferenceType="i=45" IsForward="false">i=29</Reference></References>
    <Definition Name="1:Color"><Field Name="Red" Value="0"/><Field Name="Green" Value="1"/></Definition>
  </UADataType>
  <UADataType NodeId="ns=1;i=2" BrowseName="1:Point">
    <DisplayName>Point</DisplayName>
    <References>
      <Reference ReferenceType="i=45" IsForward="false">i=22</Reference>
      <Reference ReferenceType="i=38">ns=1;i=3</Reference>
    </References>
    <Definition Name="1:Point">
      <Field Name="X" DataType="Double"/><Field Name="Y" DataType="Double"/>
      <Field Name="Label" DataType="String"/><Field Name="Color" DataType="ns=1;i=1"/>
    </Definition>
  </UADataType>
  <UAObject NodeId="ns=1;i=3" BrowseName="Default Binary" SymbolicName="DefaultBinary">
    <DisplayName>Default Binary</DisplayName>
    <References>
      <Reference ReferenceType="i=38" IsForward="false">ns=1;i=2</Reference>
      <Reference ReferenceType="i=40">i=76</Reference>
    </References>
  </UAObject>
  <UAVariable NodeId="ns=1;i=10" BrowseName="1:Origin" DataType="ns=1;i=2" AccessLevel="3" UserAccessLevel="3">
    <DisplayName>Origin</DisplayName>
    <References>
      <Reference ReferenceType="i=35" IsForward="false">i=85</Reference>
      <Reference ReferenceType="i=40">i=63</Reference>
    </References>
  </UAVariable>
</UANodeSet>"#;

#[tokio::test(flavor = "multi_thread")]
async fn custom_structures() {
    let f = start(|b| b).await;
    let ns = {
        let mut space = f.server.address_space().write();
        load_nodeset_xml(&mut space, NODESET).unwrap();
        space.namespace_index("urn:test:types").unwrap()
    };
    let s = f.session(SecurityPolicy::None, "").await;
    let origin = NodeId::numeric(ns, 10);
    let mut p = DynamicStructure::new(NodeId::numeric(ns, 2));
    p.set("X", DynamicValue::Scalar(Variant::Double(1.5)));
    p.set("Y", DynamicValue::Scalar(Variant::Double(-2.0)));
    p.set("Label", DynamicValue::Scalar(Variant::String("home".into())));
    p.set("Color", DynamicValue::Enum(1));
    assert_eq!(s.write_structure(&origin, &p).await.unwrap(), StatusCode::GOOD);
    let DynamicValue::Structure(back) = s.read_dynamic_value(&origin).await.unwrap() else {
        panic!("not a structure");
    };
    assert_eq!(*back, p);
    let types = s.type_dictionary().await.unwrap();
    assert_eq!(types.type_name(&NodeId::numeric(ns, 2)), Some("Point"));
    assert_eq!(types.enum_value_name(&NodeId::numeric(ns, 1), 1), Some("Green"));
    // cached
    assert!(std::sync::Arc::ptr_eq(
        &types,
        &s.type_dictionary().await.unwrap()
    ));
    assert!(!std::sync::Arc::ptr_eq(
        &types,
        &s.refresh_type_dictionary().await.unwrap()
    ));
    s.close().await.unwrap();
    f.server.shutdown().await;
}

/// Issue 28: nothing will ever come for items that do not exist.
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_without_item_ends() {
    let f = start(|b| b).await;
    let session = f.session(SecurityPolicy::None, "").await;
    let sub = session
        .create_subscription(SubscriptionOptions::default())
        .await
        .unwrap();
    let missing = MonitoredItemRequest::value(NodeId::string(1, "missing"));
    for requests in [vec![], vec![missing]] {
        let mut items = sub.monitor(requests).await.unwrap();
        let end = tokio::time::timeout(Duration::from_secs(2), items.recv()).await;
        assert!(end.unwrap().is_none());
    }
    session.close().await.unwrap();
}

/// Issue 11: a session closed while it reconnects stays closed, without channel left.
#[tokio::test(flavor = "multi_thread")]
async fn close_during_a_reconnection() {
    let f = start(|b| b).await;
    let target = f.server.local_addr();
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = relay.local_addr().unwrap().port();
    let cut = std::sync::Arc::new(tokio::sync::Notify::new());
    let cut2 = cut.clone();
    // slow enough to close the session in the middle of a reconnection
    let relay = tokio::spawn(async move {
        loop {
            let (a, _) = relay.accept().await.unwrap();
            let b = tokio::net::TcpStream::connect(target).await.unwrap();
            let cut = cut2.clone();
            tokio::spawn(async move {
                let (mut ar, mut aw) = a.into_split();
                let (mut br, mut bw) = b.into_split();
                let answers = async {
                    let mut buf = vec![0u8; 65536];
                    while let Ok(n @ 1..) = tokio::io::AsyncReadExt::read(&mut br, &mut buf).await {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        if tokio::io::AsyncWriteExt::write_all(&mut aw, &buf[..n])
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                };
                tokio::select! {
                    _ = tokio::io::copy(&mut ar, &mut bw) => {}
                    () = answers => {}
                    () = cut.notified() => {}
                }
            });
        }
    });
    for delay in (0..160).step_by(10) {
        let session = f
            .client()
            .security(SecurityPolicy::None, MessageSecurityMode::None)
            .reconnect(ReconnectPolicy {
                initial_delay: Duration::from_millis(5),
                ..Default::default()
            })
            .build()
            .unwrap()
            .connect(&format!("opc.tcp://localhost:{port}/e2e"))
            .await
            .unwrap();
        let mut events = session.state_events();
        cut.notify_waiters();
        tokio::time::sleep(Duration::from_millis(delay)).await;
        // an error when the cut was not noticed yet: the server does not receive the request
        let _ = session.close().await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let mut closed = false;
        while let Ok(event) = events.try_recv() {
            assert!(!closed, "{event:?} after Closed ({delay} ms)");
            closed = matches!(event, SessionEvent::Closed);
        }
        assert!(closed && !session.is_connected());
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(f.server.metrics().connections, 0);
    relay.abort();
    f.server.shutdown().await;
}
